//! In-place pod resize (KEP-1287): allocation, actuation and the
//! `PodResizePending` / `PodResizeInProgress` conditions of one pod.

use std::collections::HashMap;
use std::sync::Arc;

use rk_api_core::core_v1 as v1;

use super::kill_batch::SingleKill;
use super::{Incarnations, Worker, app_containers, resize_message};
use crate::allocation::{ContainerAlloc, REASON_INFEASIBLE, ResizeDecision};
use crate::api::{PodObj, to_time};
use crate::context::{KubeletEnv, Shared};
use crate::error::ErrorKind;
use crate::events::EventType;
use crate::lifecycle::{container_resource_limits, pod_grace, pod_resource_limits};
use crate::runtime::{ContainerInfo, PodRuntime};
use crate::volumes::VolumeManager as _;

const PENDING: &str = "PodResizePending";
const IN_PROGRESS: &str = "PodResizeInProgress";

/// A running container whose limits are not the allocated ones: its spec and
/// incarnation, the allocation, and the effective limits wanted and set last.
type ResizeTarget = (
    v1::Container,
    ContainerInfo,
    ContainerAlloc,
    ContainerAlloc,
    Option<ContainerAlloc>,
);

#[derive(Default)]
pub(super) struct ResizeSync {
    pub(super) killed: bool,
    pub(super) initial_pod_cgroup_error: Option<String>,
}

/// Connects the allocation manager's central retry of deferred resizes: an
/// accepted one wakes its pod's worker, one that still finds no room asks the
/// scheduler again.
pub(crate) fn install_resize_callbacks<E: KubeletEnv>(shared: &Arc<Shared<E>>) {
    let weak = Arc::downgrade(shared);
    shared.alloc.set_resize_waker(Arc::new(move |uid: &str| {
        if let Some(w) = weak.upgrade().and_then(|sh| sh.registry.waker(uid)) {
            w.notify_one();
        }
    }));
    let weak = Arc::downgrade(shared);
    let reevaluated = move |uid: &str| {
        if let Some(sh) = weak.upgrade() {
            sh.status.clear_scheduler_evaluation(uid);
        }
    };
    shared.alloc.set_resize_reevaluated(Arc::new(reevaluated));
}

impl<E: KubeletEnv> Worker<E> {
    /// Upstream `updatedPodResizeCondition`: the transition time only moves
    /// when the reason changes. `generation` is the one of the resize the
    /// condition is about, not necessarily the pod's latest.
    fn resize_condition(
        &self,
        ty: &str,
        prev: Option<&v1::PodCondition>,
        why: &str,
        msg: &str,
        generation: i64,
    ) -> v1::PodCondition {
        let now = to_time(self.sh.deps.clock.now());
        v1::PodCondition {
            type_: ty.to_owned(),
            status: "True".to_owned(),
            observed_generation: generation,
            last_probe_time: now,
            last_transition_time: prev
                .filter(|p| p.reason == why)
                .map_or(now, |p| p.last_transition_time),
            reason: why.to_owned(),
            message: msg.to_owned(),
        }
    }

    /// Continues with the conditions an earlier kubelet process published
    /// for this pod (upstream `BackfillPodResizeConditions`).
    pub(super) fn backfill_resize_conditions(&mut self) {
        for c in &self.api_pod.status.conditions {
            let slot = match c.type_.as_str() {
                PENDING => &mut self.st.resize_pending,
                IN_PROGRESS => &mut self.st.resize_in_progress,
                _ => continue,
            };
            slot.get_or_insert_with(|| c.clone());
        }
    }

    /// Generation of the allocation being actuated: the one it was accepted
    /// at, else (accepted before a kubelet restart) the one `known` is about.
    fn resize_generation(&self, known: Option<&v1::PodCondition>) -> i64 {
        match self.sh.alloc.allocated_generation(&self.uid) {
            0 => known.map_or(self.api_pod.metadata.generation, |c| c.observed_generation),
            generation => generation,
        }
    }

    /// Upstream `SetPodResizeInProgressCondition`: `Some(generation)` when
    /// this is a new resize; one in progress keeps its reason and message.
    fn set_resize_in_progress(&mut self) -> Option<i64> {
        let prev = self.st.resize_in_progress.take();
        let generation = self.resize_generation(prev.as_ref());
        let same = prev.filter(|p| p.observed_generation == generation);
        let started = same.is_none().then_some(generation);
        self.st.resize_in_progress = Some(
            same.unwrap_or_else(|| self.resize_condition(IN_PROGRESS, None, "", "", generation)),
        );
        started
    }

    /// Refreshes the accepted allocation snapshot from the allocation manager.
    /// `true` when it changed (for example a central deferred-resize retry
    /// admitted the resize between worker syncs).
    fn refresh_allocation(&mut self) -> bool {
        let Some(new_alloc) = self.sh.alloc.allocated(&self.uid) else {
            return false;
        };
        let new_pod = self.sh.alloc.pod_level_alloc(&self.uid);
        let new_volumes = self.sh.alloc.volume_limits(&self.uid);
        let alloc_changed = match &self.st.alloc {
            Some(old) => !crate::allocation::same_alloc(old, &new_alloc),
            None => true,
        };
        let pod_changed =
            !crate::allocation::same_opt_alloc(self.st.pod_alloc.as_ref(), new_pod.as_ref());
        let volumes_changed = match (&self.st.volume_limits, &new_volumes) {
            (Some(old), Some(new)) => !crate::allocation::same_volume_limits(old, new),
            (old, new) => old.is_some() != new.is_some(),
        };
        if !alloc_changed && !pod_changed && !volumes_changed {
            return false;
        }
        self.st.alloc = Some(new_alloc);
        self.st.pod_alloc = new_pod;
        self.st.volume_limits = new_volumes;
        // Accepted resource allocations changed without necessarily changing
        // metadata.generation; invalidate volume refresh stamp so downward API
        // `resourceFieldRef` files re-materialise.
        self.st.volume_refresh_stamp = None;
        self.reproject();
        true
    }

    async fn mark_resize_accepted(&mut self) {
        if let Some(generation) = self.set_resize_in_progress() {
            let msg = resize_message("Pod resize started", &self.pod, generation, "");
            self.record("", EventType::Normal, "ResizeStarted", &msg)
                .await;
        }
    }

    async fn mark_resize_completed(&mut self) {
        let Some(done) = self.st.resize_in_progress.take() else {
            return;
        };
        let generation = done.observed_generation;
        let msg = resize_message("Pod resize completed", &self.pod, generation, "");
        self.record("", EventType::Normal, "ResizeCompleted", &msg)
            .await;
    }

    /// The API pod's resize cannot be allocated now (`reason`): sets
    /// `PodResizePending`, with an event unless this was already reported.
    /// The event names what rejected it (`Pod resize OutOfcpu`).
    async fn mark_resize_pending(&mut self, reason: &str, rejection: &str, message: &str) {
        let generation = self.api_pod.metadata.generation;
        let prev = self.st.resize_pending.take();
        let cond = self.resize_condition(PENDING, prev.as_ref(), reason, message, generation);
        self.st.resize_pending = Some(cond);
        if prev.is_some_and(|p| p.reason == reason && p.observed_generation == generation) {
            return;
        }
        let ev = if reason == REASON_INFEASIBLE {
            "ResizeInfeasible"
        } else {
            // What the scheduler found out about an earlier resize does not
            // hold for this one.
            self.sh.status.clear_scheduler_evaluation(&self.uid);
            "ResizeDeferred"
        };
        let prefix = format!("Pod resize {rejection}");
        let msg = resize_message(&prefix, &self.api_pod, generation, message);
        self.record("", EventType::Warning, ev, &msg).await;
    }

    /// Step 1 of [`Self::sync_resize`]: asks the allocation manager whether
    /// the desired (API) resources may replace the allocation and records
    /// the outcome (`PodResizePending` / `PodResizeInProgress`, events).
    /// Returns `true` when a resize was newly accepted (so the caller
    /// publishes `PodResizeInProgress` and `allocatedResources` before any
    /// runtime RPC).
    async fn allocate_resize(&mut self, supported: bool) -> bool {
        let api_pod = Arc::clone(&self.api_pod);
        let decision = self
            .sh
            .blocking(move |sh| sh.alloc.resize(&api_pod, supported))
            .await;
        if let ResizeDecision::Error(e) = decision {
            // Checkpoint write failed: allocation was rolled back and NOT
            // acknowledged; surface an error event and retry on next sync.
            let generation = self.api_pod.metadata.generation;
            let prefix = "Pod resize checkpoint error";
            let msg = resize_message(prefix, &self.api_pod, generation, &e);
            self.record("", EventType::Warning, "ResizeError", &msg)
                .await;
            return false;
        }
        // Also accepted by a central retry since the last sync.
        let accepted = self.refresh_allocation() || decision == ResizeDecision::Accepted;
        if accepted {
            self.mark_resize_accepted().await;
        }
        if let ResizeDecision::Pending {
            reason,
            rejection,
            message,
        } = decision
        {
            self.mark_resize_pending(reason, &rejection, &message).await;
        } else {
            self.st.resize_pending = None;
        }
        accepted
    }

    /// In-place pod resize (KEP-1287), upstream `handlePodResourcesResize`
    /// + `computePodResizeAction` / `doPodResizeAction`:
    ///
    /// 1. **allocate** — if the desired (API) resources (container or
    ///    pod-level) differ from the allocation, ask the allocation manager;
    ///    a resize that does not fit is `PodResizePending` (`Deferred` /
    ///    `Infeasible`) and a checkpoint failure is never acknowledged;
    /// 2. **publish acceptance** — before any runtime RPC or container kill,
    ///    publish pod status so clients observe `PodResizeInProgress` and the
    ///    new `allocatedResources` during slow actuation;
    /// 3. **actuate** — grow the pod parent cgroup before children, update or
    ///    restart containers (persisting any `RestartContainer` obligation
    ///    against the old container ID BEFORE stopping it, and invalidating
    ///    actuation on runtime failure so reverts/restarts still reconcile),
    ///    then shrink/finalize the pod parent cgroup after children;
    /// 4. **complete** — derive completion from observed actuation on every
    ///    reconciliation (clearing `PodResizeInProgress` even after an earlier
    ///    `Error` once everything converged).
    ///
    /// `true` if a container was killed (the caller re-lists).
    pub(super) async fn sync_resize(
        &mut self,
        groups: &HashMap<String, Incarnations>,
    ) -> ResizeSync {
        if self.st.alloc.is_none() {
            return ResizeSync::default();
        }
        let rt = Arc::clone(&self.sh.deps.runtime);
        let supported = rt.supports_resource_update();
        // Upstream: exclusive CPUs cannot be resized in place.
        let resizable = supported
            && (self.sh.cpus.is_none() || crate::status::qos_class(&self.api_pod) != "Guaranteed");
        let accepted = self.allocate_resize(resizable).await;

        let pod = Arc::clone(&self.pod);
        // Compute effective parent cgroup target strictly from the accepted
        // allocation (explicit `spec.resources` or implicit Guaranteed pod
        // aggregation), never from unaccepted/deferred API requests.
        let pod_desired =
            crate::pod_resources::effective_pod_cgroup_alloc(&pod, self.st.pod_alloc.as_ref());
        let pod_actuated = self.sh.alloc.pod_level_actuated(&self.uid);
        let pod_dirty = self.sh.alloc.is_pod_actuation_dirty(&self.uid);
        let pod_needs_actuation = supported
            && pod_desired
                .as_ref()
                .is_some_and(|d| pod_dirty || pod_actuated.as_ref().is_none_or(|a| !d.same(a)));

        let ctrs_to_actuate = self
            .collect_resize_containers(
                &pod,
                groups,
                supported,
                self.st.pod_alloc.as_ref(),
                self.st.pod_alloc.as_ref().and(pod_actuated.as_ref()),
            )
            .await;

        let is_initial_pod_cgroup = pod_needs_actuation
            && !accepted
            && pod_actuated.is_none()
            && !pod_dirty
            && ctrs_to_actuate.is_empty()
            && self.st.resize_in_progress.is_none();
        let volume_error = self.adopt_volume_sizes(&pod).await;
        let work_pending = (pod_needs_actuation && !is_initial_pod_cgroup)
            || !ctrs_to_actuate.is_empty()
            || volume_error.is_some()
            || !self.volumes_to_resize(&pod, false).is_empty();
        if accepted || (work_pending && self.st.resize_in_progress.is_none()) {
            if self.st.resize_in_progress.is_none() {
                // Work left by an earlier kubelet process: no event.
                let _ = self.set_resize_in_progress();
            }
            // Publish accepted allocation and `PodResizeInProgress` BEFORE any
            // runtime RPC or container kill so clients observe in-flight resizes.
            Box::pin(self.write_status(false)).await.ok();
            if self.removed {
                return ResizeSync::default();
            }
        }

        // Upstream order: shrink volumes (frees memory), cgroups, grow volumes.
        // A failure stops the rest until the next sync.
        let mut error = volume_error;
        if error.is_none() {
            let limits = pod_desired.as_ref().filter(|_| pod_needs_actuation);
            let limits = limits.zip(pod_actuated.as_ref());
            error = Box::pin(self.memory_in_use(&rt, &pod, &ctrs_to_actuate, limits)).await;
        }
        if error.is_none() {
            error = self.actuate_volumes(&pod, true).await;
        }
        let (mut desired_pod_lim, mut applied_pod_lim) = (None, None);
        if error.is_none() && pod_needs_actuation {
            (error, desired_pod_lim, applied_pod_lim) = self
                .actuate_pod_grow(&rt, pod_desired.as_ref(), pod_actuated.as_ref())
                .await;
        }

        let mut killed = false;
        if error.is_none() {
            let (k, e) = self
                .actuate_resize_containers(&rt, &pod, &ctrs_to_actuate)
                .await;
            killed = k;
            error = e;
        }

        if error.is_none() && !killed && pod_needs_actuation {
            error = self
                .actuate_pod_shrink(&rt, pod_desired.as_ref(), desired_pod_lim, applied_pod_lim)
                .await;
        }

        if error.is_none() && !killed {
            error = self.actuate_volumes(&pod, false).await;
        }

        // Gate initial container startup if required pod-level parent cgroup
        // limits have never been successfully applied to the runtime.
        let initial_pod_cgroup_error = if supported
            && pod_desired.is_some()
            && self.sh.alloc.pod_level_actuated(&self.uid).is_none()
        {
            Some(
                error
                    .clone()
                    .unwrap_or_else(|| "pod-level cgroup limits not applied".to_owned()),
            )
        } else {
            None
        };

        self.finalize_resize_status(&pod, groups, killed, error)
            .await;
        ResizeSync {
            killed,
            initial_pod_cgroup_error,
        }
    }

    /// Upstream `validateMemoryResizeAction`: why nothing is changed yet, a
    /// memory limit to lower is not above what is in use. `pod_limits` are the
    /// pod-level ones wanted and set.
    async fn memory_in_use(
        &self,
        rt: &Arc<E::Runtime>,
        pod: &PodObj,
        targets: &[ResizeTarget],
        pod_limits: Option<(&ContainerAlloc, &ContainerAlloc)>,
    ) -> Option<String> {
        // Those are stopped first; the rest waits for the next sync.
        if targets.iter().any(resize_restarts) {
            return None;
        }
        let pod_limit =
            pod_limits.and_then(|(new, old)| lowered_limit(memory_max(new)?, memory_max(old)?));
        let lowered: Vec<(&str, &String, u64)> = targets
            .iter()
            .filter_map(|(c, cur, _, _, set)| {
                let new = container_resource_limits(c, pod.spec.resources.as_deref()).ok()?;
                let limit = lowered_limit(new.memory_max, memory_max(set.as_ref()?)?)?;
                Some((c.name.as_str(), &cur.id, limit))
            })
            .collect();
        if pod_limit.is_none() && lowered.is_empty() {
            return None;
        }
        let ids: Vec<String> = lowered.iter().map(|(_, id, _)| (*id).clone()).collect();
        let usage = rt.pod_memory_usage(&self.uid, &ids).await?;
        let mut errors = Vec::new();
        if let Some(limit) = pod_limit.filter(|limit| usage.pod >= *limit) {
            errors.push(format!(
                "attempting to set pod memory limit ({limit}) below current usage ({})",
                usage.pod
            ));
        }
        for (name, id, limit) in lowered {
            let used = usage.containers.iter().find(|(of, _)| of == id);
            if let Some((_, used)) = used.filter(|(_, used)| *used >= limit) {
                errors.push(format!(
                    "attempting to set container {name:?} memory limit ({limit}) below current \
                     usage ({used})"
                ));
            }
        }
        let errors = match errors.as_slice() {
            [] => return None,
            [one] => one.clone(),
            several => format!("[{}]", several.join(", ")),
        };
        Some(format!("cannot decrease memory limits: {errors}"))
    }

    async fn collect_resize_containers(
        &self,
        pod: &PodObj,
        groups: &HashMap<String, Incarnations>,
        supported: bool,
        pod_desired: Option<&ContainerAlloc>,
        pod_actuated: Option<&ContainerAlloc>,
    ) -> Vec<ResizeTarget> {
        let mut out = Vec::new();
        for c in pod.spec.init_containers.iter().chain(app_containers(pod)) {
            if let Some(old_id) = self.sh.alloc.resize_restart_id(&self.uid, &c.name) {
                if groups
                    .get(&c.name)
                    .and_then(|g| g.current.as_ref())
                    .is_some_and(|cur| cur.id != old_id && cur.started_ns > 0)
                {
                    let uid = self.uid.clone();
                    let cname = c.name.clone();
                    drop(
                        self.sh
                            .blocking(move |sh| sh.alloc.clear_resize_restart(&uid, &cname))
                            .await,
                    );
                }
            }
            if !supported {
                continue;
            }
            let Some(cur) = groups
                .get(&c.name)
                .and_then(|g| g.current.as_ref())
                .filter(|x| x.is_running())
            else {
                continue;
            };
            let desired = ContainerAlloc::of(&c.resources);
            let eff_desired = desired.effective_with_pod(pod_desired);
            let actuated = self.sh.alloc.actuated(&self.uid, &c.name);
            let eff_actuated = self
                .st
                .effective_actuated
                .get(&cur.id)
                .cloned()
                .or_else(|| {
                    actuated
                        .as_ref()
                        .map(|a| a.effective_with_pod(pod_actuated))
                });
            let dirty = self.sh.alloc.is_actuation_dirty(&self.uid, &c.name);
            if !dirty && eff_actuated.as_ref().is_some_and(|a| eff_desired.same(a)) {
                continue;
            }
            out.push((c.clone(), cur.clone(), desired, eff_desired, eff_actuated));
        }
        // Order decreases before increases so sibling containers / parent cgroup
        // never transiently exceed parent limits (upstream `markContainerForUpdate`).
        out.sort_by_key(|(_, _, _, eff_desired, eff_actuated)| {
            let Some(cur) = eff_actuated.as_ref() else {
                return 1u8;
            };
            let dec = |d: Option<&rk_api_meta::Quantity>, c: Option<&rk_api_meta::Quantity>| match (
                d.and_then(rk_api_meta::Quantity::as_nanos_i128),
                c.and_then(rk_api_meta::Quantity::as_nanos_i128),
            ) {
                (Some(dv), Some(cv)) => dv < cv,
                _ => false,
            };
            u8::from(
                !(dec(eff_desired.memory_limit.as_ref(), cur.memory_limit.as_ref())
                    || dec(eff_desired.cpu_limit.as_ref(), cur.cpu_limit.as_ref())
                    || dec(eff_desired.cpu_request.as_ref(), cur.cpu_request.as_ref())),
            )
        });
        out
    }

    async fn actuate_pod_grow(
        &self,
        rt: &Arc<E::Runtime>,
        pod_desired: Option<&ContainerAlloc>,
        pod_actuated: Option<&ContainerAlloc>,
    ) -> (
        Option<String>,
        Option<crate::runtime::ResourceLimits>,
        Option<crate::runtime::ResourceLimits>,
    ) {
        let Some(pd) = pod_desired else {
            return (None, None, None);
        };
        let target = match pod_resource_limits(&pd.requirements()) {
            Ok(t) => t,
            Err(e) => return (Some(e.detail().to_owned()), None, None),
        };
        let Some(pre) = pod_grow_target(pod_actuated, target) else {
            return (None, Some(target), None);
        };
        let sent = self.pod_limits(pre);
        match rt.update_pod_resources(&self.uid, &sent).await {
            Ok(()) => {
                // Defer `set_pod_level_actuated` to `actuate_pod_shrink` (after
                // container updates/restarts succeed) so containers inheriting
                // pod-level limits keep observing the prior `pod_actuated` until
                // their own cgroups converge.
                (None, Some(target), Some(pre))
            }
            Err(e) => {
                let clear = e.kind() != ErrorKind::Invalid;
                let uid = self.uid.clone();
                drop(
                    self.sh
                        .blocking(move |sh| sh.alloc.invalidate_pod_actuated(&uid, clear))
                        .await,
                );
                (Some(e.detail().to_owned()), Some(target), None)
            }
        }
    }

    /// Applies the containers' new limits. The ones whose `resizePolicy`
    /// demands a restart are stopped first, together.
    async fn actuate_resize_containers(
        &mut self,
        rt: &Arc<E::Runtime>,
        pod: &Arc<PodObj>,
        ctrs: &[ResizeTarget],
    ) -> (bool, Option<String>) {
        let mut error: Option<String> = None;
        let (restarts, updates): (Vec<_>, Vec<_>) = ctrs.iter().partition(|t| resize_restarts(t));
        let mut kills = Vec::new();
        for (c, cur, ..) in restarts {
            let uid = self.uid.clone();
            let cname = c.name.clone();
            let old_id = cur.id.clone();
            if let Err(e) = self
                .sh
                .blocking(move |sh| sh.alloc.record_resize_restart(&uid, &cname, &old_id))
                .await
            {
                error = Some(e.detail().to_owned());
                continue;
            }
            self.st.spec_changed.insert(cur.id.clone());
            // F340-R3-5: the replacement is in the journal before the
            // stop; until it is, nothing is stopped (retried next sync).
            if !self.persist_replacement(cur, true).await {
                continue;
            }
            self.sh.probes.stop(&cur.id);
            kills.push(SingleKill {
                info: cur.clone(),
                message: format!("Container {} resize requires restart", c.name),
                grace: pod_grace(pod),
                hooks: true,
                mark_unready: true,
            });
        }
        let killed = !kills.is_empty();
        self.kill_together(pod, kills).await;
        for (c, cur, desired, eff_desired, _) in updates {
            let limits = match self.container_limits(c, pod) {
                Ok(l) => l,
                Err(e) => {
                    error = Some(e.detail().to_owned());
                    continue;
                }
            };
            match rt.update_container_resources(&cur.id, &limits).await {
                Ok(()) => {
                    self.st
                        .effective_actuated
                        .insert(cur.id.clone(), eff_desired.clone());
                    let uid = self.uid.clone();
                    let cname = c.name.clone();
                    let desired_owned = desired.clone();
                    if let Err(e) = self
                        .sh
                        .blocking(move |sh| sh.alloc.set_actuated(&uid, &cname, desired_owned))
                        .await
                    {
                        error = Some(e.detail().to_owned());
                    }
                }
                Err(e) => {
                    let clear = e.kind() != ErrorKind::Invalid;
                    if clear {
                        self.st.effective_actuated.remove(&cur.id);
                    }
                    let uid = self.uid.clone();
                    let cname = c.name.clone();
                    drop(
                        self.sh
                            .blocking(move |sh| sh.alloc.invalidate_actuated(&uid, &cname, clear))
                            .await,
                    );
                    error = Some(e.detail().to_owned());
                }
            }
        }
        (killed, error)
    }

    async fn actuate_pod_shrink(
        &self,
        rt: &Arc<E::Runtime>,
        pod_desired: Option<&ContainerAlloc>,
        desired_pod_lim: Option<crate::runtime::ResourceLimits>,
        applied_pod_lim: Option<crate::runtime::ResourceLimits>,
    ) -> Option<String> {
        let (Some(pd), Some(target)) = (pod_desired, desired_pod_lim) else {
            return None;
        };
        if applied_pod_lim == Some(target) {
            let uid = self.uid.clone();
            let pd_owned = pd.clone();
            return self
                .sh
                .blocking(move |sh| sh.alloc.set_pod_level_actuated(&uid, pd_owned))
                .await
                .err()
                .map(|e| e.detail().to_owned());
        }
        let sent = self.pod_limits(target);
        match rt.update_pod_resources(&self.uid, &sent).await {
            Ok(()) => {
                let uid = self.uid.clone();
                let pd_owned = pd.clone();
                self.sh
                    .blocking(move |sh| sh.alloc.set_pod_level_actuated(&uid, pd_owned))
                    .await
                    .err()
                    .map(|e| e.detail().to_owned())
            }
            Err(e) => {
                let clear = e.kind() != ErrorKind::Invalid;
                let uid = self.uid.clone();
                drop(
                    self.sh
                        .blocking(move |sh| sh.alloc.invalidate_pod_actuated(&uid, clear))
                        .await,
                );
                Some(e.detail().to_owned())
            }
        }
    }

    async fn finalize_resize_status(
        &mut self,
        pod: &PodObj,
        groups: &HashMap<String, Incarnations>,
        killed: bool,
        error: Option<String>,
    ) {
        if let Some(e) = error {
            let prev = self.st.resize_in_progress.take();
            let generation = self.resize_generation(prev.as_ref());
            let cond = self.resize_condition(IN_PROGRESS, prev.as_ref(), "Error", &e, generation);
            if prev.as_ref().is_none_or(|p| p.message != e) {
                let msg = resize_message("Pod resize error", pod, generation, &e);
                self.record("", EventType::Warning, "ResizeError", &msg)
                    .await;
            }
            self.st.resize_in_progress = Some(cond);
        } else if !killed && self.all_actuated(groups) {
            self.mark_resize_completed().await;
        }
    }

    /// Upstream `IsPodResizeInProgress` (negated): no resize restart is owed,
    /// pod-level resources (if any) are cleanly actuated, and every running
    /// container cleanly matches its allocated resources.
    fn all_actuated(&self, groups: &HashMap<String, Incarnations>) -> bool {
        if self.sh.alloc.has_resize_restart(&self.uid) {
            return false;
        }
        let pod = &self.pod;
        if !self.volumes_to_resize(pod, false).is_empty() {
            return false;
        }
        if let Some(pd) =
            crate::pod_resources::effective_pod_cgroup_alloc(pod, self.st.pod_alloc.as_ref())
        {
            if self.sh.alloc.is_pod_actuation_dirty(&self.uid)
                || self
                    .sh
                    .alloc
                    .pod_level_actuated(&self.uid)
                    .is_none_or(|a| !a.same(&pd))
            {
                return false;
            }
        }
        let containers = pod.spec.init_containers.iter().chain(app_containers(pod));
        containers
            .filter(|c| {
                groups
                    .get(&c.name)
                    .and_then(|g| g.current.as_ref())
                    .is_some_and(ContainerInfo::is_running)
            })
            .all(|c| {
                !self.sh.alloc.is_actuation_dirty(&self.uid, &c.name)
                    && self
                        .sh
                        .alloc
                        .actuated(&self.uid, &c.name)
                        .is_some_and(|a| a.same(&ContainerAlloc::of(&c.resources)))
            })
    }

    /// Before the status is generated: a pod being stopped has no pending
    /// resize, and one without a running container none in progress
    /// (upstream v1.38 `determinePodResizeStatus`).
    pub(super) fn settle_resize(
        &mut self,
        groups: &HashMap<String, Incarnations>,
        terminating: bool,
    ) {
        if !terminating {
            return;
        }
        if self.st.resize_pending.take().is_some() {
            self.sh.alloc.cancel_pending_resize(&self.uid);
        }
        let running = groups
            .values()
            .filter_map(|g| g.current.as_ref())
            .any(ContainerInfo::is_running);
        if !running {
            self.st.resize_in_progress = None;
        }
    }

    /// `Pod.status.resources` of a pod with `spec.resources`.
    pub(super) fn pod_status_resources(
        &self,
        pod: &v1::Pod,
        running: bool,
    ) -> Option<Box<v1::ResourceRequirements>> {
        let actuated = (running && self.sh.deps.runtime.supports_resource_update())
            .then(|| self.sh.alloc.pod_level_actuated(&self.uid))
            .flatten();
        let allocated = self.st.pod_alloc.as_ref();
        let r = crate::pod_resources::effective_pod_resources(pod, allocated, actuated.as_ref());
        Some(Box::new(r))
    }

    /// The memory-backed `emptyDir`s whose size cap is not the allocated one
    /// yet, with the new cap; those to shrink first when `shrink`.
    fn volumes_to_resize(&self, pod: &v1::Pod, shrink: bool) -> Vec<(String, u64)> {
        let mut volumes =
            crate::volumes_empty_dir::memory_limits(pod, self.facts().node_memory_bytes);
        volumes.retain(|(name, bytes)| {
            self.st
                .volume_sizes
                .get(name)
                .is_some_and(|now| if shrink { bytes < now } else { bytes != now })
        });
        volumes
    }

    /// Resizes the mounted memory-backed `emptyDir`s in place (upstream
    /// `resizeMemoryBackedVolumes`): shrinks before the containers' limits
    /// change, everything left after. Returns the first failure.
    async fn actuate_volumes(&mut self, pod: &v1::Pod, shrink: bool) -> Option<String> {
        let mut error = None;
        for (name, bytes) in self.volumes_to_resize(pod, shrink) {
            if let Err(e) = self.resize_volume(&name, bytes).await {
                error.get_or_insert_with(|| resize_volume_error(&name, &e));
            }
        }
        error
    }

    async fn resize_volume(&mut self, name: &str, bytes: u64) -> crate::error::Result<()> {
        let (uid, volume) = (self.uid.clone(), name.to_owned());
        self.sh
            .blocking(move |sh| sh.deps.volumes.resize_memory_volume(&uid, &volume, bytes))
            .await?;
        self.st.volume_sizes.insert(name.to_owned(), bytes);
        Ok(())
    }

    /// Sizes the volumes this process has not sized yet: just mounted, or by
    /// an earlier kubelet process. That one's resize may still be in progress
    /// (then its failure is returned); else a volume that cannot shrink to
    /// its cap because of what is in it is no resize, only tried again.
    async fn adopt_volume_sizes(&mut self, pod: &v1::Pod) -> Option<String> {
        let mut volumes =
            crate::volumes_empty_dir::memory_limits(pod, self.facts().node_memory_bytes);
        volumes.retain(|(name, _)| !self.st.volume_sizes.contains_key(name));
        let mut error = None;
        for (name, bytes) in volumes {
            if let Err(e) = self.resize_volume(&name, bytes).await {
                error.get_or_insert_with(|| resize_volume_error(&name, &e));
            }
        }
        error.filter(|_| self.st.resize_in_progress.is_some())
    }

    pub(super) async fn finish_completed_resize(&mut self) {
        if self.st.resize_in_progress.is_none() {
            return;
        }
        // F340-R4-5: merged whole and durable before it decides anything
        // ([`Self::observe`]).
        if let Ok(after) = self.observe(true).await {
            if self.all_actuated(&after) {
                self.mark_resize_completed().await;
            }
        }
    }
}

/// Whether a changed resource's `resizePolicy` demands a restart.
fn resize_restarts((c, _, _, wanted, set): &ResizeTarget) -> bool {
    let restart = |res: &str| {
        c.resize_policy
            .iter()
            .any(|p| p.resource_name == res && p.restart_policy == "RestartContainer")
    };
    set.as_ref().is_some_and(|set| {
        (!wanted.same_cpu(set) && restart("cpu")) || (!wanted.same_memory(set) && restart("memory"))
    })
}

/// The memory limit of `alloc` in bytes, 0 without one.
fn memory_max(alloc: &ContainerAlloc) -> Option<u64> {
    let limits = pod_resource_limits(&alloc.requirements()).ok()?;
    Some(limits.memory_max)
}

/// `new` when it is stricter than `old`; 0 is no limit.
fn lowered_limit(new: u64, old: u64) -> Option<u64> {
    (new > 0 && (old == 0 || new < old)).then_some(new)
}

fn resize_volume_error(name: &str, e: &crate::error::Error) -> String {
    format!("failed to resize volume {name}: {}", e.detail())
}

/// Computes the parent-cgroup limits to apply BEFORE child containers when
/// growing (or initializing) pod-level `spec.resources`, or `None` when every
/// dimension is shrinking or unchanged.
fn pod_grow_target(
    pod_actuated: Option<&ContainerAlloc>,
    target: crate::runtime::ResourceLimits,
) -> Option<crate::runtime::ResourceLimits> {
    let Some(cur_pa) = pod_actuated else {
        return Some(target);
    };
    let Ok(cur_lim) = pod_resource_limits(&cur_pa.requirements()) else {
        return Some(target);
    };
    let grew_mem = cur_lim.memory_max > 0
        && (target.memory_max == 0 || target.memory_max > cur_lim.memory_max);
    let grew_cpu = cur_lim.cpu_quota_us > 0
        && (target.cpu_quota_us == 0 || target.cpu_quota_us > cur_lim.cpu_quota_us);
    let grew_shares = target.cpu_shares > cur_lim.cpu_shares;
    if !(grew_mem || grew_cpu || grew_shares) {
        return None;
    }
    Some(crate::runtime::ResourceLimits {
        memory_max: if grew_mem {
            target.memory_max
        } else {
            cur_lim.memory_max
        },
        cpu_quota_us: if grew_cpu {
            target.cpu_quota_us
        } else {
            cur_lim.cpu_quota_us
        },
        cpu_period_us: if grew_cpu {
            target.cpu_period_us
        } else {
            cur_lim.cpu_period_us
        },
        pids_max: 0,
        cpu_shares: if grew_shares {
            target.cpu_shares
        } else {
            cur_lim.cpu_shares
        },
    })
}
