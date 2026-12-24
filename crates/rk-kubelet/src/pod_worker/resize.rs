//! In-place pod resize (KEP-1287): allocation, actuation and the
//! `PodResizePending` / `PodResizeInProgress` conditions of one pod.

use std::collections::HashMap;
use std::sync::Arc;

use rk_api_core::core_v1 as v1;

use super::{Incarnations, Kill, Stop, Worker, app_containers, kill_container, resize_message};
use crate::allocation::{ContainerAlloc, REASON_INFEASIBLE, ResizeDecision};
use crate::api::{PodObj, to_time};
use crate::context::KubeletEnv;
use crate::error::ErrorKind;
use crate::events::EventType;
use crate::lifecycle::{container_resource_limits, pod_grace, pod_resource_limits};
use crate::runtime::{ContainerInfo, PodRuntime};

#[derive(Default)]
pub(super) struct ResizeSync {
    pub(super) killed: bool,
    pub(super) initial_pod_cgroup_error: Option<String>,
}

impl<E: KubeletEnv> Worker<E> {
    fn resize_condition(
        &self,
        ty: &str,
        prev: Option<&v1::PodCondition>,
        why: &str,
        msg: &str,
    ) -> v1::PodCondition {
        // Upstream `updatedPodResizeCondition`: the transition time only
        // moves when the reason changes.
        let prev = prev.or_else(|| {
            self.api_pod
                .status
                .conditions
                .iter()
                .find(|c| c.type_ == ty)
        });
        let now = to_time(self.sh.deps.clock.now());
        let (probe, transition) = prev
            .filter(|p| p.reason == why)
            .map_or((now, now), |p| (p.last_probe_time, p.last_transition_time));
        v1::PodCondition {
            type_: ty.to_owned(),
            status: "True".to_owned(),
            observed_generation: self.api_pod.metadata.generation,
            last_probe_time: probe,
            last_transition_time: transition,
            reason: why.to_owned(),
            message: msg.to_owned(),
        }
    }

    /// Refreshes the accepted allocation snapshot from the allocation manager.
    /// `true` when it changed (for example a central deferred-resize retry
    /// admitted the resize between worker syncs).
    fn refresh_allocation(&mut self) -> bool {
        let Some(new_alloc) = self.sh.alloc.allocated(&self.uid) else {
            return false;
        };
        let new_pod = self.sh.alloc.pod_level_alloc(&self.uid);
        let alloc_changed = match &self.st.alloc {
            Some(old) => !crate::allocation::same_alloc(old, &new_alloc),
            None => true,
        };
        let pod_changed =
            !crate::allocation::same_opt_alloc(self.st.pod_alloc.as_ref(), new_pod.as_ref());
        if !alloc_changed && !pod_changed {
            return false;
        }
        self.st.alloc = Some(new_alloc);
        self.st.pod_alloc = new_pod;
        // Accepted resource allocations changed without necessarily changing
        // metadata.generation; invalidate volume refresh stamp so downward API
        // `resourceFieldRef` files re-materialise.
        self.st.volume_refresh_stamp = None;
        self.reproject();
        true
    }

    async fn mark_resize_accepted(&mut self) {
        self.st.resize_pending = None;
        self.st.resize_in_progress =
            Some(self.resize_condition("PodResizeInProgress", None, "", ""));
        let msg = resize_message("Pod resize started", &self.pod, "");
        self.record("", EventType::Normal, "ResizeStarted", &msg)
            .await;
    }

    /// Step 1 of [`Self::sync_resize`]: asks the allocation manager whether
    /// the desired (API) resources may replace the allocation and records
    /// the outcome (`PodResizePending` / `PodResizeInProgress`, events).
    /// Returns `true` when a resize was newly accepted (so the caller
    /// publishes `PodResizeInProgress` and `allocatedResources` before any
    /// runtime RPC).
    async fn allocate_resize(&mut self, supported: bool) -> bool {
        let api_pod = Arc::clone(&self.api_pod);
        match self
            .sh
            .blocking(move |sh| sh.alloc.resize(&api_pod, supported))
            .await
        {
            ResizeDecision::Unchanged => {
                if self.refresh_allocation() {
                    self.mark_resize_accepted().await;
                    true
                } else {
                    self.st.resize_pending = None;
                    false
                }
            }
            ResizeDecision::Accepted => {
                let _ = self.refresh_allocation();
                self.mark_resize_accepted().await;
                true
            }
            ResizeDecision::Pending { reason, message } => {
                let accepted_elsewhere = self.refresh_allocation();
                if accepted_elsewhere {
                    self.st.resize_in_progress =
                        Some(self.resize_condition("PodResizeInProgress", None, "", ""));
                    let msg = resize_message("Pod resize started", &self.pod, "");
                    self.record("", EventType::Normal, "ResizeStarted", &msg)
                        .await;
                }
                let prev = self.st.resize_pending.take();
                let cond =
                    self.resize_condition("PodResizePending", prev.as_ref(), reason, &message);
                let changed = prev.as_ref().is_none_or(|p| {
                    p.reason != cond.reason || p.observed_generation != cond.observed_generation
                });
                self.st.resize_pending = Some(cond);
                if changed {
                    let ev = if reason == REASON_INFEASIBLE {
                        "ResizeInfeasible"
                    } else {
                        "ResizeDeferred"
                    };
                    let msg =
                        resize_message(&format!("Pod resize {reason}"), &self.api_pod, &message);
                    self.record("", EventType::Warning, ev, &msg).await;
                }
                accepted_elsewhere
            }
            ResizeDecision::Error(e) => {
                // Checkpoint write failed: allocation was rolled back and NOT
                // acknowledged; surface an error event and retry on next sync.
                let msg = resize_message("Pod resize checkpoint error", &self.api_pod, &e);
                self.record("", EventType::Warning, "ResizeError", &msg)
                    .await;
                false
            }
        }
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
        let accepted = self.allocate_resize(supported).await;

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
        let work_pending =
            (pod_needs_actuation && !is_initial_pod_cgroup) || !ctrs_to_actuate.is_empty();
        if accepted || (work_pending && self.st.resize_in_progress.is_none()) {
            if self.st.resize_in_progress.is_none() {
                self.st.resize_in_progress =
                    Some(self.resize_condition("PodResizeInProgress", None, "", ""));
            }
            // Publish accepted allocation and `PodResizeInProgress` BEFORE any
            // runtime RPC or container kill so clients observe in-flight resizes.
            Box::pin(self.write_status(false)).await.ok();
            if self.removed {
                return ResizeSync::default();
            }
        }

        let (mut error, desired_pod_lim, applied_pod_lim) = if pod_needs_actuation {
            self.actuate_pod_grow(&rt, pod_desired.as_ref(), pod_actuated.as_ref())
                .await
        } else {
            (None, None, None)
        };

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

    async fn collect_resize_containers(
        &self,
        pod: &PodObj,
        groups: &HashMap<String, Incarnations>,
        supported: bool,
        pod_desired: Option<&ContainerAlloc>,
        pod_actuated: Option<&ContainerAlloc>,
    ) -> Vec<(
        v1::Container,
        ContainerInfo,
        ContainerAlloc,
        ContainerAlloc,
        Option<ContainerAlloc>,
    )> {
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
        match rt.update_pod_resources(&self.uid, &pre).await {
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

    async fn actuate_resize_containers(
        &mut self,
        rt: &Arc<E::Runtime>,
        pod: &PodObj,
        ctrs: &[(
            v1::Container,
            ContainerInfo,
            ContainerAlloc,
            ContainerAlloc,
            Option<ContainerAlloc>,
        )],
    ) -> (bool, Option<String>) {
        let host = self.probe_host();
        let (mut killed, mut error): (bool, Option<String>) = (false, None);
        for (c, cur, desired, eff_desired, eff_actuated) in ctrs {
            let restart = |res: &str| {
                c.resize_policy
                    .iter()
                    .any(|p| p.resource_name == res && p.restart_policy == "RestartContainer")
            };
            let needs_restart = eff_actuated.as_ref().is_some_and(|act| {
                (!eff_desired.same_cpu(act) && restart("cpu"))
                    || (!eff_desired.same_memory(act) && restart("memory"))
            });
            if needs_restart {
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
                let msg = format!("Container {} resize requires restart", c.name);
                let how = Kill {
                    stop: Stop::graceful(pod_grace(pod), true),
                    ordering: None,
                    marks: Some(&self.st.kill_marks),
                    mark_unready: true,
                };
                let _stopped = kill_container(&self.sh, pod, cur, &msg, &host, how).await;
                killed = true;
                continue;
            }
            let limits = match container_resource_limits(c, pod.spec.resources.as_deref()) {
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
        match rt.update_pod_resources(&self.uid, &target).await {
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
            let cond = self.resize_condition("PodResizeInProgress", prev.as_ref(), "Error", &e);
            if prev.as_ref().is_none_or(|p| p.message != e) {
                let msg = resize_message("Pod resize error", pod, &e);
                self.record("", EventType::Warning, "ResizeError", &msg)
                    .await;
            }
            self.st.resize_in_progress = Some(cond);
        } else if !killed
            && self.all_actuated(groups)
            && self.st.resize_in_progress.take().is_some()
        {
            let msg = resize_message("Pod resize completed", pod, "");
            self.record("", EventType::Normal, "ResizeCompleted", &msg)
                .await;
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

    pub(super) async fn finish_completed_resize(&mut self) {
        if self.st.resize_in_progress.is_none() {
            return;
        }
        // F340-R4-5: merged whole and durable before it decides anything
        // ([`Self::observe`]).
        if let Ok(after) = self.observe(true).await {
            if self.all_actuated(&after) {
                self.st.resize_in_progress = None;
                let msg = resize_message("Pod resize completed", &self.pod, "");
                self.record("", EventType::Normal, "ResizeCompleted", &msg)
                    .await;
            }
        }
    }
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
