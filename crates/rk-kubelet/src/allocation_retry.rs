//! Central priority-ordered queue for deferred in-place pod resizes.
//!
//! Upstream Kubernetes retries deferred resizes through the allocation
//! manager's pending-resize queue instead of letting each pod worker race its
//! own resync timer. The queue compares pending resizes deterministically:
//!
//! 1. non-increasing resizes first;
//! 2. higher `spec.priority` first (`None` = 0);
//! 3. a pod that may preempt before a `preemptionPolicy: Never` one, so the
//!    capacity the scheduler freed for it is not taken by its equal;
//! 4. QoS class: `Guaranteed` > `Burstable` > `BestEffort`;
//! 5. oldest `PodResizePending` transition first, then pod UID.
//!
//! Retries run under the allocation manager lock whenever resources are
//! released or a shrink is accepted, and a slow safety-net timer bounds any
//! missed wake. Accepted resizes update the allocation/checkpoint and wake the
//! owning pod worker so it publishes status and actuates the new resources.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rk_api_core::core_v1 as v1;

use crate::allocation::{
    AllocationManager, ContainerAlloc, PodAlloc, REASON_DEFERRED, REASON_INFEASIBLE, Rejection,
    ResizeDecision, State, UNSUPPORTED_MESSAGE, VolumeLimits, pod_alloc_of, pod_level_alloc_of,
    same_alloc, same_opt_alloc, same_volume_limits, try_pod_requests,
    update_pod_from_allocation_with_pod_level, validate_pod_quantities, volume_limits_of,
};
use crate::api::PodObj;
use crate::error::Result;

/// Slow safety-net retry interval for pending resizes (resource releases,
/// shrink acceptances and pod termination retry immediately).
pub(crate) const PENDING_RESIZE_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// QoS ordering used by the deferred-resize comparator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum QosRank {
    /// BestEffort.
    BestEffort = 0,
    /// Burstable.
    Burstable = 1,
    /// Guaranteed.
    Guaranteed = 2,
}

impl QosRank {
    fn of(pod: &v1::Pod) -> Self {
        match rk_api_core::validation::get_pod_qos(pod) {
            "Guaranteed" => Self::Guaranteed,
            "Burstable" => Self::Burstable,
            _ => Self::BestEffort,
        }
    }
}

/// The allocation a pod's spec asks for.
#[derive(Clone, Debug)]
pub(crate) struct Desired {
    /// Container resources.
    pub(crate) alloc: PodAlloc,
    /// Pod-level resources (`spec.resources`).
    pub(crate) pod: Option<ContainerAlloc>,
    /// Memory-backed `emptyDir` limits.
    pub(crate) volumes: VolumeLimits,
    /// Aggregate `(cpu milli, memory bytes)` requests.
    pub(crate) requests: (i64, i64),
    /// `metadata.generation` of the spec.
    pub(crate) generation: i64,
}

impl Desired {
    fn of(pod: &v1::Pod) -> std::result::Result<Self, Rejection> {
        validate_pod_quantities(pod)?;
        Ok(Self {
            alloc: pod_alloc_of(pod),
            pod: pod_level_alloc_of(pod),
            volumes: volume_limits_of(pod),
            requests: try_pod_requests(pod)?,
            generation: pod.metadata.generation,
        })
    }
}

/// One deferred resize waiting for node capacity.
#[derive(Clone, Debug)]
pub(crate) struct PendingResize {
    /// Pod UID.
    pub(crate) uid: String,
    /// `spec.priority`, defaulting to 0.
    pub(crate) priority: i32,
    /// `spec.preemptionPolicy` is not `Never`.
    pub(crate) can_preempt: bool,
    /// Pod QoS class.
    pub(crate) qos: QosRank,
    /// Whether the resize decreases or does not increase requested resources.
    pub(crate) is_non_increasing: bool,
    /// Transition time of the `PodResizePending` condition.
    pub(crate) deferred_since: Instant,
    /// What the pod asks for.
    pub(crate) desired: Desired,
}

impl PendingResize {
    fn new(
        uid: String,
        pod: &Arc<PodObj>,
        desired: Desired,
        is_non_increasing: bool,
        deferred_since: Instant,
    ) -> Self {
        Self {
            uid,
            priority: pod.spec.priority.unwrap_or(0),
            can_preempt: pod.spec.preemption_policy.as_deref() != Some("Never"),
            qos: QosRank::of(&pod.0),
            is_non_increasing,
            deferred_since,
            desired,
        }
    }

    /// Deterministic retry order (ascending sort: first entry wins).
    fn compare(a: &Self, b: &Self) -> Ordering {
        b.is_non_increasing
            .cmp(&a.is_non_increasing)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| b.can_preempt.cmp(&a.can_preempt))
            .then_with(|| b.qos.cmp(&a.qos))
            .then_with(|| a.deferred_since.cmp(&b.deferred_since))
            .then_with(|| a.uid.cmp(&b.uid))
    }
}

type ResizeWakeCallback = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Default)]
struct ResizeCallbacks {
    accepted: Option<ResizeWakeCallback>,
    reevaluated: Option<ResizeWakeCallback>,
}

/// Callbacks told about the outcome of a central resize retry.
#[derive(Default)]
pub(crate) struct ResizeWaker(Mutex<ResizeCallbacks>);

impl core::fmt::Debug for ResizeWaker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResizeWaker")
    }
}

impl ResizeWaker {
    fn lock(&self) -> MutexGuard<'_, ResizeCallbacks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn accepted(&self, uids: &[String]) {
        let cb = self.lock().accepted.clone();
        if let Some(cb) = cb {
            uids.iter().for_each(|uid| cb(uid));
        }
    }

    fn reevaluated(&self, uids: &[String]) {
        let cb = self.lock().reevaluated.clone();
        if let Some(cb) = cb {
            uids.iter().for_each(|uid| cb(uid));
        }
    }
}

/// Whether the desired aggregate requests do not increase over the current
/// allocation.
fn is_non_increasing(
    pod: &Arc<PodObj>,
    cur_alloc: &PodAlloc,
    cur_pod: Option<&ContainerAlloc>,
    desired: (i64, i64),
) -> bool {
    let projected = update_pod_from_allocation_with_pod_level(pod, cur_alloc, cur_pod);
    let Ok((cur_cpu, cur_mem)) = try_pod_requests(&projected) else {
        return false;
    };
    desired.0 <= cur_cpu && desired.1 <= cur_mem
}

/// Whether `desired` are the accepted volume limits of `uid` (unknown ones,
/// from before they were recorded, never count as a change).
fn volumes_unchanged(st: &State, uid: &str, desired: &VolumeLimits) -> bool {
    st.volume_limits
        .get(uid)
        .is_none_or(|cur| same_volume_limits(cur, desired))
}

/// Sets or (`None`) removes `uid`'s entry.
fn put<T>(map: &mut BTreeMap<String, T>, uid: &str, value: Option<T>) {
    match value {
        Some(v) => {
            map.insert(uid.to_owned(), v);
        }
        None => {
            map.remove(uid);
        }
    }
}

/// Queues `uid`'s resize, keeping since when it is deferred.
fn record_pending(
    st: &mut State,
    uid: &str,
    pod: &Arc<PodObj>,
    desired: Desired,
    non_increasing: bool,
) {
    let deferred_since = st
        .pending_resizes
        .get(uid)
        .map_or_else(Instant::now, |p| p.deferred_since);
    st.pending_resizes.insert(
        uid.to_owned(),
        PendingResize::new(uid.to_owned(), pod, desired, non_increasing, deferred_since),
    );
}

impl AllocationManager {
    /// Installs the callback used to wake pod workers whose centrally retried
    /// resize was just accepted.
    pub(crate) fn set_resize_waker(&self, waker: ResizeWakeCallback) {
        self.resize_waker.lock().accepted = Some(waker);
    }

    /// Installs the callback told about each deferred resize that a central
    /// retry evaluated again and still found no capacity for (upstream
    /// `ClearSchedulerEvaluationCompletedCondition`).
    pub(crate) fn set_resize_reevaluated(&self, cb: ResizeWakeCallback) {
        self.resize_waker.lock().reevaluated = Some(cb);
    }

    fn notify_resized(&self, uids: &[String]) {
        self.resize_waker.accepted(uids);
    }

    /// Upstream `handlePodResourcesResize`: decides whether the desired
    /// resources (container and pod-level) of an admitted `pod` can become
    /// its allocation. `supported` is whether the runtime can update
    /// resources in place.
    ///
    /// Persisted to `allocated_pods_state` **before** returning
    /// [`ResizeDecision::Accepted`]: on a checkpoint write error the in-memory
    /// allocation is rolled back and [`ResizeDecision::Error`] is returned.
    /// A deferred resize is recorded in the central retry queue; accepting a
    /// resize immediately retries other pending resizes that may now fit.
    pub fn resize(&self, pod: &Arc<PodObj>, supported: bool) -> ResizeDecision {
        let (decision, accepted) = {
            let _io = self.io_lock();
            let st = self.lock();
            self.resize_locked(st, pod, supported)
        };
        self.notify_resized(&accepted);
        decision
    }

    fn resize_locked<'a>(
        &'a self,
        mut st: MutexGuard<'a, State>,
        pod: &Arc<PodObj>,
        supported: bool,
    ) -> (ResizeDecision, Vec<String>) {
        let uid = pod.metadata.uid.as_str();
        let Some(cur_alloc) = st.allocated.get(uid).cloned() else {
            st.pending_resizes.remove(uid);
            return (ResizeDecision::Unchanged, Vec::new());
        };
        let cur_pod = st.pod_allocated.get(uid).cloned();
        if same_alloc(&cur_alloc, &pod_alloc_of(pod))
            && same_opt_alloc(cur_pod.as_ref(), pod_level_alloc_of(pod).as_ref())
            && volumes_unchanged(&st, uid, &volume_limits_of(pod))
        {
            st.pending_resizes.remove(uid);
            // Unknown after a kubelet restart: nothing newer is pending.
            if !st.generations.contains_key(uid) {
                let generation = pod.metadata.generation;
                st.generations.insert(uid.to_owned(), generation);
            }
            if st.allocated_dirty {
                let (_st, res) = self.persist_guard(st, true);
                if let Err(e) = res {
                    return (ResizeDecision::Error(e.to_string()), Vec::new());
                }
            }
            return (ResizeDecision::Unchanged, Vec::new());
        }
        let infeasible = |message: String| {
            let decision = ResizeDecision::Pending {
                reason: REASON_INFEASIBLE,
                rejection: REASON_INFEASIBLE.to_owned(),
                message,
            };
            (decision, Vec::new())
        };
        if !supported {
            st.pending_resizes.remove(uid);
            return infeasible(UNSUPPORTED_MESSAGE.to_owned());
        }
        let desired = match Desired::of(pod) {
            Ok(d) => d,
            Err(r) => {
                st.pending_resizes.remove(uid);
                return infeasible(r.message);
            }
        };
        let non_increasing = is_non_increasing(pod, &cur_alloc, cur_pod.as_ref(), desired.requests);
        let (cpu, mem) = desired.requests;
        if let Err(r) = self.fits(&st, uid, cpu, mem, false) {
            record_pending(&mut st, uid, pod, desired, non_increasing);
            let decision = ResizeDecision::Pending {
                reason: REASON_DEFERRED,
                rejection: r.reason,
                message: r.message,
            };
            return (decision, Vec::new());
        }
        let (mut st, res) = self.commit(st, uid, desired.clone());
        if let Err(e) = res {
            record_pending(&mut st, uid, pod, desired, non_increasing);
            return (ResizeDecision::Error(e.to_string()), Vec::new());
        }
        st.pending_resizes.remove(uid);
        let accepted = self.retry_pending_resizes_locked(st).0;
        (ResizeDecision::Accepted, accepted)
    }

    /// Replaces `uid`'s allocation with `desired`, durably. Nothing changed
    /// when the checkpoint cannot be written.
    fn commit<'a>(
        &'a self,
        mut st: MutexGuard<'a, State>,
        uid: &str,
        desired: Desired,
    ) -> (MutexGuard<'a, State>, Result<()>) {
        let Desired {
            alloc,
            pod,
            volumes,
            requests,
            generation,
        } = desired;
        // The volume limits go first: a crash in between re-evaluates the
        // resize, whose other half still differs from the spec.
        let old_volumes = if volumes_unchanged(&st, uid, &volumes) {
            None
        } else {
            let old = st.volume_limits.insert(uid.to_owned(), volumes);
            let (next, res) = self.persist_volume_limits(st);
            st = next;
            if let Err(e) = res {
                put(&mut st.volume_limits, uid, old);
                return (st, Err(e));
            }
            Some(old)
        };
        let old_alloc = st.allocated.insert(uid.to_owned(), alloc);
        let old_pod = st.pod_allocated.remove(uid);
        put(&mut st.pod_allocated, uid, pod);
        let old_admitted = st.admitted.insert(uid.to_owned(), requests);
        let was_dirty = st.allocated_dirty;
        let (mut st, res) = self.persist_guard(st, true);
        if let Err(e) = res {
            put(&mut st.allocated, uid, old_alloc);
            put(&mut st.pod_allocated, uid, old_pod);
            put(&mut st.admitted, uid, old_admitted);
            st.allocated_dirty = was_dirty;
            if let Some(old) = old_volumes {
                put(&mut st.volume_limits, uid, old);
                st = self.persist_volume_limits(st).0;
            }
            return (st, Err(e));
        }
        st.generations.insert(uid.to_owned(), generation);
        (st, Ok(()))
    }

    /// Retries every deferred resize in deterministic priority order,
    /// accepting all that fit after earlier ones consume capacity.
    ///
    /// Returns the number of newly accepted resize allocations. Accepted pod
    /// workers are woken through the installed [`Self::set_resize_waker`]
    /// callback after the state lock is dropped.
    pub fn retry_pending_resizes(&self) -> usize {
        let (accepted, rejected) = {
            let _io = self.io_lock();
            let st = self.lock();
            self.retry_pending_resizes_locked(st)
        };
        let n = accepted.len();
        self.notify_resized(&accepted);
        self.resize_waker.reevaluated(&rejected);
        n
    }

    /// The UIDs whose resize was accepted, and those still short of capacity.
    fn retry_pending_resizes_locked<'a>(
        &'a self,
        mut st: MutexGuard<'a, State>,
    ) -> (Vec<String>, Vec<String>) {
        let (mut accepted, mut rejected) = (Vec::new(), Vec::new());
        if st.pending_resizes.is_empty() {
            return (accepted, rejected);
        }
        let mut pending: Vec<PendingResize> = st.pending_resizes.values().cloned().collect();
        pending.sort_by(PendingResize::compare);
        for PendingResize { uid, desired, .. } in pending {
            let obsolete = st.inactive.contains(&uid)
                || st.allocated.get(&uid).is_none_or(|cur| {
                    same_alloc(cur, &desired.alloc)
                        && same_opt_alloc(st.pod_allocated.get(&uid), desired.pod.as_ref())
                        && volumes_unchanged(&st, &uid, &desired.volumes)
                });
            if obsolete {
                st.pending_resizes.remove(&uid);
                continue;
            }
            let (cpu, mem) = desired.requests;
            if self.fits(&st, &uid, cpu, mem, false).is_err() {
                rejected.push(uid);
                continue;
            }
            let (next, res) = self.commit(st, &uid, desired);
            st = next;
            if res.is_err() {
                break;
            }
            st.pending_resizes.remove(&uid);
            accepted.push(uid);
        }
        (accepted, rejected)
    }

    /// Number of deferred resizes currently awaiting capacity.
    #[must_use]
    pub fn pending_resize_count(&self) -> usize {
        self.lock().pending_resizes.len()
    }

    /// Removes `uid`'s deferred resize from the central retry queue (pod
    /// deletion, terminal transition or revert). Returns whether an entry was
    /// present.
    pub fn cancel_pending_resize(&self, uid: &str) -> bool {
        self.lock().pending_resizes.remove(uid).is_some()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use rk_api_core::core_v1 as v1;
    use rk_api_meta::Quantity;

    use super::*;
    use crate::checkpoint::CheckpointDir;
    use crate::config::NodeResources;

    const GI: i64 = 1 << 30;

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).expect("quantity")
    }

    fn resources(cpu: &str, mem: &str) -> Option<BTreeMap<String, Quantity>> {
        let mut m = BTreeMap::new();
        m.insert("cpu".to_owned(), q(cpu));
        m.insert("memory".to_owned(), q(mem));
        Some(m)
    }

    fn guaranteed(name: &str, cpu: &str, mem: &str) -> v1::Container {
        let r = resources(cpu, mem);
        v1::Container {
            name: name.to_owned(),
            resources: v1::ResourceRequirements {
                requests: r.clone(),
                limits: r,
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        }
    }

    fn burstable(
        name: &str,
        req_cpu: &str,
        req_mem: &str,
        lim_cpu: &str,
        lim_mem: &str,
    ) -> v1::Container {
        let mut req = resources(req_cpu, req_mem).unwrap_or_default();
        let mut lim = resources(lim_cpu, lim_mem).unwrap_or_default();
        if req_cpu.is_empty() {
            req.remove("cpu");
            lim.remove("cpu");
        }
        if req_mem.is_empty() {
            req.remove("memory");
            lim.remove("memory");
        }
        let opt = |m: BTreeMap<String, Quantity>| (!m.is_empty()).then_some(m);
        v1::Container {
            name: name.to_owned(),
            resources: v1::ResourceRequirements {
                requests: opt(req),
                limits: opt(lim),
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        }
    }

    fn best_effort(name: &str) -> v1::Container {
        v1::Container {
            name: name.to_owned(),
            ..v1::Container::default()
        }
    }

    fn pod(uid: &str, priority: Option<i32>, cs: Vec<v1::Container>) -> Arc<PodObj> {
        let mut p = v1::Pod::default();
        p.metadata.uid = uid.to_owned();
        p.metadata.name = uid.to_owned();
        p.spec.priority = priority;
        p.spec.containers = Some(cs);
        Arc::new(crate::api::Typed(p))
    }

    fn mgr(cpu: i64, pods: u32) -> AllocationManager {
        let res = NodeResources {
            cpu_millis: cpu,
            memory_bytes: 4 * GI,
            pods,
            ..NodeResources::default()
        };
        AllocationManager::new(&res, Arc::new(CheckpointDir::in_memory())).unwrap()
    }

    fn pending_entry(
        uid: &str,
        priority: Option<i32>,
        cs: Vec<v1::Container>,
        non_increasing: bool,
        at: Instant,
    ) -> PendingResize {
        let pod = pod(uid, priority, cs);
        let desired = Desired::of(&pod).unwrap();
        PendingResize::new(uid.to_owned(), &pod, desired, non_increasing, at)
    }

    /// Upstream v1.38 `TestSortPendingResizes`: a pod that may preempt goes
    /// before a non-preempting one of the same priority, whatever its QoS,
    /// but never before a higher priority.
    #[test]
    fn a_preempting_pod_goes_before_its_equal() {
        let base = Instant::now();
        let entry = |uid: &str, priority: i32, c: v1::Container, policy: Option<&str>| {
            let mut p = pod(uid, Some(priority), vec![c]);
            Arc::make_mut(&mut p).0.spec.preemption_policy = policy.map(str::to_owned);
            let desired = Desired::of(&p).unwrap();
            PendingResize::new(uid.to_owned(), &p, desired, false, base)
        };
        let small = || burstable("c", "100m", "100Mi", "200m", "200Mi");
        let mut entries = [
            entry(
                "a-never",
                5,
                guaranteed("c", "100m", "100Mi"),
                Some("Never"),
            ),
            entry("z-lower", 5, small(), Some("PreemptLowerPriority")),
            entry("y-unset", 5, small(), None),
            entry("higher-never", 6, small(), Some("Never")),
        ];
        entries.sort_by(PendingResize::compare);
        let order: Vec<&str> = entries.iter().map(|e| e.uid.as_str()).collect();
        assert_eq!(order, ["higher-never", "y-unset", "z-lower", "a-never"]);
    }

    /// Upstream `TestRetryPendingResizes…ClearSchedulerEvaluationCompleted`:
    /// only a central retry that still finds no room reports the pod.
    #[test]
    fn a_retry_without_room_is_reported() {
        let m = mgr(1000, 10);
        let small = guaranteed("c", "100m", "100Mi");
        m.add_pod(&pod("a", None, vec![small.clone()])).unwrap();
        m.add_pod(&pod("b", None, vec![small])).unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&seen);
        m.set_resize_reevaluated(Arc::new(move |uid: &str| {
            sink.lock().unwrap().push(uid.to_owned());
        }));
        let big = pod("a", None, vec![guaranteed("c", "950m", "100Mi")]);
        assert!(matches!(
            m.resize(&big, true),
            ResizeDecision::Pending { .. }
        ));
        assert!(seen.lock().unwrap().is_empty(), "the worker's own attempt");
        assert_eq!(m.retry_pending_resizes(), 0);
        assert_eq!(*seen.lock().unwrap(), ["a"]);
        m.remove_pod("b").unwrap();
        assert_eq!(m.pending_resize_count(), 0, "accepted once b is gone");
        assert_eq!(*seen.lock().unwrap(), ["a"]);
    }

    #[test]
    fn comparator_orders_non_increasing_priority_qos_age_then_uid() {
        let base = Instant::now();
        let older = base + Duration::from_secs(1);
        let newer = base + Duration::from_secs(2);
        let mut entries = [
            pending_entry(
                "z-best-effort",
                Some(0),
                vec![best_effort("c")],
                false,
                newer,
            ),
            pending_entry(
                "a-burstable-newer",
                Some(0),
                vec![burstable("c", "100m", "100Mi", "200m", "200Mi")],
                false,
                newer,
            ),
            pending_entry(
                "burstable-older",
                Some(0),
                vec![burstable("c", "100m", "100Mi", "200m", "200Mi")],
                false,
                older,
            ),
            pending_entry(
                "guaranteed",
                Some(0),
                vec![guaranteed("c", "100m", "100Mi")],
                false,
                newer,
            ),
            pending_entry(
                "high-priority",
                Some(1000),
                vec![burstable("c", "100m", "100Mi", "200m", "200Mi")],
                false,
                newer,
            ),
            pending_entry(
                "non-increasing",
                Some(-100),
                vec![best_effort("c")],
                true,
                newer,
            ),
        ];
        entries.sort_by(PendingResize::compare);
        let order: Vec<&str> = entries.iter().map(|e| e.uid.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "non-increasing",
                "high-priority",
                "guaranteed",
                "burstable-older",
                "a-burstable-newer",
                "z-best-effort",
            ]
        );
    }

    /// Reproduces the upstream `pod-resize-retry-deferred-test-2` shape:
    /// pod1 occupies CPU while pod2 (priority 1000), pod3 (Guaranteed),
    /// pod4 (older Burstable) and pod5 (non-increasing) are deferred.
    /// Deleting pod1 admits the non-increasing pod first, then high-priority
    /// pod2 ahead of Guaranteed pod3, updates allocations/checkpoint and wakes
    /// exactly the accepted workers in order.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn deferred_resize_retry_five_pod_priority_scenario() {
        let m = mgr(2000, 10);
        m.add_pod(&pod("pod1", None, vec![guaranteed("c", "1200m", "100Mi")]))
            .unwrap();
        m.add_pod(&pod(
            "pod2",
            Some(1000),
            vec![guaranteed("c", "100m", "100Mi")],
        ))
        .unwrap();
        m.add_pod(&pod(
            "pod3",
            Some(0),
            vec![guaranteed("c", "100m", "100Mi")],
        ))
        .unwrap();
        m.add_pod(&pod(
            "pod4",
            Some(0),
            vec![burstable("c", "100m", "100Mi", "200m", "200Mi")],
        ))
        .unwrap();
        m.add_pod(&pod(
            "pod5",
            Some(0),
            vec![guaranteed("c", "200m", "100Mi")],
        ))
        .unwrap();

        let p2 = pod("pod2", Some(1000), vec![guaranteed("c", "1000m", "100Mi")]);
        let p3 = pod("pod3", Some(0), vec![guaranteed("c", "900m", "100Mi")]);
        let p4 = pod(
            "pod4",
            Some(0),
            vec![burstable("c", "900m", "100Mi", "900m", "200Mi")],
        );
        let p5 = pod("pod5", Some(0), vec![guaranteed("c", "100m", "100Mi")]);

        // pod4 deferred first (oldest), then p3, p2 and finally manually the
        // non-increasing p5 resize (normal fits accepts a shrink immediately;
        // this reproduces a queued non-increasing entry left pending while
        // capacity is constrained).
        for p in [&p4, &p3, &p2] {
            assert!(matches!(
                m.resize(p, true),
                ResizeDecision::Pending {
                    reason: REASON_DEFERRED,
                    ..
                }
            ));
        }
        let oldest = Instant::now() - Duration::from_secs(60);
        {
            let mut st = m.lock();
            if let Some(entry) = st.pending_resizes.get_mut("pod4") {
                entry.deferred_since = oldest;
            }
            let desired = Desired::of(&p5).unwrap();
            st.pending_resizes.insert(
                "pod5".to_owned(),
                PendingResize::new("pod5".to_owned(), &p5, desired, true, Instant::now()),
            );
        }
        assert_eq!(m.pending_resize_count(), 4);

        let woken = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&woken);
        m.set_resize_waker(Arc::new(move |uid: &str| {
            sink.lock().unwrap().push(uid.to_owned());
        }));

        // Deleting pod1 releases 1200m of CPU. The central retry must pick
        // non-increasing pod5 first, then high-priority pod2; Guaranteed pod3
        // and older Burstable pod4 remain deferred.
        m.remove_pod("pod1").unwrap();
        assert_eq!(
            *woken.lock().unwrap(),
            vec!["pod5".to_owned(), "pod2".to_owned()]
        );
        assert_eq!(m.allocated("pod5").unwrap(), pod_alloc_of(&p5));
        assert_eq!(m.allocated("pod2").unwrap(), pod_alloc_of(&p2));
        assert_eq!(
            m.allocated("pod3").unwrap(),
            pod_alloc_of(&pod(
                "pod3",
                Some(0),
                vec![guaranteed("c", "100m", "100Mi")]
            ))
        );
        assert_eq!(
            m.allocated("pod4").unwrap(),
            pod_alloc_of(&pod(
                "pod4",
                Some(0),
                vec![burstable("c", "100m", "100Mi", "200m", "200Mi")]
            ))
        );
        assert_eq!(m.pending_resize_count(), 2);
        // pod5 dropped 200m -> 100m, pod2 grew 100m -> 1000m: 1000+100+100+100=1300.
        assert_eq!(m.admitted_total().0, 1300);

        // Resource cleanup: reverting pod3 to its allocation removes it from
        // the queue; an infeasible pod4 resize removes it too.
        let p3_reverted = pod("pod3", Some(0), vec![guaranteed("c", "100m", "100Mi")]);
        assert_eq!(m.resize(&p3_reverted, true), ResizeDecision::Unchanged);
        assert_eq!(m.pending_resize_count(), 1);
        assert!(matches!(
            m.resize(&p4, false),
            ResizeDecision::Pending {
                reason: REASON_INFEASIBLE,
                ..
            }
        ));
        assert_eq!(m.pending_resize_count(), 0);
    }

    #[test]
    fn pending_resize_removed_on_delete_deactivate_revert_and_infeasible() {
        let m = mgr(2000, 10);
        m.add_pod(&pod(
            "blocker",
            None,
            vec![guaranteed("c", "1500m", "100Mi")],
        ))
        .unwrap();
        for uid in ["a", "b", "c", "d"] {
            m.add_pod(&pod(uid, None, vec![guaranteed("c", "100m", "100Mi")]))
                .unwrap();
        }
        let grow = |uid: &str| pod(uid, None, vec![guaranteed("c", "900m", "100Mi")]);
        for uid in ["a", "b", "c", "d"] {
            assert!(matches!(
                m.resize(&grow(uid), true),
                ResizeDecision::Pending {
                    reason: REASON_DEFERRED,
                    ..
                }
            ));
        }
        assert_eq!(m.pending_resize_count(), 4);
        // Delete the deferred pod itself.
        m.remove_pod("a").unwrap();
        assert!(!m.cancel_pending_resize("a"));
        assert_eq!(m.pending_resize_count(), 3);
        // Terminal transition deactivates and cancels.
        m.deactivate("b");
        assert_eq!(m.pending_resize_count(), 2);
        // Revert.
        let reverted = pod("c", None, vec![guaranteed("c", "100m", "100Mi")]);
        assert_eq!(m.resize(&reverted, true), ResizeDecision::Unchanged);
        assert_eq!(m.pending_resize_count(), 1);
        // Infeasible.
        assert!(matches!(
            m.resize(&grow("d"), false),
            ResizeDecision::Pending {
                reason: REASON_INFEASIBLE,
                ..
            }
        ));
        assert_eq!(m.pending_resize_count(), 0);
        // retain drops unknown pending entries too.
        let m2 = mgr(2000, 10);
        m2.add_pod(&pod(
            "blocker",
            None,
            vec![guaranteed("c", "1500m", "100Mi")],
        ))
        .unwrap();
        m2.add_pod(&pod("x", None, vec![guaranteed("c", "100m", "100Mi")]))
            .unwrap();
        assert!(matches!(
            m2.resize(
                &pod("x", None, vec![guaranteed("c", "900m", "100Mi")]),
                true
            ),
            ResizeDecision::Pending {
                reason: REASON_DEFERRED,
                ..
            }
        ));
        assert_eq!(m2.pending_resize_count(), 1);
        m2.retain(&std::collections::HashSet::new()).unwrap();
        assert_eq!(m2.pending_resize_count(), 0);
    }

    #[test]
    fn retry_wakes_only_after_releases_and_persists_accepted_allocation() {
        let store = Arc::new(CheckpointDir::in_memory());
        let res = NodeResources {
            cpu_millis: 2000,
            memory_bytes: 4 * GI,
            pods: 10,
            ..NodeResources::default()
        };
        let m = AllocationManager::new(&res, Arc::clone(&store)).unwrap();
        m.add_pod(&pod(
            "blocker",
            None,
            vec![guaranteed("c", "1500m", "100Mi")],
        ))
        .unwrap();
        m.add_pod(&pod("small", None, vec![guaranteed("c", "100m", "100Mi")]))
            .unwrap();
        let target = pod("small", None, vec![guaranteed("c", "900m", "100Mi")]);
        assert!(matches!(
            m.resize(&target, true),
            ResizeDecision::Pending {
                reason: REASON_DEFERRED,
                ..
            }
        ));
        // No capacity change: explicit retry accepts nothing and wakes nobody.
        let woken = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&woken);
        m.set_resize_waker(Arc::new(move |uid: &str| {
            sink.lock().unwrap().push(uid.to_owned());
        }));
        assert_eq!(m.retry_pending_resizes(), 0);
        assert!(woken.lock().unwrap().is_empty());
        assert_eq!(
            m.allocated("small").unwrap(),
            pod_alloc_of(&pod("small", None, vec![guaranteed("c", "100m", "100Mi")]))
        );

        // Deactivate frees the blocker, immediately retrying and waking.
        m.deactivate("blocker");
        assert_eq!(*woken.lock().unwrap(), vec!["small".to_owned()]);
        assert_eq!(m.allocated("small").unwrap(), pod_alloc_of(&target));
        assert_eq!(m.pending_resize_count(), 0);
        drop(m);

        // Accepted allocation was durably checkpointed and survives restart.
        let m2 = AllocationManager::new(&res, store).unwrap();
        assert_eq!(m2.allocated("small").unwrap(), pod_alloc_of(&target));
    }
}
