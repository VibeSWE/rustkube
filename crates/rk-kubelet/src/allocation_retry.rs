//! Central priority-ordered queue for deferred in-place pod resizes.
//!
//! Upstream Kubernetes retries deferred resizes through the allocation
//! manager's pending-resize queue instead of letting each pod worker race its
//! own resync timer. The queue compares pending resizes deterministically:
//!
//! 1. non-increasing resizes first;
//! 2. higher `spec.priority` first (`None` = 0);
//! 3. QoS class: `Guaranteed` > `Burstable` > `BestEffort`;
//! 4. oldest `PodResizePending` transition first, then pod UID.
//!
//! Retries run under the allocation manager lock whenever resources are
//! released or a shrink is accepted, and a slow safety-net timer bounds any
//! missed wake. Accepted resizes update the allocation/checkpoint and wake the
//! owning pod worker so it publishes status and actuates the new resources.

use std::cmp::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_core::core_v1 as v1;

use crate::allocation::{
    AllocationManager, ContainerAlloc, PodAlloc, REASON_DEFERRED, REASON_INFEASIBLE,
    ResizeDecision, State, UNSUPPORTED_MESSAGE, pod_alloc_of, pod_level_alloc_of, same_alloc,
    same_opt_alloc, try_pod_requests, update_pod_from_allocation_with_pod_level,
    validate_pod_quantities,
};
use crate::api::PodObj;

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

/// One deferred resize waiting for node capacity.
#[derive(Clone, Debug)]
pub(crate) struct PendingResize {
    /// Pod UID.
    pub(crate) uid: String,
    /// `spec.priority`, defaulting to 0.
    pub(crate) priority: i32,
    /// Pod QoS class.
    pub(crate) qos: QosRank,
    /// Whether the resize decreases or does not increase requested resources.
    pub(crate) is_non_increasing: bool,
    /// Transition time of the `PodResizePending` condition.
    pub(crate) deferred_since: Instant,
    /// Desired container allocation.
    pub(crate) desired: PodAlloc,
    /// Desired pod-level allocation (`spec.resources`).
    pub(crate) desired_pod: Option<ContainerAlloc>,
    /// Desired aggregate `(cpu milli, memory bytes)` requests.
    pub(crate) requests: (i64, i64),
}

impl PendingResize {
    fn new(
        uid: String,
        pod: &Arc<PodObj>,
        desired: PodAlloc,
        desired_pod: Option<ContainerAlloc>,
        requests: (i64, i64),
        is_non_increasing: bool,
        deferred_since: Instant,
    ) -> Self {
        Self {
            uid,
            priority: pod.spec.priority.unwrap_or(0),
            qos: QosRank::of(&pod.0),
            is_non_increasing,
            deferred_since,
            desired,
            desired_pod,
            requests,
        }
    }

    /// Deterministic retry order (ascending sort: first entry wins).
    fn compare(a: &Self, b: &Self) -> Ordering {
        b.is_non_increasing
            .cmp(&a.is_non_increasing)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| b.qos.cmp(&a.qos))
            .then_with(|| a.deferred_since.cmp(&b.deferred_since))
            .then_with(|| a.uid.cmp(&b.uid))
    }
}

type ResizeWakeCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Callback waking a pod worker after its deferred resize is accepted.
#[derive(Default)]
pub(crate) struct ResizeWaker(Mutex<Option<ResizeWakeCallback>>);

impl core::fmt::Debug for ResizeWaker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResizeWaker")
    }
}

impl ResizeWaker {
    fn set(&self, waker: ResizeWakeCallback) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(waker);
    }

    fn callback(&self) -> Option<ResizeWakeCallback> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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

impl AllocationManager {
    /// Installs the callback used to wake pod workers whose centrally retried
    /// resize was just accepted.
    pub(crate) fn set_resize_waker(&self, waker: ResizeWakeCallback) {
        self.resize_waker.set(waker);
    }

    fn notify_resized(&self, uids: &[String]) {
        if uids.is_empty() {
            return;
        }
        if let Some(cb) = self.resize_waker.callback() {
            for uid in uids {
                cb(uid);
            }
        }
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

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn resize_locked<'a>(
        &'a self,
        mut st: std::sync::MutexGuard<'a, State>,
        pod: &Arc<PodObj>,
        supported: bool,
    ) -> (ResizeDecision, Vec<String>) {
        let uid = pod.metadata.uid.as_str();
        let desired = pod_alloc_of(pod);
        let desired_pod = pod_level_alloc_of(pod);
        let Some(cur_alloc) = st.allocated.get(uid).cloned() else {
            st.pending_resizes.remove(uid);
            return (ResizeDecision::Unchanged, Vec::new());
        };
        let cur_pod = st.pod_allocated.get(uid).cloned();
        if same_alloc(&cur_alloc, &desired)
            && same_opt_alloc(cur_pod.as_ref(), desired_pod.as_ref())
        {
            st.pending_resizes.remove(uid);
            if st.allocated_dirty {
                let (_st, res) = self.persist_guard(st, true);
                if let Err(e) = res {
                    return (ResizeDecision::Error(e.to_string()), Vec::new());
                }
            }
            return (ResizeDecision::Unchanged, Vec::new());
        }
        if !supported {
            st.pending_resizes.remove(uid);
            return (
                ResizeDecision::Pending {
                    reason: REASON_INFEASIBLE,
                    message: UNSUPPORTED_MESSAGE.to_owned(),
                },
                Vec::new(),
            );
        }
        if let Err(r) = validate_pod_quantities(pod) {
            st.pending_resizes.remove(uid);
            return (
                ResizeDecision::Pending {
                    reason: REASON_INFEASIBLE,
                    message: r.message,
                },
                Vec::new(),
            );
        }
        let (cpu, mem) = match try_pod_requests(pod) {
            Ok(v) => v,
            Err(r) => {
                st.pending_resizes.remove(uid);
                return (
                    ResizeDecision::Pending {
                        reason: REASON_INFEASIBLE,
                        message: r.message,
                    },
                    Vec::new(),
                );
            }
        };
        if let Err(r) = self.fits(&st, uid, cpu, mem, false) {
            Self::record_pending(
                &mut st,
                uid,
                pod,
                is_non_increasing(pod, &cur_alloc, cur_pod.as_ref(), (cpu, mem)),
            );
            return (
                ResizeDecision::Pending {
                    reason: REASON_DEFERRED,
                    message: r.message,
                },
                Vec::new(),
            );
        }
        let old_alloc = st.allocated.insert(uid.to_owned(), desired);
        let old_pod = match desired_pod {
            Some(pa) => st.pod_allocated.insert(uid.to_owned(), pa),
            None => st.pod_allocated.remove(uid),
        };
        let old_admitted = st.admitted.insert(uid.to_owned(), (cpu, mem));
        let was_dirty = st.allocated_dirty;
        let (next_st, res) = self.persist_guard(st, true);
        st = next_st;
        if let Err(e) = res {
            if let Some(old) = old_alloc {
                st.allocated.insert(uid.to_owned(), old);
            }
            match old_pod {
                Some(old) => {
                    st.pod_allocated.insert(uid.to_owned(), old);
                }
                None => {
                    st.pod_allocated.remove(uid);
                }
            }
            match old_admitted {
                Some(old) => {
                    st.admitted.insert(uid.to_owned(), old);
                }
                None => {
                    st.admitted.remove(uid);
                }
            }
            st.allocated_dirty = was_dirty;
            Self::record_pending(
                &mut st,
                uid,
                pod,
                is_non_increasing(pod, &cur_alloc, cur_pod.as_ref(), (cpu, mem)),
            );
            return (ResizeDecision::Error(e.to_string()), Vec::new());
        }
        st.pending_resizes.remove(uid);
        let accepted = self.retry_pending_resizes_locked(st);
        (ResizeDecision::Accepted, accepted)
    }

    fn record_pending(st: &mut State, uid: &str, pod: &Arc<PodObj>, non_increasing: bool) {
        let now = Instant::now();
        let deferred_since = st
            .pending_resizes
            .get(uid)
            .map_or(now, |p| p.deferred_since);
        let desired = pod_alloc_of(pod);
        let desired_pod = pod_level_alloc_of(pod);
        let requests = try_pod_requests(pod).unwrap_or((i64::MAX, i64::MAX));
        st.pending_resizes.insert(
            uid.to_owned(),
            PendingResize::new(
                uid.to_owned(),
                pod,
                desired,
                desired_pod,
                requests,
                non_increasing,
                deferred_since,
            ),
        );
    }

    /// Retries every deferred resize in deterministic priority order,
    /// accepting all that fit after earlier ones consume capacity.
    ///
    /// Returns the number of newly accepted resize allocations. Accepted pod
    /// workers are woken through the installed [`Self::set_resize_waker`]
    /// callback after the state lock is dropped.
    pub fn retry_pending_resizes(&self) -> usize {
        let accepted = {
            let _io = self.io_lock();
            let st = self.lock();
            self.retry_pending_resizes_locked(st)
        };
        let n = accepted.len();
        self.notify_resized(&accepted);
        n
    }

    fn retry_pending_resizes_locked<'a>(
        &'a self,
        mut st: std::sync::MutexGuard<'a, State>,
    ) -> Vec<String> {
        if st.pending_resizes.is_empty() {
            return Vec::new();
        }
        let mut pending: Vec<PendingResize> = st.pending_resizes.values().cloned().collect();
        pending.sort_by(PendingResize::compare);
        let mut accepted = Vec::new();
        for entry in pending {
            let uid = entry.uid;
            let Some(cur_alloc) = st.allocated.get(&uid).cloned() else {
                st.pending_resizes.remove(&uid);
                continue;
            };
            if st.inactive.contains(&uid) {
                st.pending_resizes.remove(&uid);
                continue;
            }
            let cur_pod = st.pod_allocated.get(&uid).cloned();
            if same_alloc(&cur_alloc, &entry.desired)
                && same_opt_alloc(cur_pod.as_ref(), entry.desired_pod.as_ref())
            {
                st.pending_resizes.remove(&uid);
                continue;
            }
            if self
                .fits(&st, &uid, entry.requests.0, entry.requests.1, false)
                .is_err()
            {
                continue;
            }
            let old_alloc = st.allocated.insert(uid.clone(), entry.desired);
            let old_pod = match entry.desired_pod {
                Some(pa) => st.pod_allocated.insert(uid.clone(), pa),
                None => st.pod_allocated.remove(&uid),
            };
            let old_admitted = st.admitted.insert(uid.clone(), entry.requests);
            let was_dirty = st.allocated_dirty;
            let (next_st, res) = self.persist_guard(st, true);
            st = next_st;
            if res.is_err() {
                if let Some(old) = old_alloc {
                    st.allocated.insert(uid.clone(), old);
                }
                match old_pod {
                    Some(old) => {
                        st.pod_allocated.insert(uid.clone(), old);
                    }
                    None => {
                        st.pod_allocated.remove(&uid);
                    }
                }
                match old_admitted {
                    Some(old) => {
                        st.admitted.insert(uid, old);
                    }
                    None => {
                        st.admitted.remove(&uid);
                    }
                }
                st.allocated_dirty = was_dirty;
                break;
            }
            st.pending_resizes.remove(&uid);
            accepted.push(uid);
        }
        accepted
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
    use crate::allocation::pod_requests;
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
        let desired = pod_alloc_of(&pod);
        let desired_pod = pod_level_alloc_of(&pod);
        let requests = pod_requests(&pod);
        PendingResize::new(
            uid.to_owned(),
            &pod,
            desired,
            desired_pod,
            requests,
            non_increasing,
            at,
        )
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
            let desired = pod_alloc_of(&p5);
            let desired_pod = pod_level_alloc_of(&p5);
            let requests = pod_requests(&p5);
            st.pending_resizes.insert(
                "pod5".to_owned(),
                PendingResize::new(
                    "pod5".to_owned(),
                    &p5,
                    desired,
                    desired_pod,
                    requests,
                    true,
                    Instant::now(),
                ),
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
