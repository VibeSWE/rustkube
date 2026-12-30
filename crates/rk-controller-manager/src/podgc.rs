//! Pod garbage collector (upstream `pkg/controller/podgc/gc_controller.go`,
//! v1.37.3).
//!
//! One periodic pass every [`PodGcConfig::check_period`] (upstream
//! `gcCheckPeriod`, 20s) over the shared Pod and Node caches, in upstream's
//! order:
//!
//! 1. **Terminated pods** (`gcTerminated`, only when
//!    `--terminated-pod-gc-threshold` > 0): when more than the threshold of
//!    pods are in a terminal phase (anything but `Pending` / `Running` /
//!    `Unknown`), the excess is deleted, evicted pods first, then oldest
//!    `creationTimestamp` first, then by name.
//! 2. **Terminating pods on out-of-service nodes** (`gcTerminating`): a pod
//!    with a `deletionTimestamp` bound to a node that is not `Ready` and
//!    carries the `node.kubernetes.io/out-of-service` taint is force deleted.
//! 3. **Orphaned pods** (`gcOrphaned`): a pod bound to a node absent from
//!    the Node cache puts that node in quarantine for
//!    [`PodGcConfig::quarantine`] (upstream `quarantineTime`, 40s); once it
//!    is still absent from the cache after the quarantine AND a live `GET`
//!    of the node answers `NotFound`, its pods are marked `Failed` with
//!    `DisruptionTarget=True` (`DeletionByPodGC`, "PodGC: node no longer
//!    exists") and force deleted. A failed `GET` keeps them.
//! 4. **Unscheduled terminating pods** (`gcUnscheduledTerminating`): a pod
//!    with a `deletionTimestamp` and no `spec.nodeName` has no kubelet to
//!    finish it and is force deleted.
//!
//! Every force delete is upstream `markFailedAndDeletePod`: a pod not yet
//! `Succeeded` / `Failed` first gets `status.phase=Failed` (plus the
//! orphan condition) through `pods/status`, then a delete with
//! `gracePeriodSeconds=0`. RustKube adds a UID precondition to the delete so
//! a re-created namesake is never removed. `NotFound` is success; any other
//! failure leaves the pod for the next pass (upstream only logs it).

use core::cmp::Ordering;
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::{Node, Pod, PodCondition};
use rk_api_meta::DeleteOptions;
use rk_client_api::{GetOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    RuntimeInstant, WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{ControllerContext, client_err, is_not_found};
use crate::workloads::common::{delete_precondition, is_node_ready};

type PodObj = Kube<Pod>;
type NodeObj = Kube<Node>;

/// Upstream `v1.TaintNodeOutOfService`.
pub const TAINT_OUT_OF_SERVICE: &str = "node.kubernetes.io/out-of-service";
/// `DisruptionTarget` reason of an orphaned pod.
pub const REASON_DELETION_BY_POD_GC: &str = "DeletionByPodGC";
/// `DisruptionTarget` message of an orphaned pod.
pub const ORPHAN_MESSAGE: &str = "PodGC: node no longer exists";
/// Upstream `--terminated-pod-gc-threshold` default.
pub const DEFAULT_TERMINATED_POD_GC_THRESHOLD: usize = 12_500;
/// The single work-queue key: every pass looks at the whole cluster.
pub const PASS_KEY: &str = "pod-gc";

/// Pod GC tuning (upstream `PodGCControllerConfiguration` plus the
/// controller's two fixed periods, configurable here for tests).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PodGcConfig {
    /// `--terminated-pod-gc-threshold`; `0` disables terminated-pod GC.
    pub terminated_pod_gc_threshold: usize,
    /// Time between two passes (upstream `gcCheckPeriod`, 20s).
    pub check_period: Duration,
    /// How long a node must stay missing from the cache before the live
    /// check (upstream `quarantineTime`, 40s).
    pub quarantine: Duration,
}

impl Default for PodGcConfig {
    fn default() -> Self {
        Self {
            terminated_pod_gc_threshold: DEFAULT_TERMINATED_POD_GC_THRESHOLD,
            check_period: Duration::from_secs(20),
            quarantine: Duration::from_secs(40),
        }
    }
}

/// Upstream `isPodTerminated`.
#[must_use]
pub fn is_pod_terminated(pod: &Pod) -> bool {
    !matches!(pod.status.phase.as_str(), "Pending" | "Running" | "Unknown")
}

/// Upstream `eviction.PodIsEvicted`.
fn is_evicted(pod: &Pod) -> bool {
    pod.status.phase == "Failed" && pod.status.reason == "Evicted"
}

/// Upstream `byEvictionAndCreationTimestamp`.
fn by_eviction_and_creation(a: &PodObj, b: &PodObj) -> Ordering {
    is_evicted(b)
        .cmp(&is_evicted(a))
        .then_with(|| {
            a.metadata
                .creation_timestamp
                .cmp(&b.metadata.creation_timestamp)
        })
        .then_with(|| a.metadata.name.cmp(&b.metadata.name))
}

/// Upstream `gcTerminated`: the terminated pods above `threshold`, in
/// deletion order (`threshold == 0` disables it).
#[must_use]
pub fn terminated_to_delete(pods: &[Arc<PodObj>], threshold: usize) -> Vec<Arc<PodObj>> {
    if threshold == 0 {
        return Vec::new();
    }
    let mut terminated: Vec<_> = pods
        .iter()
        .filter(|p| is_pod_terminated(p))
        .cloned()
        .collect();
    let excess = terminated.len().saturating_sub(threshold);
    if excess == 0 {
        return Vec::new();
    }
    terminated.sort_by(|a, b| by_eviction_and_creation(a, b));
    terminated.truncate(excess);
    terminated
}

/// Upstream `gcTerminating`: terminating pods on a not-`Ready` node tainted
/// `node.kubernetes.io/out-of-service`, in deletion order.
#[must_use]
pub fn out_of_service_to_delete(
    pods: &[Arc<PodObj>],
    node: impl Fn(&str) -> Option<Arc<NodeObj>>,
) -> Vec<Arc<PodObj>> {
    let mut out: Vec<_> = pods
        .iter()
        .filter(|p| p.metadata.deletion_timestamp.is_some())
        .filter(|p| {
            node(&p.spec.node_name).is_some_and(|n| {
                !is_node_ready(&n) && n.spec.taints.iter().any(|t| t.key == TAINT_OUT_OF_SERVICE)
            })
        })
        .cloned()
        .collect();
    out.sort_by(|a, b| by_eviction_and_creation(a, b));
    out
}

/// Upstream `gcUnscheduledTerminating`.
#[must_use]
pub fn unscheduled_terminating(pods: &[Arc<PodObj>]) -> Vec<Arc<PodObj>> {
    pods.iter()
        .filter(|p| p.metadata.deletion_timestamp.is_some() && p.spec.node_name.is_empty())
        .cloned()
        .collect()
}

/// Upstream `nodeQueue` (`AddAfter(node, quarantineTime)`): the instant
/// each missing node's quarantine ends. A node already queued keeps its
/// earlier deadline.
#[derive(Debug, Default)]
pub struct Quarantine {
    due: HashMap<String, RuntimeInstant>,
}

impl Quarantine {
    /// Queues every node referenced by a pod but absent from `existing`.
    pub fn observe(
        &mut self,
        pods: &[Arc<PodObj>],
        existing: &HashSet<&str>,
        now: RuntimeInstant,
        quarantine: Duration,
    ) {
        for p in pods {
            let n = p.spec.node_name.as_str();
            if !n.is_empty() && !existing.contains(n) && !self.due.contains_key(n) {
                self.due
                    .insert(n.to_owned(), now.saturating_add(quarantine));
            }
        }
    }

    /// Removes and returns the nodes whose quarantine is over and that are
    /// still absent from `existing` (upstream `discoverDeletedNodes` drains
    /// every ready item; a node that reappeared is simply dropped).
    pub fn take_due(&mut self, existing: &HashSet<&str>, now: RuntimeInstant) -> Vec<String> {
        let due: Vec<String> = self
            .due
            .iter()
            .filter(|&(_, at)| *at <= now)
            .map(|(n, _)| n.clone())
            .collect();
        for n in &due {
            self.due.remove(n);
        }
        due.into_iter()
            .filter(|n| !existing.contains(n.as_str()))
            .collect()
    }

    /// Number of queued nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.due.len()
    }

    /// `true` when no node is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.due.is_empty()
    }
}

/// Pod GC reconciler (one cluster-wide key, re-run every check period).
pub struct PodGcController<C, S> {
    ctx: ControllerContext<C, S>,
    pods: Lister<PodObj>,
    nodes: Lister<NodeObj>,
    cfg: PodGcConfig,
    quarantine: Mutex<Quarantine>,
    failures: AtomicU64,
}

impl<C, S> core::fmt::Debug for PodGcController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PodGcController")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl<C, S> PodGcController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over the shared Pod and Node caches.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        pods: &SharedIndexInformer<PodObj>,
        nodes: &SharedIndexInformer<NodeObj>,
        cfg: PodGcConfig,
    ) -> Self {
        Self {
            ctx,
            pods: pods.lister(),
            nodes: nodes.lister(),
            cfg,
            quarantine: Mutex::default(),
            failures: AtomicU64::new(0),
        }
    }

    /// Builds the [`Controller`]. Both caches are sync barriers; the passes
    /// start when [`PASS_KEY`] is enqueued (by the manager on activation)
    /// and repeat every check period while pods or quarantined nodes exist,
    /// waking immediately when a pod is added or updated on an otherwise
    /// empty cluster.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        pods: &SharedIndexInformer<PodObj>,
        nodes: &SharedIndexInformer<NodeObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(pods, |ev: &InformerEvent<PodObj>| {
            (!matches!(ev, InformerEvent::Deleted(_))).then(|| ObjectKey::cluster(PASS_KEY))
        });
        ctrl.wait_for_informer_sync(nodes);
        Ok(ctrl)
    }

    /// One upstream `gc()` pass. Returns `true` when another periodic pass
    /// should be scheduled (`pods` or `quarantine` non-empty).
    async fn gc(&self) -> bool {
        let pods = self.pods.list_all();
        if pods.is_empty() {
            return !self
                .quarantine
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty();
        }
        for p in terminated_to_delete(&pods, self.cfg.terminated_pod_gc_threshold) {
            self.force_delete(&p, false).await;
        }
        for p in out_of_service_to_delete(&pods, |n| self.nodes.get_cluster(n)) {
            self.force_delete(&p, false).await;
        }
        self.gc_orphaned(&pods).await;
        for p in unscheduled_terminating(&pods) {
            self.force_delete(&p, false).await;
        }
        true
    }

    async fn gc_orphaned(&self, pods: &[Arc<PodObj>]) {
        let nodes = self.nodes.list_all();
        let existing: HashSet<&str> = nodes.iter().map(|n| n.metadata.name.as_str()).collect();
        let now = self.ctx.clock.now_monotonic();
        let due = {
            let mut q = self
                .quarantine
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            q.observe(pods, &existing, now, self.cfg.quarantine);
            q.take_due(&existing, now)
        };
        let mut deleted = HashSet::new();
        for name in due {
            if self.node_is_gone(&name).await {
                deleted.insert(name);
            }
        }
        for p in pods.iter().filter(|p| deleted.contains(&p.spec.node_name)) {
            self.force_delete(p, true).await;
        }
    }

    /// Upstream `checkIfNodeExists`: only a live `NotFound` counts.
    async fn node_is_gone(&self, name: &str) -> bool {
        let res: Result<NodeObj, _> = self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
            .map_err(client_err);
        matches!(res, Err(e) if is_not_found(&e))
    }

    /// Upstream `markFailedAndDeletePod[WithCondition]`; failures are left
    /// for the next pass.
    async fn force_delete(&self, pod: &PodObj, orphaned: bool) {
        if !matches!(pod.status.phase.as_str(), "Succeeded" | "Failed") {
            let mut failed = pod.clone();
            "Failed".clone_into(&mut failed.status.phase);
            if orphaned {
                set_orphan_condition(&mut failed.status.conditions, self.ctx.now());
            }
            let res = match crate::patch::status_diff_patch_bytes(
                &pod.metadata,
                &pod.status,
                &failed.status,
                None,
            ) {
                Ok(bytes) => {
                    crate::patch::send_status_patch::<S, Pod>(
                        &self.ctx.sink,
                        &self.ctx.request,
                        &pod.metadata,
                        bytes,
                        || failed,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            if let Err(e) = res {
                // Gone already, or a failure the next pass retries.
                self.count_failure(&e);
                return;
            }
        }
        let opts = DeleteOptions {
            grace_period_seconds: Some(0),
            ..delete_precondition(&pod.metadata, false)
        };
        // `NotFound` is success; other failures wait for the next pass.
        let res = self
            .ctx
            .sink
            .delete_typed::<PodObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(pod.metadata.namespace.clone()),
                &pod.metadata.name,
                &opts,
            )
            .await;
        if let Err(e) = res {
            self.count_failure(&e);
        }
    }

    fn count_failure(&self, e: &ControllerError) {
        if !is_not_found(e) {
            self.failures.fetch_add(1, AtomicOrdering::Relaxed);
        }
    }

    /// Status writes and deletes that failed (other than `NotFound`) and
    /// were left for a later pass.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures.load(AtomicOrdering::Relaxed)
    }
}

/// Sets `DisruptionTarget=True` (`DeletionByPodGC`) on `conds`.
fn set_orphan_condition(conds: &mut Vec<PodCondition>, now: rk_api_meta::Time) {
    let want = PodCondition {
        type_: crate::workloads::nodelifecycle::DISRUPTION_TARGET.to_owned(),
        status: "True".to_owned(),
        reason: REASON_DELETION_BY_POD_GC.to_owned(),
        message: ORPHAN_MESSAGE.to_owned(),
        last_transition_time: now,
        ..PodCondition::default()
    };
    match conds.iter_mut().find(|c| c.type_ == want.type_) {
        Some(c) => {
            if c.status != want.status {
                c.last_transition_time = now;
            }
            c.status = want.status;
            c.reason = want.reason;
            c.message = want.message;
        }
        None => conds.push(want),
    }
}

impl<C, S> Reconciler<ObjectKey> for PodGcController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        _key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        if self.gc().await {
            Ok(ReconcileAction::RequeueAfter(self.cfg.check_period))
        } else {
            Ok(ReconcileAction::Done)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use rk_api_core::Taint;
    use rk_api_meta::Time;

    use super::*;

    /// Pods named in creation order (upstream tests stamp
    /// `creationTime + i` seconds).
    fn pods(spec: &[(&str, &str)]) -> Vec<Arc<PodObj>> {
        spec.iter()
            .zip(0..)
            .map(|(&(name, phase), i)| {
                let mut p = Pod::default();
                p.metadata.name = name.to_owned();
                p.metadata.namespace = "default".to_owned();
                p.metadata.creation_timestamp = Time::from_unix_seconds(999_999_999 + i);
                p.status.phase = phase.to_owned();
                Arc::new(Kube::new(p))
            })
            .collect()
    }

    fn names(v: &[Arc<PodObj>]) -> Vec<&str> {
        v.iter().map(|p| p.metadata.name.as_str()).collect()
    }

    /// Ported from upstream `TestGCTerminated`.
    #[test]
    fn gc_terminated_table() {
        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], usize, &'a [&'a str]);
        let cases: &[Case<'_>] = &[
            (
                "threshold 1: delete the oldest Failed and Succeeded pods",
                &[("a", "Failed"), ("b", "Succeeded"), ("c", "Failed")],
                1,
                &["a", "b"],
            ),
            (
                "threshold 0 disables terminated pod deletion",
                &[("a", "Failed"), ("b", "Succeeded")],
                0,
                &[],
            ),
            (
                "threshold 1: running pods are not counted",
                &[("a", "Running"), ("b", "Succeeded"), ("c", "Failed")],
                1,
                &["b"],
            ),
            (
                "threshold 5: nothing to delete",
                &[("a", "Failed"), ("b", "Succeeded"), ("c", "Failed")],
                5,
                &[],
            ),
            (
                "pending and unknown pods are not terminated",
                &[("a", "Pending"), ("b", "Unknown"), ("c", "Failed")],
                1,
                &[],
            ),
        ];
        for &(name, spec, threshold, want) in cases {
            let got = terminated_to_delete(&pods(spec), threshold);
            assert_eq!(names(&got), want, "{name}");
        }
    }

    /// Upstream `byEvictionAndCreationTimestamp`: evicted pods go first, then
    /// the oldest, then by name.
    #[test]
    fn gc_terminated_deletes_evicted_pods_first() {
        let mut v = pods(&[("a", "Failed"), ("b", "Succeeded"), ("c", "Failed")]);
        Arc::get_mut(&mut v[2]).unwrap().status.reason = "Evicted".to_owned();
        assert_eq!(names(&terminated_to_delete(&v, 1)), ["c", "a"]);
        // Equal creation timestamps fall back to the name.
        for p in &mut v {
            Arc::get_mut(p).unwrap().metadata.creation_timestamp = Time::from_unix_seconds(5);
            Arc::get_mut(p).unwrap().status.reason.clear();
        }
        v.reverse();
        assert_eq!(names(&terminated_to_delete(&v, 1)), ["a", "b"]);
    }

    fn node(name: &str, ready: bool, out_of_service: bool) -> Arc<NodeObj> {
        let mut n = Node::default();
        n.metadata.name = name.to_owned();
        n.status.conditions.push(rk_api_core::NodeCondition {
            type_: "Ready".to_owned(),
            status: if ready { "True" } else { "False" }.to_owned(),
            ..rk_api_core::NodeCondition::default()
        });
        if out_of_service {
            n.spec.taints.push(Taint {
                key: TAINT_OUT_OF_SERVICE.to_owned(),
                effect: "NoExecute".to_owned(),
                ..Taint::default()
            });
        }
        Arc::new(Kube::new(n))
    }

    fn on(mut v: Vec<Arc<PodObj>>, nodes: &[&str], terminating: &[bool]) -> Vec<Arc<PodObj>> {
        for ((p, n), t) in v.iter_mut().zip(nodes).zip(terminating) {
            let p = Arc::get_mut(p).unwrap();
            (*n).clone_into(&mut p.spec.node_name);
            if *t {
                p.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1));
            }
        }
        v
    }

    /// Ported from upstream `TestGCTerminating` (out-of-service taint).
    #[test]
    fn gc_terminating_out_of_service_table() {
        let nodes = [
            node("worker-0", false, true),
            node("worker-1", true, true),
            node("worker-2", false, false),
        ];
        let lookup = |n: &str| nodes.iter().find(|x| x.metadata.name == n).cloned();
        let v = on(
            pods(&[
                ("a", "Running"),
                ("b", "Running"),
                ("c", "Running"),
                ("d", "Running"),
                ("e", "Succeeded"),
                ("f", "Running"),
            ]),
            &[
                "worker-0", "worker-1", "worker-2", "worker-0", "worker-0", "missing",
            ],
            &[true, true, true, false, true, true],
        );
        // a, e: terminating on the not-Ready out-of-service node. b: node
        // Ready; c: no taint; d: not terminating; f: node unknown.
        assert_eq!(names(&out_of_service_to_delete(&v, lookup)), ["a", "e"]);
    }

    /// Ported from upstream `TestGCUnscheduledTerminating`.
    #[test]
    fn gc_unscheduled_terminating_table() {
        let v = on(
            pods(&[
                ("a", "Pending"),
                ("b", "Failed"),
                ("c", "Pending"),
                ("d", "Running"),
            ]),
            &["", "", "", "node"],
            &[true, true, false, true],
        );
        assert_eq!(names(&unscheduled_terminating(&v)), ["a", "b"]);
    }

    /// Upstream `gcOrphaned` / `discoverDeletedNodes` quarantine.
    #[test]
    fn orphan_quarantine_waits_then_rechecks_the_cache() {
        let t = |s: u64| RuntimeInstant::Manual(Duration::from_secs(s));
        let q40 = Duration::from_secs(40);
        let v = on(
            pods(&[("a", "Running"), ("b", "Running"), ("c", "Pending")]),
            &["gone", "back", ""],
            &[false, false, false],
        );
        let mut q = Quarantine::default();
        let none = HashSet::new();
        q.observe(&v, &none, t(0), q40);
        assert_eq!(q.len(), 2, "unscheduled pods are never orphans");
        // A later pass keeps the earlier deadline.
        q.observe(&v, &none, t(30), q40);
        assert!(q.take_due(&none, t(39)).is_empty());
        assert_eq!(q.len(), 2);
        // `back` reappeared in the cache: drained but not reported.
        let back = HashSet::from(["back"]);
        assert_eq!(q.take_due(&back, t(40)), ["gone"]);
        assert!(q.is_empty());
        // Once drained, a still-missing node starts a fresh quarantine.
        q.observe(&v, &back, t(41), q40);
        assert!(q.take_due(&back, t(80)).is_empty());
        assert_eq!(q.take_due(&back, t(81)), ["gone"]);
    }

    #[test]
    fn orphan_condition_is_set_once() {
        let mut conds = Vec::new();
        set_orphan_condition(&mut conds, Time::from_unix_seconds(7));
        set_orphan_condition(&mut conds, Time::from_unix_seconds(9));
        assert_eq!(conds.len(), 1);
        assert_eq!(conds[0].reason, REASON_DELETION_BY_POD_GC);
        assert_eq!(conds[0].message, ORPHAN_MESSAGE);
        assert_eq!(conds[0].last_transition_time, Time::from_unix_seconds(7));
    }

    #[tokio::test]
    async fn empty_cluster_returns_done_without_periodic_requeue() {
        use rk_client_api::mock::MockClient;
        use rk_client_api::{ObjectRef, RawObject, RequestContext};
        use rk_controller_runtime::{LiveWriteSink, RuntimeClock};
        use rk_informer::SharedInformerFactory;

        let client = MockClient::default();
        let factory = SharedInformerFactory::new(client.clone());
        let pods_inf = factory.informer::<PodObj>().unwrap();
        let nodes_inf = factory.informer::<NodeObj>().unwrap();
        let sink = LiveWriteSink::new(client.clone());
        let ctx = ControllerContext::new(
            client.clone(),
            sink,
            RequestContext::default(),
            RuntimeClock::System,
        );
        let gc = PodGcController::new(ctx, &pods_inf, &nodes_inf, PodGcConfig::default());

        assert!(!Box::pin(gc.gc()).await);

        // Once a pod enters the cache, PodGC resumes periodic requeuing.
        let mut p = Pod::default();
        p.metadata.namespace = "default".to_owned();
        p.metadata.name = "p1".to_owned();
        p.metadata.uid = "uid-p1".to_owned();
        p.metadata.resource_version = "1".to_owned();
        let pod_ref = ObjectRef::namespaced(
            rk_client_api::GroupVersionResource::new("", "v1", "pods"),
            "default",
            "p1",
        );
        let body = crate::resource::encode_message(&p, rk_client_api::ContentFormat::Json).unwrap();
        client
            .seed_object(
                &pod_ref,
                RawObject::from_body(body).with_resource_version("1"),
            )
            .unwrap();
        let handle = factory.start().unwrap();
        handle.wait_for_cache_sync().await.unwrap();

        assert!(Box::pin(gc.gc()).await);
        handle.shutdown_and_join().await;
    }
}
