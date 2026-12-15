//! `ReplicaSet` controller (upstream `pkg/controller/replicaset/replica_set.go`).
//!
//! * Claims Pods via `ControllerRef` (adopts matching orphans after a live
//!   owner re-check, releases owned Pods whose labels no longer match, and
//!   never adopts Pods already controlled by someone else).
//! * Gates every create/delete burst behind [`ControllerExpectations`] so the
//!   controller never re-issues Pod creations while watch events are in flight.
//! * Scales up with `slowStartBatch` (`SlowStartInitialBatchSize = 1`, bounded
//!   by `burstReplicas`) and down with upstream's deletion ranking.
//! * Publishes `replicas`, `fullyLabeledReplicas`, `readyReplicas`,
//!   `availableReplicas`, `observedGeneration`, and `ReplicaFailure`.

use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_apps::{ReplicaSet, ReplicaSetCondition, ReplicaSetStatus};
use rk_api_core::Pod;
use rk_api_meta::{DeleteOptions, Preconditions, Time};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ReconcileAction,
    ReconcileContext, Reconciler, WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::patch::{patch_owner_references, send_status_patch, status_diff_patch_bytes};
use crate::resource::Kube;
use crate::util::{
    ClaimDecision, ControllerContext, claim_candidates, classify_claim, client_err, controller_ref,
    ensure_owner_uid_index, is_already_exists, is_namespace_terminating, is_not_found,
    is_pod_active, is_pod_available, is_pod_ready, is_pod_terminal, labels_contain,
    list_namespace_by_owner_uid, new_controller_ref, object_ref, pod_from_template, pod_ready_time,
    pods_to_delete, selector_matches, time_add_secs,
};

/// Upstream `BurstReplicas` (`500`): maximum creations/deletions per sync.
pub const BURST_REPLICAS: usize = 500;
/// Upstream `controller.SlowStartInitialBatchSize`.
pub const SLOW_START_INITIAL_BATCH_SIZE: usize = 1;
/// `ReplicaFailure` condition type.
pub const REPLICA_FAILURE: &str = "ReplicaFailure";

type RsObj = Kube<ReplicaSet>;
type PodObj = Kube<Pod>;

/// Effective `spec.replicas` (defaults to `1`).
#[must_use]
pub fn rs_replicas(rs: &ReplicaSet) -> i32 {
    rs.spec.replicas.unwrap_or(1)
}

/// Maximum in-flight operations executed concurrently within one slow-start
/// batch or bounded parallel deletion pass.
pub(crate) const MAX_CONCURRENT_BATCH_OPS: usize = 32;

/// Polls up to `concurrency` futures concurrently until all items from `iter`
/// complete, feeding each result to `on_done` as it finishes.
pub(crate) async fn run_bounded<I, Fut, Out>(
    mut iter: I,
    concurrency: usize,
    mut on_done: impl FnMut(Out),
) where
    I: Iterator<Item = Fut>,
    Fut: core::future::Future<Output = Out>,
{
    let cap = concurrency.max(1);
    let mut in_flight: Vec<core::pin::Pin<Box<Fut>>> = Vec::with_capacity(cap);
    for _ in 0..cap {
        let Some(fut) = iter.next() else {
            break;
        };
        in_flight.push(Box::pin(fut));
    }
    if in_flight.is_empty() {
        return;
    }
    core::future::poll_fn(|cx| {
        let mut idx = 0;
        while idx < in_flight.len() {
            let polled = if let Some(slot) = in_flight.get_mut(idx) {
                slot.as_mut().poll(cx)
            } else {
                break;
            };
            match polled {
                core::task::Poll::Ready(out) => {
                    on_done(out);
                    if let Some(next_fut) = iter.next() {
                        if let Some(slot) = in_flight.get_mut(idx) {
                            *slot = Box::pin(next_fut);
                        }
                    } else {
                        in_flight.swap_remove(idx);
                    }
                }
                core::task::Poll::Pending => {
                    idx += 1;
                }
            }
        }
        if in_flight.is_empty() {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
}

/// Upstream `slowStartBatch`: runs `count` operations in exponentially growing
/// batches (`initial`, `2*initial`, ...), executing each batch concurrently up
/// to [`MAX_CONCURRENT_BATCH_OPS`] and stopping after the first batch that
/// reports a failure. Returns `(successes, first_error)`.
pub async fn slow_start_batch<F, Fut>(
    count: usize,
    initial: usize,
    mut op: F,
) -> (usize, Option<ControllerError>)
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = Result<bool, ControllerError>>,
{
    let mut remaining = count;
    let mut successes = 0usize;
    let mut batch = initial.max(1).min(count);
    while batch > 0 {
        let mut first_err = None;
        let concurrency = batch.min(MAX_CONCURRENT_BATCH_OPS);
        run_bounded((0..batch).map(|_| op()), concurrency, |res| match res {
            Ok(true) => successes += 1,
            Ok(false) => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        })
        .await;
        if first_err.is_some() {
            return (successes, first_err);
        }
        remaining -= batch;
        batch = remaining.min(batch.saturating_mul(2));
    }
    (successes, None)
}

/// Upstream `UIDTrackingControllerExpectations`: the set of Pod UIDs each
/// ReplicaSet is waiting to see deleted. A deletion is observed (and the
/// expectation counter lowered) at most ONCE per Pod UID, so a graceful
/// delete (`Modified` with `deletionTimestamp`) followed by the final
/// `Deleted` event never double-decrements.
///
/// Every burst is tagged with a monotonic generation, and a victim's
/// removal and the counter decrement happen under ONE lock acquisition
/// (the same lock [`Self::expect`] holds while registering a burst), so an
/// observation of an expired burst's victim can never decrement a newer
/// burst's counter.
#[derive(Clone, Debug, Default)]
pub struct DeletionTracker {
    state: Arc<Mutex<TrackerState>>,
}

/// One registered deletion burst.
#[derive(Debug, Default)]
struct Burst {
    generation: u64,
    victims: HashSet<String>,
}

#[derive(Debug, Default)]
struct TrackerState {
    next_generation: u64,
    pending: HashMap<ObjectKey, Burst>,
}

impl DeletionTracker {
    /// Records `uids` as the victims of `key`'s current deletion burst and
    /// raises `expectations` accordingly.
    ///
    /// Both happen ATOMICALLY under the tracker lock: [`Self::observe`] can
    /// only consume a victim UID (and lower the counter) after it has been
    /// raised, so a Pod delete event racing the burst registration can never
    /// lower an absent counter and leave the raised one stuck until expiry.
    pub fn expect(
        &self,
        expectations: &ControllerExpectations<ObjectKey>,
        key: &ObjectKey,
        uids: impl IntoIterator<Item = String>,
    ) {
        let victims: HashSet<String> = uids.into_iter().collect();
        let n = victims.len();
        let mut st = self.lock();
        st.next_generation = st.next_generation.wrapping_add(1);
        let generation = st.next_generation;
        expectations.expect_deletions(key.clone(), n);
        st.pending.insert(
            key.clone(),
            Burst {
                generation,
                victims,
            },
        );
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TrackerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Observes the deletion of Pod `uid` owned by `key`; lowers
    /// `expectations` only the first time `uid` is seen, and only for the
    /// burst `uid` belongs to: the victim is removed from the CURRENT
    /// burst and the counter is lowered while the tracker lock is still
    /// held, so no newer burst can be registered in between.
    pub fn observe(
        &self,
        expectations: &ControllerExpectations<ObjectKey>,
        key: &ObjectKey,
        uid: &str,
    ) -> bool {
        let mut st = self.lock();
        let Some(burst) = st.pending.get_mut(key) else {
            return false;
        };
        if !burst.victims.remove(uid) {
            return false;
        }
        if burst.victims.is_empty() {
            st.pending.remove(key);
        }
        expectations.deletion_observed(key);
        true
    }

    /// Pending (not yet observed) victim UIDs of `key`.
    #[must_use]
    pub fn pending(&self, key: &ObjectKey) -> usize {
        self.lock().pending.get(key).map_or(0, |b| b.victims.len())
    }

    /// Generation of `key`'s current deletion burst, if any.
    #[must_use]
    pub fn generation(&self, key: &ObjectKey) -> Option<u64> {
        self.lock().pending.get(key).map(|b| b.generation)
    }

    /// Forgets `key`.
    pub fn forget(&self, key: &ObjectKey) {
        self.lock().pending.remove(key);
    }

    /// Forgets everything (new leadership term).
    pub fn clear(&self) {
        self.lock().pending.clear();
    }
}

/// `ReplicaSet` reconciler.
pub struct ReplicaSetController<C, S> {
    ctx: ControllerContext<C, S>,
    rs_lister: Lister<RsObj>,
    pod_lister: Lister<PodObj>,
    expectations: ControllerExpectations<ObjectKey>,
    deletions: DeletionTracker,
    burst_replicas: usize,
}

impl<C, S> core::fmt::Debug for ReplicaSetController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReplicaSetController")
            .field("expectations", &self.expectations)
            .finish_non_exhaustive()
    }
}

/// Resolves the `ReplicaSet` key controlling `pod` (verifying UID against the cache).
fn owner_rs_key(rs_lister: &Lister<RsObj>, pod: &Pod) -> Option<ObjectKey> {
    let cref = controller_ref(&pod.metadata)?;
    if cref.kind != "ReplicaSet" {
        return None;
    }
    let rs = rs_lister.get(&pod.metadata.namespace, &cref.name)?;
    (rs.metadata.uid == cref.uid)
        .then(|| ObjectKey::namespaced(&pod.metadata.namespace, &cref.name))
}

/// Upstream `getPodReplicaSets`: ReplicaSets whose selector matches an orphan pod.
fn matching_rs_keys(rs_lister: &Lister<RsObj>, pod: &Pod) -> Vec<ObjectKey> {
    let labels = pod.metadata.labels_or_empty();
    rs_lister
        .list_namespace(&pod.metadata.namespace)
        .iter()
        .filter(|rs| selector_matches(rs.spec.selector.as_deref(), labels))
        .map(|rs| ObjectKey::namespaced(&rs.metadata.namespace, &rs.metadata.name))
        .collect()
}

/// Maps a pod informer event to the `ReplicaSet` keys to sync, recording
/// creation/deletion observations (upstream `addPod` / `updatePod` / `deletePod`).
fn map_pod_event(
    rs_lister: &Lister<RsObj>,
    expectations: &ControllerExpectations<ObjectKey>,
    deletions: &DeletionTracker,
    event: &InformerEvent<PodObj>,
) -> Vec<ObjectKey> {
    match event {
        InformerEvent::Added(pod) => {
            if let Some(key) = owner_rs_key(rs_lister, pod) {
                if pod.metadata.deletion_timestamp.is_some() {
                    deletions.observe(expectations, &key, &pod.metadata.uid);
                } else {
                    expectations.creation_observed(&key);
                }
                return vec![key];
            }
            matching_rs_keys(rs_lister, pod)
        }
        InformerEvent::Modified { old, new } => {
            let mut keys = Vec::new();
            let new_key = owner_rs_key(rs_lister, new);
            if new.metadata.deletion_timestamp.is_some()
                && old.metadata.deletion_timestamp.is_none()
            {
                if let Some(k) = &new_key {
                    deletions.observe(expectations, k, &new.metadata.uid);
                }
            }
            if let Some(old_key) = owner_rs_key(rs_lister, old) {
                if new_key.as_ref() != Some(&old_key) {
                    keys.push(old_key);
                }
            }
            match new_key {
                Some(k) => keys.push(k),
                None => keys.extend(matching_rs_keys(rs_lister, new)),
            }
            keys
        }
        InformerEvent::Deleted(pod) => {
            let Some(key) = owner_rs_key(rs_lister, pod) else {
                return Vec::new();
            };
            // Deduplicated by UID: a prior graceful-deletion `Modified` event
            // for the same Pod already lowered the expectation.
            deletions.observe(expectations, &key, &pod.metadata.uid);
            vec![key]
        }
        InformerEvent::Resync(pod) => owner_rs_key(rs_lister, pod).into_iter().collect(),
    }
}

impl<C, S> ReplicaSetController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        rs_informer: &SharedIndexInformer<RsObj>,
        pod_informer: &SharedIndexInformer<PodObj>,
        expectations: ControllerExpectations<ObjectKey>,
    ) -> Self {
        ensure_owner_uid_index(rs_informer);
        ensure_owner_uid_index(pod_informer);
        Self {
            ctx,
            rs_lister: rs_informer.lister(),
            pod_lister: pod_informer.lister(),
            expectations,
            deletions: DeletionTracker::default(),
            burst_replicas: BURST_REPLICAS,
        }
    }

    /// Overrides `burstReplicas` (`>= 1`).
    #[must_use]
    pub fn with_burst_replicas(mut self, burst: usize) -> Self {
        self.burst_replicas = burst.max(1);
        self
    }

    /// Builds the informer-wired [`Controller`] (ReplicaSet primary watch +
    /// Pod secondary watch with expectation observation).
    pub fn into_controller(
        self,
        config: ControllerConfig,
        rs_informer: &SharedIndexInformer<RsObj>,
        pod_informer: &SharedIndexInformer<PodObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let rs_lister = self.rs_lister.clone();
        let expectations = self.expectations.clone();
        let deletions = self.deletions.clone();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(rs_informer);
        ctrl.watch_informer_many(pod_informer, move |ev| {
            map_pod_event(&rs_lister, &expectations, &deletions, ev)
        });
        Ok(ctrl)
    }

    /// Borrows the shared [`ControllerExpectations`].
    #[must_use]
    pub const fn expectations(&self) -> &ControllerExpectations<ObjectKey> {
        &self.expectations
    }

    /// Borrows the per-Pod-UID [`DeletionTracker`].
    #[must_use]
    pub const fn deletions(&self) -> &DeletionTracker {
        &self.deletions
    }

    /// Hook run at the start of every leadership term: expectations recorded
    /// in a previous term (whose in-flight creations/deletions may have been
    /// aborted by lease loss) are discarded so no ReplicaSet stays gated —
    /// and therefore under-replicated — after re-election.
    pub fn term_reset_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let expectations = self.expectations.clone();
        let deletions = self.deletions.clone();
        move || {
            expectations.clear();
            deletions.clear();
        }
    }

    async fn can_adopt(&self, rs: &ReplicaSet) -> Result<(), ControllerError> {
        let fresh: RsObj = self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::namespaced(rs.metadata.namespace.clone()),
                &rs.metadata.name,
                &GetOptions::default(),
            )
            .await
            .map_err(client_err)?;
        if fresh.metadata.uid != rs.metadata.uid {
            return Err(ControllerError::reconcile(format!(
                "original ReplicaSet {}/{} is gone: got uid {}, wanted {}",
                rs.metadata.namespace, rs.metadata.name, fresh.metadata.uid, rs.metadata.uid
            )));
        }
        if fresh.metadata.deletion_timestamp.is_some() {
            return Err(ControllerError::reconcile(format!(
                "ReplicaSet {}/{} has just been deleted at {:?}",
                rs.metadata.namespace, rs.metadata.name, fresh.metadata.deletion_timestamp
            )));
        }
        Ok(())
    }

    /// Upstream `PodControllerRefManager.ClaimPods`.
    async fn claim_pods(
        &self,
        rs: &ReplicaSet,
        pods: Vec<Arc<PodObj>>,
    ) -> Result<Vec<Arc<PodObj>>, ControllerError> {
        let selector = rs.spec.selector.as_deref();
        let mut claimed = Vec::with_capacity(pods.len());
        let mut adopt_checked = false;
        for pod in pods {
            let matches = selector_matches(selector, pod.metadata.labels_or_empty());
            match classify_claim(&rs.metadata, &pod.metadata, matches) {
                ClaimDecision::Owned => claimed.push(pod),
                ClaimDecision::Ignore => {}
                ClaimDecision::Adopt => {
                    if !adopt_checked {
                        self.can_adopt(rs).await?;
                        adopt_checked = true;
                    }
                    let mut refs = pod.metadata.owner_references.clone();
                    refs.push(new_controller_ref(rs));
                    match patch_owner_references(&self.ctx.sink, &self.ctx.request, &pod, &refs)
                        .await
                    {
                        Ok(fresh) => claimed.push(Arc::new(fresh)),
                        Err(e) if is_not_found(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
                ClaimDecision::Release => {
                    let mut refs = pod.metadata.owner_references.clone();
                    refs.retain(|r| r.uid != rs.metadata.uid);
                    match patch_owner_references(&self.ctx.sink, &self.ctx.request, &pod, &refs)
                        .await
                    {
                        Ok(_) => {}
                        Err(e) if is_not_found(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(claimed)
    }

    fn related_pods(&self, rs: &ReplicaSet, claimed: &[Arc<PodObj>]) -> Vec<Arc<PodObj>> {
        let Some(owner) = controller_ref(&rs.metadata) else {
            return claimed.to_vec();
        };
        let related_rs: Vec<String> =
            list_namespace_by_owner_uid(&self.rs_lister, &rs.metadata.namespace, &owner.uid)
                .iter()
                .filter(|r| controller_ref(&r.metadata).is_some_and(|c| c.uid == owner.uid))
                .map(|r| r.metadata.uid.clone())
                .collect();
        let mut out = Vec::new();
        for rs_uid in &related_rs {
            for p in list_namespace_by_owner_uid(&self.pod_lister, &rs.metadata.namespace, rs_uid) {
                if controller_ref(&p.metadata).is_some_and(|c| c.uid == *rs_uid) {
                    out.push(p);
                }
            }
        }
        out
    }

    async fn create_one(&self, rs: &ReplicaSet) -> Result<bool, ControllerError> {
        let pod = pod_from_template(
            &rs.spec.template,
            &rs.metadata.namespace,
            format!("{}-", rs.metadata.name),
            new_controller_ref(rs),
        );
        match self
            .ctx
            .sink
            .create_typed(&self.ctx.request, &pod, &CreateOptions::default())
            .await
        {
            Ok(created) => {
                self.ctx.emit_event(
                    "replicaset-controller",
                    object_ref(rs),
                    "Normal",
                    "SuccessfulCreate",
                    format!("Created pod: {}", created.metadata.name),
                );
                Ok(true)
            }
            // Only the namespace-lifecycle `NamespaceTerminating` denial is a
            // terminal skip (no Pod will ever be observed). Every other 403
            // (ResourceQuota, RBAC, webhook) is a failure: it lowers the
            // expectation, surfaces as `ReplicaFailure`/`FailedCreate`, and
            // the ReplicaSet is retried with backoff.
            Err(e) if is_namespace_terminating(&e) || is_already_exists(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Upstream `manageReplicas`.
    async fn manage_replicas(
        &self,
        key: &ObjectKey,
        claimed: &[Arc<PodObj>],
        rs: &ReplicaSet,
    ) -> Result<(), ControllerError> {
        let desired = usize::try_from(rs_replicas(rs).max(0)).unwrap_or(0);
        let have = claimed.len();
        if have < desired {
            let diff = (desired - have).min(self.burst_replicas);
            self.expectations.expect_creations(key.clone(), diff);
            let (ok, err) =
                slow_start_batch(diff, SLOW_START_INITIAL_BATCH_SIZE, || self.create_one(rs)).await;
            for _ in ok..diff {
                self.expectations.creation_observed(key);
            }
            return err.map_or(Ok(()), Err);
        }
        if have > desired {
            let diff = (have - desired).min(self.burst_replicas);
            let related = self.related_pods(rs, claimed);
            let victims = pods_to_delete(claimed, &related, diff, self.ctx.now());
            self.deletions.expect(
                &self.expectations,
                key,
                victims.iter().map(|p| p.metadata.uid.clone()),
            );
            let mut first_err = None;
            run_bounded(
                victims.into_iter().map(|pod| async move {
                    let opts = DeleteOptions {
                        preconditions: Some(Box::new(Preconditions {
                            uid: Some(pod.metadata.uid.clone()),
                            resource_version: None,
                        })),
                        ..DeleteOptions::default()
                    };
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
                    (pod, res)
                }),
                MAX_CONCURRENT_BATCH_OPS,
                |(pod, res)| match res {
                    Ok(_) => {
                        self.ctx.emit_event(
                            "replicaset-controller",
                            object_ref(rs),
                            "Normal",
                            "SuccessfulDelete",
                            format!("Deleted pod: {}", pod.metadata.name),
                        );
                    }
                    Err(e) => {
                        self.deletions
                            .observe(&self.expectations, key, &pod.metadata.uid);
                        if !is_not_found(&e) && first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                },
            )
            .await;
            return first_err.map_or(Ok(()), Err);
        }
        Ok(())
    }

    /// Writes `status` with the cached object's `uid` + `resourceVersion`
    /// (optimistic concurrency). A `409 Conflict` is returned as-is: the next
    /// reconcile recomputes fresh counts for the current generation/UID
    /// instead of stamping stale counts onto a newer generation.
    async fn write_status(
        &self,
        rs: &RsObj,
        status: ReplicaSetStatus,
    ) -> Result<RsObj, ControllerError> {
        let bytes = status_diff_patch_bytes(&rs.metadata, &rs.status, &status, None)?;
        send_status_patch::<S, ReplicaSet>(
            &self.ctx.sink,
            &self.ctx.request,
            &rs.metadata,
            bytes,
            || {
                let mut updated = rs.clone();
                updated.status = status;
                updated
            },
        )
        .await
    }

    /// Owned Pods being gracefully deleted that have not reached a terminal
    /// phase AND whose labels still match the ReplicaSet's selector
    /// (`status.terminatingReplicas`, upstream `FilterTerminatingPods` over
    /// the selector-matched, controlled Pods — `controller_utils.go`).
    fn terminating_replicas(&self, rs: &ReplicaSet) -> i32 {
        let selector = rs.spec.selector.as_deref();
        let n =
            list_namespace_by_owner_uid(&self.pod_lister, &rs.metadata.namespace, &rs.metadata.uid)
                .iter()
                .filter(|p| controller_ref(&p.metadata).is_some_and(|c| c.uid == rs.metadata.uid))
                .filter(|p| selector_matches(selector, p.metadata.labels_or_empty()))
                .filter(|p| p.metadata.deletion_timestamp.is_some() && !is_pod_terminal(p))
                .count();
        i32::try_from(n).unwrap_or(i32::MAX)
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(rs) = self.rs_lister.get(key.namespace(), key.name()) else {
            self.expectations.delete_expectations(key);
            self.deletions.forget(key);
            return Ok(ReconcileAction::Done);
        };
        let needs_sync = self.expectations.satisfied_expectations(key);
        let selector = rs.spec.selector.as_deref();
        let candidates = claim_candidates(
            &self.pod_lister,
            key.namespace(),
            &rs.metadata.uid,
            selector,
        );
        let mut active: Vec<Arc<PodObj>> = Vec::with_capacity(candidates.len());
        let mut terminating_count = 0usize;
        for p in candidates {
            if is_pod_active(&p) {
                active.push(p);
            } else if controller_ref(&p.metadata).is_some_and(|c| c.uid == rs.metadata.uid)
                && selector_matches(selector, p.metadata.labels_or_empty())
                && p.metadata.deletion_timestamp.is_some()
                && !is_pod_terminal(&p)
            {
                terminating_count += 1;
            }
        }
        let claimed = self.claim_pods(&rs, active).await?;
        let mut manage_err = None;
        let mut scaled_down = false;
        if needs_sync && rs.metadata.deletion_timestamp.is_none() {
            let desired = usize::try_from(rs_replicas(&rs).max(0)).unwrap_or(0);
            scaled_down = claimed.len() > desired;
            if let Err(e) = self.manage_replicas(key, &claimed, &rs).await {
                manage_err = Some(e);
            }
        }
        let now = self.ctx.now();
        let mut status = calculate_status(&rs, &claimed, manage_err.as_ref(), now);
        status.terminating_replicas = Some(if scaled_down {
            self.terminating_replicas(&rs)
        } else {
            i32::try_from(terminating_count).unwrap_or(i32::MAX)
        });
        let unchanged = rs.status == status;
        // An unchanged status reads the cached entry in place (no deep clone).
        let written;
        let current: &RsObj = if unchanged {
            &rs
        } else {
            written = self.write_status(&rs, status).await?;
            &written
        };
        if let Some(e) = manage_err {
            return Err(e);
        }
        // Expectations are checked AFTER the write burst: a burst that left
        // them unsatisfied (even with an unchanged status) must still revisit
        // the ReplicaSet no later than their expiry if no Pod event arrives —
        // counted from when they were SET, never a fresh full TTL.
        let expiry = expectation_requeue(self.expectations.remaining_ttl(key), needs_sync);
        let availability = next_availability_check(current, &claimed, now);
        Ok(match earliest(expiry, availability) {
            Some(after) => ReconcileAction::RequeueAfter(after),
            None => ReconcileAction::Done,
        })
    }
}

/// Requeue delay owed to pending expectations at the end of a sync.
///
/// * `remaining` is [`ControllerExpectations::remaining_ttl`]: the time left
///   until the expectations recorded at their ORIGINAL timestamp expire
///   (`ZERO` once expired ⇒ requeue immediately);
/// * with nothing pending, a sync that skipped replica management
///   (`managed == false`: the expectations were unsatisfied at entry and have
///   been fulfilled or expired since) requeues immediately so the skipped
///   management runs now — never `Done`.
#[must_use]
pub fn expectation_requeue(remaining: Option<Duration>, managed: bool) -> Option<Duration> {
    match remaining {
        Some(left) => Some(left),
        None if !managed => Some(Duration::ZERO),
        None => None,
    }
}

/// The earlier of two optional requeue delays (`min` when both are set), so
/// a long `minReadySeconds` wait never masks an earlier expectation expiry.
#[must_use]
pub fn earliest(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

/// Upstream `replica_set.go` availability requeue: when `minReadySeconds > 0`
/// and some Pods are Ready but not yet Available, returns the minimum
/// remaining wait across those Pods (independent of any still-Pending Pods).
///
/// A Pod Ready since second `t` becomes Available at exactly `t +
/// minReadySeconds` (upstream compares `lastTransitionTime + minReadySeconds`
/// against a sub-second `now`; at whole-second precision that instant is the
/// first second at which it is Available). Ready conditions with a zero /
/// unset `lastTransitionTime` never become Available, so they are excluded
/// (they would otherwise spin a 1-second requeue loop).
#[must_use]
pub fn next_availability_check(
    rs: &ReplicaSet,
    pods: &[Arc<PodObj>],
    now: Time,
) -> Option<Duration> {
    let min_ready = rs.spec.min_ready_seconds;
    if min_ready <= 0 || rs.status.ready_replicas <= rs.status.available_replicas {
        return None;
    }
    pods.iter()
        .filter(|p| is_pod_ready(p) && !is_pod_available(p, min_ready, now))
        .filter_map(|p| pod_ready_time(p))
        .filter(|ready_at| !ready_at.is_zero())
        .map(|ready_at| {
            let at = time_add_secs(ready_at, i64::from(min_ready)).unix_seconds();
            u64::try_from(at - now.unix_seconds()).unwrap_or(0).max(1)
        })
        .min()
        .map(Duration::from_secs)
}

/// Upstream `calculateStatus` for a `ReplicaSet`.
#[must_use]
pub fn calculate_status(
    rs: &ReplicaSet,
    pods: &[Arc<PodObj>],
    manage_err: Option<&ControllerError>,
    now: Time,
) -> ReplicaSetStatus {
    let mut status = rs.status.clone();
    let template_labels = rs.spec.template.metadata.labels_or_empty();
    let mut fully = 0i32;
    let mut ready = 0i32;
    let mut available = 0i32;
    for pod in pods {
        if labels_contain(pod.metadata.labels_or_empty(), template_labels) {
            fully += 1;
        }
        if is_pod_ready(pod) {
            ready += 1;
            if is_pod_available(pod, rs.spec.min_ready_seconds, now) {
                available += 1;
            }
        }
    }
    let has_failure = status.conditions.iter().any(|c| c.type_ == REPLICA_FAILURE);
    match manage_err {
        Some(err) if !has_failure => {
            let count = i32::try_from(pods.len()).unwrap_or(i32::MAX);
            let reason = match count.cmp(&rs_replicas(rs)) {
                core::cmp::Ordering::Less => "FailedCreate",
                core::cmp::Ordering::Greater => "FailedDelete",
                core::cmp::Ordering::Equal => "",
            };
            status.conditions.push(ReplicaSetCondition {
                type_: REPLICA_FAILURE.to_owned(),
                status: "True".to_owned(),
                last_transition_time: now,
                reason: reason.to_owned(),
                message: err.message().to_owned(),
            });
        }
        None if has_failure => status.conditions.retain(|c| c.type_ != REPLICA_FAILURE),
        _ => {}
    }
    status.replicas = i32::try_from(pods.len()).unwrap_or(i32::MAX);
    status.fully_labeled_replicas = fully;
    status.ready_replicas = ready;
    status.available_replicas = available;
    status.observed_generation = rs.metadata.generation;
    status
}

impl<C, S> Reconciler<ObjectKey> for ReplicaSetController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(&key).await
    }
}

/// Generates the `ReplicaSet`'s `ObjectKey`.
#[must_use]
pub fn rs_key(rs: &ReplicaSet) -> ObjectKey {
    ObjectKey::namespaced(&rs.metadata.namespace, &rs.metadata.name)
}

const _: () = assert!(core::mem::size_of::<ClaimDecision>() == 1);

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::PodCondition;

    #[test]
    fn deletion_tracker_lowers_expectations_once_per_pod_uid() {
        let exp = ControllerExpectations::new();
        let tracker = DeletionTracker::default();
        let key = ObjectKey::namespaced("ns", "rs");
        tracker.expect(&exp, &key, ["a".to_owned(), "b".to_owned()]);
        assert!(!exp.satisfied_expectations(&key));
        // Graceful delete (Modified) then final Deleted for the same Pod.
        assert!(tracker.observe(&exp, &key, "a"));
        assert!(!tracker.observe(&exp, &key, "a"));
        assert!(!exp.satisfied_expectations(&key), "double-decrement");
        assert_eq!(tracker.pending(&key), 1);
        assert!(tracker.observe(&exp, &key, "b"));
        assert!(exp.satisfied_expectations(&key));
        // Unknown Pods never lower anything.
        assert!(!tracker.observe(&exp, &key, "zzz"));
    }

    #[test]
    fn term_reset_clears_expectations_and_tracker() {
        let exp: ControllerExpectations<ObjectKey> = ControllerExpectations::new();
        let tracker = DeletionTracker::default();
        let key = ObjectKey::namespaced("ns", "rs");
        tracker.expect(&exp, &key, ["a".to_owned()]);
        exp.expect_creations(ObjectKey::namespaced("ns", "other"), 3);
        assert!(!exp.satisfied_expectations(&key));
        // What `term_reset_hook` runs at the start of each leadership term.
        exp.clear();
        tracker.clear();
        assert!(exp.satisfied_expectations(&key));
        assert!(exp.satisfied_expectations(&ObjectKey::namespaced("ns", "other")));
        assert_eq!(tracker.pending(&key), 0);
    }

    fn ready_pod(ready_at: i64) -> Arc<PodObj> {
        let mut p = Pod::default();
        p.status.conditions = vec![PodCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            last_transition_time: Time::from_unix_seconds(ready_at),
            ..PodCondition::default()
        }];
        Arc::new(Kube::new(p))
    }

    #[test]
    fn min_ready_requeue_uses_the_earliest_pending_pod() {
        let mut rs = ReplicaSet::default();
        rs.spec.min_ready_seconds = 10;
        rs.status.ready_replicas = 3;
        rs.status.available_replicas = 1;
        let now = Time::from_unix_seconds(1_000);
        // Ready at 995 (5s left), 992 (2s left), 980 (already available).
        let pods = vec![ready_pod(995), ready_pod(992), ready_pod(980)];
        let wait = next_availability_check(&rs, &pods, now).unwrap();
        assert_eq!(wait, Duration::from_secs(2));
        // Nothing pending → no requeue.
        rs.status.available_replicas = 3;
        assert_eq!(next_availability_check(&rs, &pods, now), None);
    }

    /// R2 P2-7: Ready at `t` with `minReadySeconds = d` is Available at
    /// exactly `t + d` (not `t + d + 1`), and a zero `lastTransitionTime`
    /// never schedules a 1-second requeue loop.
    #[test]
    fn r2_p2_7_available_exactly_at_ready_plus_min_ready() {
        let pod = ready_pod(100);
        assert!(!is_pod_available(&pod, 10, Time::from_unix_seconds(109)));
        assert!(is_pod_available(&pod, 10, Time::from_unix_seconds(110)));
        let mut rs = ReplicaSet::default();
        rs.spec.min_ready_seconds = 10;
        rs.status.ready_replicas = 1;
        rs.status.available_replicas = 0;
        let wait = next_availability_check(&rs, &[ready_pod(100)], Time::from_unix_seconds(104));
        assert_eq!(wait, Some(Duration::from_secs(6)));
        // Zero / unset lastTransitionTime: never Available, never requeued.
        let mut zero = (*ready_pod(0)).clone();
        for c in &mut zero.status.conditions {
            c.last_transition_time = Time::default();
        }
        assert!(
            zero.status
                .conditions
                .iter()
                .all(|c| c.last_transition_time.is_zero())
        );
        let zero = Arc::new(zero);
        assert!(!is_pod_available(&zero, 10, Time::from_unix_seconds(1_000)));
        assert_eq!(
            next_availability_check(&rs, &[zero], Time::from_unix_seconds(1_000)),
            None
        );
    }

    /// R2 P2-6: the expectation expiry and the availability wait combine to
    /// the EARLIER of the two.
    #[test]
    fn r2_p2_6_requeue_delays_combine_to_the_earliest() {
        let s = |n| Some(Duration::from_secs(n));
        assert_eq!(earliest(s(300), s(5)), s(5));
        assert_eq!(earliest(s(3), s(600)), s(3));
        assert_eq!(earliest(None, s(7)), s(7));
        assert_eq!(earliest(s(9), None), s(9));
        assert_eq!(earliest(None, None), None);
    }

    /// R2 P2-5: a Pod deletion observed concurrently with the burst
    /// registration can never consume a victim UID before the counter is
    /// raised (which would leave the raised counter stuck until expiry).
    #[test]
    fn r2_p2_5_deletion_registration_is_atomic_with_observation() {
        for i in 0..2_000 {
            let exp: ControllerExpectations<ObjectKey> = ControllerExpectations::new();
            let tracker = DeletionTracker::default();
            let key = ObjectKey::namespaced("ns", "rs");
            let uid = format!("victim-{i}");
            std::thread::scope(|scope| {
                scope.spawn(|| tracker.expect(&exp, &key, [uid.clone()]));
                scope.spawn(|| {
                    while !tracker.observe(&exp, &key, &uid) {
                        std::hint::spin_loop();
                    }
                });
            });
            assert!(
                exp.satisfied_expectations(&key),
                "iteration {i}: counter left raised after its only victim was observed"
            );
            assert_eq!(tracker.pending(&key), 0);
        }
    }

    /// R3 P2-1: the expectation requeue counts down from the ORIGINAL
    /// timestamp (an availability retry at minute 4 of a 5-minute TTL waits
    /// one more minute, not five), expired expectations requeue immediately,
    /// and a sync that skipped management never ends `Done`.
    #[test]
    fn r3_p2_1_expectation_requeue_uses_the_remaining_ttl() {
        use rk_controller_runtime::{ManualRuntimeClock, RuntimeClock};
        let clock = ManualRuntimeClock::paused();
        let exp: ControllerExpectations<ObjectKey> = ControllerExpectations::with_ttl(
            Duration::from_secs(300),
            RuntimeClock::Manual(Arc::clone(&clock)),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let key = ObjectKey::namespaced("ns", "rs");
        exp.expect_creations(key.clone(), 2);
        clock.advance(Duration::from_secs(240));
        // Expectations have 60s left (not a fresh 300s): they win over a
        // 90s availability wait.
        let expiry = expectation_requeue(exp.remaining_ttl(&key), false);
        assert_eq!(expiry, Some(Duration::from_secs(60)));
        assert_eq!(
            earliest(expiry, Some(Duration::from_secs(90))),
            Some(Duration::from_secs(60))
        );
        // Expired mid-reconcile after management was skipped: immediate.
        clock.advance(Duration::from_secs(60));
        assert_eq!(
            expectation_requeue(exp.remaining_ttl(&key), false),
            Some(Duration::ZERO)
        );
        assert!(exp.satisfied_expectations(&key));
        // Evicted (nothing pending) but management was skipped: immediate.
        assert_eq!(
            expectation_requeue(exp.remaining_ttl(&key), false),
            Some(Duration::ZERO)
        );
        // Nothing pending after a managed sync: no expectation requeue.
        assert_eq!(expectation_requeue(None, true), None);
    }

    /// R3 P2-2: an observation of an EXPIRED burst's victim racing the
    /// registration of a NEW burst never decrements the new burst's
    /// counter (removal + decrement are one critical section with the
    /// registration).
    #[test]
    fn r3_p2_2_old_burst_observation_never_decrements_a_new_burst() {
        for i in 0..2_000 {
            let exp: ControllerExpectations<ObjectKey> = ControllerExpectations::new();
            let tracker = DeletionTracker::default();
            let key = ObjectKey::namespaced("ns", "rs");
            let (old, new) = (format!("old-{i}"), format!("new-{i}"));
            tracker.expect(&exp, &key, [old.clone()]);
            let g1 = tracker.generation(&key);
            std::thread::scope(|scope| {
                scope.spawn(|| tracker.observe(&exp, &key, &old));
                // The old burst "expired": a new one replaces it.
                scope.spawn(|| tracker.expect(&exp, &key, [new.clone()]));
            });
            assert_eq!(tracker.pending(&key), 1, "iteration {i}");
            assert!(tracker.generation(&key) > g1, "iteration {i}");
            assert!(
                !exp.satisfied_expectations(&key),
                "iteration {i}: the new burst's counter was decremented by an old victim"
            );
            assert!(!tracker.observe(&exp, &key, &old), "iteration {i}");
            assert!(tracker.observe(&exp, &key, &new), "iteration {i}");
            assert!(exp.satisfied_expectations(&key), "iteration {i}");
        }
    }

    #[tokio::test]
    async fn slow_start_batch_runs_each_batch_concurrently_and_stops_after_failing_batch() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Batches for count=7, initial=1 are sizes 1, 2, 4.
        // Verify batch of size 4 runs all 4 futures concurrently via a barrier.
        let started = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(4));

        let (ok, err) = slow_start_batch(7, 1, || {
            let idx = started.fetch_add(1, Ordering::SeqCst);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let barrier = Arc::clone(&barrier);
            async move {
                let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(cur, Ordering::SeqCst);
                if idx >= 3 {
                    // All 4 ops of the 3rd batch must be active concurrently to pass the barrier.
                    barrier.wait().await;
                }
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Ok(true)
            }
        })
        .await;
        assert_eq!(ok, 7);
        assert!(err.is_none());
        assert_eq!(max_in_flight.load(Ordering::SeqCst), 4);

        // Error in batch 2 (indices 1, 2) must still count successes in batch 2
        // and stop before batch 3 (indices 3..7).
        let calls = Arc::new(AtomicUsize::new(0));
        let (ok, err) = slow_start_batch(7, 1, || {
            let idx = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if idx == 2 {
                    Err(ControllerError::reconcile("boom"))
                } else {
                    Ok(true)
                }
            }
        })
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(ok, 2);
        assert!(err.is_some());
    }
}
