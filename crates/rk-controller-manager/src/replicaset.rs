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
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ReconcileAction,
    ReconcileContext, Reconciler, WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{
    ClaimDecision, ControllerContext, classify_claim, client_err, controller_ref,
    is_already_exists, is_namespace_terminating, is_not_found, is_pod_active, is_pod_available,
    is_pod_ready, is_pod_terminal, labels_contain, new_controller_ref, pod_from_template,
    pod_ready_time, pods_to_delete, selector_matches, time_add_secs,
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

/// Upstream `slowStartBatch`: runs `count` operations in exponentially growing
/// batches (`initial`, `2*initial`, ...), stopping after the first batch that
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
        for _ in 0..batch {
            match op().await {
                Ok(true) => successes += 1,
                Ok(false) => {}
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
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
#[derive(Clone, Debug, Default)]
pub struct DeletionTracker {
    pending: Arc<Mutex<HashMap<ObjectKey, HashSet<String>>>>,
}

impl DeletionTracker {
    /// Records `uids` as the victims of `key`'s current deletion burst and
    /// raises `expectations` accordingly.
    pub fn expect(
        &self,
        expectations: &ControllerExpectations<ObjectKey>,
        key: &ObjectKey,
        uids: impl IntoIterator<Item = String>,
    ) {
        let set: HashSet<String> = uids.into_iter().collect();
        let n = set.len();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), set);
        expectations.expect_deletions(key.clone(), n);
    }

    /// Observes the deletion of Pod `uid` owned by `key`; lowers
    /// `expectations` only the first time `uid` is seen.
    pub fn observe(
        &self,
        expectations: &ControllerExpectations<ObjectKey>,
        key: &ObjectKey,
        uid: &str,
    ) -> bool {
        let removed = {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let removed = pending.get_mut(key).is_some_and(|s| s.remove(uid));
            if pending.get(key).is_some_and(HashSet::is_empty) {
                pending.remove(key);
            }
            removed
        };
        if removed {
            expectations.deletion_observed(key);
        }
        removed
    }

    /// Pending (not yet observed) victim UIDs of `key`.
    #[must_use]
    pub fn pending(&self, key: &ObjectKey) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .map_or(0, HashSet::len)
    }

    /// Forgets `key`.
    pub fn forget(&self, key: &ObjectKey) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }

    /// Forgets everything (new leadership term).
    pub fn clear(&self) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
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
                    let mut updated = (*pod).clone();
                    updated
                        .metadata
                        .owner_references
                        .push(new_controller_ref(rs));
                    match self
                        .ctx
                        .sink
                        .update_typed(&self.ctx.request, &updated, &UpdateOptions::default())
                        .await
                    {
                        Ok(_) => claimed.push(Arc::new(updated)),
                        Err(e) if is_not_found(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
                ClaimDecision::Release => {
                    let mut updated = (*pod).clone();
                    updated
                        .metadata
                        .owner_references
                        .retain(|r| r.uid != rs.metadata.uid);
                    match self
                        .ctx
                        .sink
                        .update_typed(&self.ctx.request, &updated, &UpdateOptions::default())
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
        let related_rs: Vec<String> = self
            .rs_lister
            .list_namespace(&rs.metadata.namespace)
            .iter()
            .filter(|r| controller_ref(&r.metadata).is_some_and(|c| c.uid == owner.uid))
            .map(|r| r.metadata.uid.clone())
            .collect();
        self.pod_lister
            .list_namespace(&rs.metadata.namespace)
            .into_iter()
            .filter(|p| controller_ref(&p.metadata).is_some_and(|c| related_rs.contains(&c.uid)))
            .collect()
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
            Ok(_) => Ok(true),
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
            for pod in victims {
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
                if let Err(e) = res {
                    self.deletions
                        .observe(&self.expectations, key, &pod.metadata.uid);
                    if !is_not_found(&e) && first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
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
        let mut updated = rs.clone();
        updated.status = status;
        self.ctx
            .sink
            .update_status(&self.ctx.request, &updated, &UpdateOptions::default())
            .await
    }

    /// Owned Pods being gracefully deleted that have not reached a terminal
    /// phase (`status.terminatingReplicas`).
    fn terminating_replicas(&self, rs: &ReplicaSet) -> i32 {
        let n = self
            .pod_lister
            .list_namespace(&rs.metadata.namespace)
            .iter()
            .filter(|p| controller_ref(&p.metadata).is_some_and(|c| c.uid == rs.metadata.uid))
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
        let active: Vec<Arc<PodObj>> = self
            .pod_lister
            .list_namespace(key.namespace())
            .into_iter()
            .filter(|p| is_pod_active(p))
            .collect();
        let claimed = self.claim_pods(&rs, active).await?;
        let mut manage_err = None;
        if needs_sync && rs.metadata.deletion_timestamp.is_none() {
            if let Err(e) = self.manage_replicas(key, &claimed, &rs).await {
                manage_err = Some(e);
            }
        }
        let now = self.ctx.now();
        let mut status = calculate_status(&rs, &claimed, manage_err.as_ref(), now);
        status.terminating_replicas = Some(self.terminating_replicas(&rs));
        let unchanged = rs.status == status;
        let current = if unchanged {
            (*rs).clone()
        } else {
            self.write_status(&rs, status).await?
        };
        if let Some(e) = manage_err {
            return Err(e);
        }
        if let Some(after) = next_availability_check(&current, &claimed, now) {
            return Ok(ReconcileAction::RequeueAfter(after));
        }
        if !needs_sync {
            // Expectations still pending: make sure the ReplicaSet is revisited
            // no later than their TTL even if no further Pod event arrives.
            return Ok(ReconcileAction::RequeueAfter(self.expectations.ttl()));
        }
        Ok(ReconcileAction::Done)
    }
}

/// Upstream `replica_set.go` availability requeue: when `minReadySeconds > 0`
/// and some Pods are Ready but not yet Available, returns the minimum
/// remaining wait across those Pods (independent of any still-Pending Pods).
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
        .map(|ready_at| {
            // `is_pod_available` requires `ready_at + minReadySeconds < now`
            // at whole-second precision.
            let at = time_add_secs(ready_at, i64::from(min_ready)).unix_seconds() + 1;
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
        assert_eq!(wait, Duration::from_secs(3));
        // Nothing pending → no requeue.
        rs.status.available_replicas = 3;
        assert_eq!(next_availability_check(&rs, &pods, now), None);
    }
}
