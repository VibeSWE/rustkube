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
use std::sync::Arc;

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
    is_already_exists, is_forbidden, is_not_found, is_pod_active, is_pod_available, is_pod_ready,
    labels_contain, new_controller_ref, pod_from_template, pods_to_delete, selector_matches,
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

/// `ReplicaSet` reconciler.
pub struct ReplicaSetController<C, S> {
    ctx: ControllerContext<C, S>,
    rs_lister: Lister<RsObj>,
    pod_lister: Lister<PodObj>,
    expectations: ControllerExpectations<ObjectKey>,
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
    event: &InformerEvent<PodObj>,
) -> Vec<ObjectKey> {
    match event {
        InformerEvent::Added(pod) => {
            if let Some(key) = owner_rs_key(rs_lister, pod) {
                if pod.metadata.deletion_timestamp.is_some() {
                    expectations.deletion_observed(&key);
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
                    expectations.deletion_observed(k);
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
            // Upstream `deletePod` always lowers (a prior graceful-deletion
            // `updatePod` may already have; extra lowering is harmless).
            expectations.deletion_observed(&key);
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
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(rs_informer);
        ctrl.watch_informer_many(pod_informer, move |ev| {
            map_pod_event(&rs_lister, &expectations, ev)
        });
        Ok(ctrl)
    }

    /// Borrows the shared [`ControllerExpectations`].
    #[must_use]
    pub const fn expectations(&self) -> &ControllerExpectations<ObjectKey> {
        &self.expectations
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
            // Namespace terminating: no pod will ever be observed; treat as skipped.
            Err(e) if is_forbidden(&e) || is_already_exists(&e) => Ok(false),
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
            self.expectations
                .expect_deletions(key.clone(), victims.len());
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
                    self.expectations.deletion_observed(key);
                    if !is_not_found(&e) && first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            return first_err.map_or(Ok(()), Err);
        }
        Ok(())
    }

    async fn write_status(
        &self,
        rs: &RsObj,
        status: ReplicaSetStatus,
    ) -> Result<RsObj, ControllerError> {
        let mut updated = rs.clone();
        updated.status = status;
        match self
            .ctx
            .sink
            .update_status(&self.ctx.request, &updated, &UpdateOptions::default())
            .await
        {
            Ok(v) => Ok(v),
            Err(e) if is_conflict_retryable(&e) => {
                let mut fresh: RsObj = self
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
                fresh.status = updated.status.clone();
                fresh.status.observed_generation = fresh.metadata.generation;
                self.ctx
                    .sink
                    .update_status(&self.ctx.request, &fresh, &UpdateOptions::default())
                    .await
            }
            Err(e) => Err(e),
        }
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(rs) = self.rs_lister.get(key.namespace(), key.name()) else {
            self.expectations.delete_expectations(key);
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
        let status = calculate_status(&rs, &claimed, manage_err.as_ref(), now);
        let unchanged = rs.status == status;
        let current = if unchanged {
            (*rs).clone()
        } else {
            self.write_status(&rs, status).await?
        };
        if let Some(e) = manage_err {
            return Err(e);
        }
        let min_ready = current.spec.min_ready_seconds;
        if min_ready > 0
            && current.status.ready_replicas == rs_replicas(&current)
            && current.status.available_replicas != rs_replicas(&current)
        {
            let secs = u64::try_from(min_ready).unwrap_or(0);
            return Ok(ReconcileAction::RequeueAfter(Duration::from_secs(secs)));
        }
        Ok(ReconcileAction::Done)
    }
}

fn is_conflict_retryable(e: &ControllerError) -> bool {
    crate::util::is_conflict(e)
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
