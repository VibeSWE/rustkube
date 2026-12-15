//! `ReplicationController` controller (upstream
//! `pkg/controller/replication/replication_controller.go` wrapping
//! `pkg/controller/replicaset/replica_set.go`).
//!
//! * Claims Pods via `ControllerRef` (`apiVersion: v1`,
//!   `kind: ReplicationController`): adopts matching orphans after a live owner
//!   re-check, releases owned Pods whose labels no longer match, and never
//!   adopts Pods already controlled by another controller.
//! * Gates every create/delete burst behind [`ControllerExpectations`] and a
//!   UID-deduplicated [`DeletionTracker`] so in-flight watches never trigger
//!   duplicate creations or double-decremented deletions.
//! * Scales up with `slowStartBatch` (`SlowStartInitialBatchSize = 1`, bounded
//!   by `burstReplicas = 500`) and down with upstream's deletion ranking.
//! * Publishes `replicas`, `fullyLabeledReplicas`, `readyReplicas`,
//!   `availableReplicas`, `observedGeneration`, and `ReplicaFailure` condition
//!   (ReplicationController has no `terminatingReplicas` field).

use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{
    Pod, ReplicationController, ReplicationControllerCondition, ReplicationControllerStatus,
};
use rk_api_meta::{DeleteOptions, Preconditions, Time};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ReconcileAction,
    ReconcileContext, Reconciler, WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::patch::{patch_owner_references, send_status_patch, status_diff_patch_bytes};
use crate::replicaset::{
    BURST_REPLICAS, DeletionTracker, REPLICA_FAILURE, SLOW_START_INITIAL_BATCH_SIZE, earliest,
    expectation_requeue, slow_start_batch,
};
use crate::resource::Kube;
use crate::util::{
    ClaimDecision, ControllerContext, classify_claim, client_err, controller_ref,
    is_already_exists, is_namespace_terminating, is_not_found, is_pod_active, is_pod_available,
    is_pod_ready, labels_contain, new_controller_ref, object_ref, pod_from_template,
    pod_ready_time, pods_to_delete, time_add_secs,
};

/// Event component name matching upstream `pkg/controller/replication`.
pub const EVENT_COMPONENT: &str = "replication-controller";

type RcObj = Kube<ReplicationController>;
type PodObj = Kube<Pod>;

/// Effective `spec.replicas` (defaults to `1`).
#[must_use]
pub fn rc_replicas(rc: &ReplicationController) -> i32 {
    rc.spec.replicas.unwrap_or(1)
}

/// `true` when `rc.spec.selector` is non-empty and every equality entry
/// matches `labels`.
#[must_use]
pub fn rc_selector_matches(rc: &ReplicationController, labels: &BTreeMap<String, String>) -> bool {
    rc.spec
        .selector
        .as_ref()
        .is_some_and(|sel| !sel.is_empty() && labels_contain(labels, sel))
}

/// Generates the `ReplicationController`'s [`ObjectKey`].
#[must_use]
pub fn rc_key(rc: &ReplicationController) -> ObjectKey {
    ObjectKey::namespaced(&rc.metadata.namespace, &rc.metadata.name)
}

/// Informers required by [`ReplicationControllerController`].
#[derive(Clone)]
pub struct ReplicationControllerInformers {
    /// `core/v1` `ReplicationController`s.
    pub replication_controllers: SharedIndexInformer<RcObj>,
    /// `core/v1` `Pod`s.
    pub pods: SharedIndexInformer<PodObj>,
}

impl core::fmt::Debug for ReplicationControllerInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReplicationControllerInformers")
            .finish_non_exhaustive()
    }
}

/// `ReplicationController` reconciler.
pub struct ReplicationControllerController<C, S> {
    ctx: ControllerContext<C, S>,
    rc_lister: Lister<RcObj>,
    pod_lister: Lister<PodObj>,
    expectations: ControllerExpectations<ObjectKey>,
    deletions: DeletionTracker,
    burst_replicas: usize,
}

impl<C, S> core::fmt::Debug for ReplicationControllerController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReplicationControllerController")
            .field("expectations", &self.expectations)
            .finish_non_exhaustive()
    }
}

#[cold]
#[inline(never)]
fn missing_template_err(rc: &ReplicationController) -> ControllerError {
    ControllerError::reconcile(format!(
        "ReplicationController {}/{} has no spec.template",
        rc.metadata.namespace, rc.metadata.name
    ))
}

#[cold]
#[inline(never)]
fn adopt_gone_err(rc: &ReplicationController, got_uid: &str) -> ControllerError {
    ControllerError::reconcile(format!(
        "original ReplicationController {}/{} is gone: got uid {got_uid}, wanted {}",
        rc.metadata.namespace, rc.metadata.name, rc.metadata.uid
    ))
}

#[cold]
#[inline(never)]
fn adopt_deleted_err(rc: &ReplicationController) -> ControllerError {
    ControllerError::reconcile(format!(
        "ReplicationController {}/{} has just been deleted",
        rc.metadata.namespace, rc.metadata.name
    ))
}

/// Resolves the `ReplicationController` key controlling `pod` (verifying UID
/// against the informer cache).
fn owner_rc_key(rc_lister: &Lister<RcObj>, pod: &Pod) -> Option<ObjectKey> {
    let cref = controller_ref(&pod.metadata)?;
    if cref.kind != "ReplicationController" {
        return None;
    }
    let rc = rc_lister.get(&pod.metadata.namespace, &cref.name)?;
    (rc.metadata.uid == cref.uid)
        .then(|| ObjectKey::namespaced(&pod.metadata.namespace, &cref.name))
}

/// Upstream `GetPodControllers`: ReplicationControllers whose selector matches
/// an orphan Pod.
fn matching_rc_keys(rc_lister: &Lister<RcObj>, pod: &Pod) -> Vec<ObjectKey> {
    let labels = pod.metadata.labels_or_empty();
    rc_lister
        .list_namespace(&pod.metadata.namespace)
        .iter()
        .filter(|rc| rc_selector_matches(rc, labels))
        .map(|rc| ObjectKey::namespaced(&rc.metadata.namespace, &rc.metadata.name))
        .collect()
}

/// Maps a Pod informer event to the `ReplicationController` keys to sync,
/// recording creation/deletion expectation observations.
fn map_pod_event(
    rc_lister: &Lister<RcObj>,
    expectations: &ControllerExpectations<ObjectKey>,
    deletions: &DeletionTracker,
    event: &InformerEvent<PodObj>,
) -> Vec<ObjectKey> {
    match event {
        InformerEvent::Added(pod) => {
            if let Some(key) = owner_rc_key(rc_lister, pod) {
                if pod.metadata.deletion_timestamp.is_some() {
                    deletions.observe(expectations, &key, &pod.metadata.uid);
                } else {
                    expectations.creation_observed(&key);
                }
                return vec![key];
            }
            matching_rc_keys(rc_lister, pod)
        }
        InformerEvent::Modified { old, new } => {
            let mut keys = Vec::new();
            let new_key = owner_rc_key(rc_lister, new);
            if new.metadata.deletion_timestamp.is_some()
                && old.metadata.deletion_timestamp.is_none()
            {
                if let Some(k) = &new_key {
                    deletions.observe(expectations, k, &new.metadata.uid);
                }
            }
            if let Some(old_key) = owner_rc_key(rc_lister, old) {
                if new_key.as_ref() != Some(&old_key) {
                    keys.push(old_key);
                }
            }
            match new_key {
                Some(k) => keys.push(k),
                None => keys.extend(matching_rc_keys(rc_lister, new)),
            }
            keys
        }
        InformerEvent::Deleted(pod) => {
            let Some(key) = owner_rc_key(rc_lister, pod) else {
                return Vec::new();
            };
            deletions.observe(expectations, &key, &pod.metadata.uid);
            vec![key]
        }
        InformerEvent::Resync(pod) => owner_rc_key(rc_lister, pod).into_iter().collect(),
    }
}

impl<C, S> ReplicationControllerController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        informers: &ReplicationControllerInformers,
        expectations: ControllerExpectations<ObjectKey>,
    ) -> Self {
        Self {
            ctx,
            rc_lister: informers.replication_controllers.lister(),
            pod_lister: informers.pods.lister(),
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

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        informers: &ReplicationControllerInformers,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let rc_lister = self.rc_lister.clone();
        let expectations = self.expectations.clone();
        let deletions = self.deletions.clone();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(&informers.replication_controllers);
        ctrl.watch_informer_many(&informers.pods, move |ev| {
            map_pod_event(&rc_lister, &expectations, &deletions, ev)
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

    /// Hook run at the start of every leadership term: discards stale
    /// expectations from any prior term.
    pub fn term_reset_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let expectations = self.expectations.clone();
        let deletions = self.deletions.clone();
        move || {
            expectations.clear();
            deletions.clear();
        }
    }

    async fn can_adopt(&self, rc: &ReplicationController) -> Result<(), ControllerError> {
        let fresh: RcObj = self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::namespaced(rc.metadata.namespace.clone()),
                &rc.metadata.name,
                &GetOptions::default(),
            )
            .await
            .map_err(client_err)?;
        if fresh.metadata.uid != rc.metadata.uid {
            return Err(adopt_gone_err(rc, &fresh.metadata.uid));
        }
        if fresh.metadata.deletion_timestamp.is_some() {
            return Err(adopt_deleted_err(rc));
        }
        Ok(())
    }

    /// Upstream `PodControllerRefManager.ClaimPods`.
    async fn claim_pods(
        &self,
        rc: &ReplicationController,
        pods: Vec<Arc<PodObj>>,
    ) -> Result<Vec<Arc<PodObj>>, ControllerError> {
        let mut claimed = Vec::with_capacity(pods.len());
        let mut adopt_checked = false;
        for pod in pods {
            let matches = rc_selector_matches(rc, pod.metadata.labels_or_empty());
            match classify_claim(&rc.metadata, &pod.metadata, matches) {
                ClaimDecision::Owned => claimed.push(pod),
                ClaimDecision::Ignore => {}
                ClaimDecision::Adopt => {
                    if !adopt_checked {
                        self.can_adopt(rc).await?;
                        adopt_checked = true;
                    }
                    let mut refs = pod.metadata.owner_references.clone();
                    refs.push(new_controller_ref(rc));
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
                    refs.retain(|r| r.uid != rc.metadata.uid);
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

    async fn create_one(&self, rc: &ReplicationController) -> Result<bool, ControllerError> {
        let Some(template) = rc.spec.template.as_deref() else {
            return Err(missing_template_err(rc));
        };
        let pod = pod_from_template(
            template,
            &rc.metadata.namespace,
            format!("{}-", rc.metadata.name),
            new_controller_ref(rc),
        );
        match self
            .ctx
            .sink
            .create_typed(&self.ctx.request, &pod, &CreateOptions::default())
            .await
        {
            Ok(created) => {
                self.ctx.emit_event(
                    EVENT_COMPONENT,
                    object_ref(rc),
                    "Normal",
                    "SuccessfulCreate",
                    format!("Created pod: {}", created.metadata.name),
                );
                Ok(true)
            }
            Err(e) if is_namespace_terminating(&e) || is_already_exists(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Upstream `manageReplicas`.
    async fn manage_replicas(
        &self,
        key: &ObjectKey,
        claimed: &[Arc<PodObj>],
        rc: &ReplicationController,
    ) -> Result<(), ControllerError> {
        let desired = usize::try_from(rc_replicas(rc).max(0)).unwrap_or(0);
        let have = claimed.len();
        if have < desired {
            let diff = (desired - have).min(self.burst_replicas);
            self.expectations.expect_creations(key.clone(), diff);
            let (ok, err) =
                slow_start_batch(diff, SLOW_START_INITIAL_BATCH_SIZE, || self.create_one(rc)).await;
            for _ in ok..diff {
                self.expectations.creation_observed(key);
            }
            return err.map_or(Ok(()), Err);
        }
        if have > desired {
            let diff = (have - desired).min(self.burst_replicas);
            let victims = pods_to_delete(claimed, claimed, diff, self.ctx.now());
            self.deletions.expect(
                &self.expectations,
                key,
                victims.iter().map(|p| p.metadata.uid.clone()),
            );
            let mut first_err = None;
            crate::replicaset::run_bounded(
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
                crate::replicaset::MAX_CONCURRENT_BATCH_OPS,
                |(pod, res)| match res {
                    Ok(_) => {
                        self.ctx.emit_event(
                            EVENT_COMPONENT,
                            object_ref(rc),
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

    async fn write_status(
        &self,
        rc: &RcObj,
        status: ReplicationControllerStatus,
    ) -> Result<RcObj, ControllerError> {
        let bytes = status_diff_patch_bytes(&rc.metadata, &rc.status, &status, None)?;
        send_status_patch::<S, ReplicationController>(
            &self.ctx.sink,
            &self.ctx.request,
            &rc.metadata,
            bytes,
            || {
                let mut updated = rc.clone();
                updated.status = status;
                updated
            },
        )
        .await
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(rc) = self.rc_lister.get(key.namespace(), key.name()) else {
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
        let claimed = self.claim_pods(&rc, active).await?;
        let mut manage_err = None;
        if needs_sync && rc.metadata.deletion_timestamp.is_none() {
            if let Err(e) = self.manage_replicas(key, &claimed, &rc).await {
                manage_err = Some(e);
            }
        }
        let now = self.ctx.now();
        let status = calculate_status(&rc, &claimed, manage_err.as_ref(), now);
        let unchanged = rc.status == status;
        // An unchanged status reads the cached entry in place (no deep clone).
        let written;
        let current: &RcObj = if unchanged {
            &rc
        } else {
            written = self.write_status(&rc, status).await?;
            &written
        };
        if let Some(e) = manage_err {
            return Err(e);
        }
        let expiry = expectation_requeue(self.expectations.remaining_ttl(key), needs_sync);
        let availability = next_availability_check(current, &claimed, now);
        Ok(match earliest(expiry, availability) {
            Some(after) => ReconcileAction::RequeueAfter(after),
            None => ReconcileAction::Done,
        })
    }
}

/// Availability requeue delay when `minReadySeconds > 0` and some Pods are
/// Ready but not yet Available.
#[must_use]
pub fn next_availability_check(
    rc: &ReplicationController,
    pods: &[Arc<PodObj>],
    now: Time,
) -> Option<Duration> {
    let min_ready = rc.spec.min_ready_seconds;
    if min_ready <= 0 || rc.status.ready_replicas <= rc.status.available_replicas {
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

/// Upstream `calculateStatus` for a `ReplicationController`.
#[must_use]
pub fn calculate_status(
    rc: &ReplicationController,
    pods: &[Arc<PodObj>],
    manage_err: Option<&ControllerError>,
    now: Time,
) -> ReplicationControllerStatus {
    let mut status = rc.status.clone();
    let template_labels = rc
        .spec
        .template
        .as_deref()
        .map(|t| t.metadata.labels_or_empty());
    let mut fully = 0i32;
    let mut ready = 0i32;
    let mut available = 0i32;
    for pod in pods {
        if let Some(tl) = template_labels {
            if labels_contain(pod.metadata.labels_or_empty(), tl) {
                fully += 1;
            }
        }
        if is_pod_ready(pod) {
            ready += 1;
            if is_pod_available(pod, rc.spec.min_ready_seconds, now) {
                available += 1;
            }
        }
    }
    let has_failure = status.conditions.iter().any(|c| c.type_ == REPLICA_FAILURE);
    match manage_err {
        Some(err) if !has_failure => {
            let count = i32::try_from(pods.len()).unwrap_or(i32::MAX);
            let reason = match count.cmp(&rc_replicas(rc)) {
                core::cmp::Ordering::Less => "FailedCreate",
                core::cmp::Ordering::Greater => "FailedDelete",
                core::cmp::Ordering::Equal => "",
            };
            status.conditions.push(ReplicationControllerCondition {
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
    status.observed_generation = rc.metadata.generation;
    status
}

impl<C, S> Reconciler<ObjectKey> for ReplicationControllerController<C, S>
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

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{PodCondition, PodTemplateSpec};

    fn pod_with(labels: &[(&str, &str)], ready_at: Option<i64>) -> Arc<PodObj> {
        let mut p = Pod::default();
        p.metadata.labels = Some(
            labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        if let Some(t) = ready_at {
            p.status.conditions = vec![PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                last_transition_time: Time::from_unix_seconds(t),
                ..PodCondition::default()
            }];
        }
        Arc::new(Kube::new(p))
    }

    #[test]
    fn empty_selector_matches_nothing() {
        let rc = ReplicationController::default();
        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), "web".to_owned());
        assert!(!rc_selector_matches(&rc, &labels));
    }

    #[test]
    fn calculate_status_counts_and_failure_condition() {
        let mut rc = ReplicationController::default();
        rc.metadata.generation = 4;
        rc.spec.replicas = Some(3);
        rc.spec.min_ready_seconds = 10;
        let mut tl = BTreeMap::new();
        tl.insert("app".to_owned(), "web".to_owned());
        tl.insert("ver".to_owned(), "v2".to_owned());
        let mut tmpl = PodTemplateSpec::default();
        tmpl.metadata.labels = Some(tl);
        rc.spec.template = Some(Box::new(tmpl));

        let pods = vec![
            pod_with(&[("app", "web"), ("ver", "v2")], Some(100)),
            pod_with(&[("app", "web")], Some(105)),
        ];
        let err = ControllerError::reconcile("quota exceeded");
        let st = calculate_status(&rc, &pods, Some(&err), Time::from_unix_seconds(110));
        assert_eq!(st.replicas, 2);
        assert_eq!(st.fully_labeled_replicas, 1);
        assert_eq!(st.ready_replicas, 2);
        assert_eq!(st.available_replicas, 1);
        assert_eq!(st.observed_generation, 4);
        assert_eq!(st.conditions.len(), 1);
        assert_eq!(st.conditions.first().unwrap().type_, REPLICA_FAILURE);
        assert_eq!(st.conditions.first().unwrap().reason, "FailedCreate");

        // Clearing error clears ReplicaFailure.
        rc.status = st;
        let cleared = calculate_status(&rc, &pods, None, Time::from_unix_seconds(115));
        assert!(cleared.conditions.is_empty());
        assert_eq!(cleared.available_replicas, 2);
    }

    #[test]
    fn min_ready_requeue_computes_shortest_wait() {
        let mut rc = ReplicationController::default();
        rc.spec.min_ready_seconds = 10;
        rc.status.ready_replicas = 2;
        rc.status.available_replicas = 0;
        let pods = vec![pod_with(&[], Some(95)), pod_with(&[], Some(92))];
        let wait = next_availability_check(&rc, &pods, Time::from_unix_seconds(100));
        assert_eq!(wait, Some(Duration::from_secs(2)));
    }
}
