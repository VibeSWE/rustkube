//! `Deployment` controller (upstream `pkg/controller/deployment/`).
//!
//! Implements `syncDeployment` end-to-end: `ReplicaSet` claiming via
//! `ControllerRef`, deterministic `pod-template-hash` new-RS creation with
//! collision handling, `RollingUpdate` (`maxSurge`/`maxUnavailable`,
//! surge-before-scale-down, unhealthy cleanup), `Recreate` (scale old RSs to
//! zero and wait for old pods before scaling up), proportional scaling on
//! scaling events, `paused` handling, rollback via
//! `deprecated.deployment.rollback.to`, `revisionHistoryLimit` cleanup, and
//! accurate status/conditions (`Available`, `Progressing` with
//! `progressDeadlineSeconds`, `ReplicaFailure`).

pub mod util;

use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_apps::{Deployment, DeploymentStatus, ReplicaSet, ReplicaSetSpec};
use rk_api_core::Pod;
use rk_api_meta::{DeleteOptions, LabelSelector, Preconditions, Time};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use self::util::{
    POD_TEMPLATE_HASH_LABEL, RECREATE, REVISION_ANNOTATION, ROLLBACK_TO_ANNOTATION,
    actual_replica_sum, available_replica_sum, by_creation, by_revision, by_size_newer,
    by_size_older, cond, d_replicas, deployment_complete, deployment_progressing,
    deployment_timed_out, equal_ignore_hash, existing_new_rs_annotations_need_update,
    get_condition, is_rolling_update, is_saturated, last_revision, max_revision, max_surge,
    max_unavailable, new_condition, new_rs_new_replicas, progress_deadline, reason,
    remove_condition, replicas_annotations_need_update, revision, revision_history_limit,
    rs_proportion, rs_spec_replicas, selector_with_label, set_condition,
    set_deployment_annotations_to, set_new_rs_annotations, set_replicas_annotations,
    spec_replica_sum, strip_hash,
};
use crate::patch::{
    encode_root, meta_precondition, patch_owner_references, send_object_patch, send_status_patch,
    status_diff_patch_bytes, string_map_diff,
};
use crate::resource::Kube;
use crate::util::{
    ClaimDecision, ControllerContext, claim_candidates, classify_claim, client_err, compute_hash,
    controller_ref, ensure_owner_uid_index, is_already_exists, is_conflict, is_not_found,
    join_errors, list_namespace_by_owner_uid, new_controller_ref, object_ref, selector_matches,
    time_add_secs,
};

type DObj = Kube<Deployment>;
type RsObj = Kube<ReplicaSet>;
/// A ReplicaSet as the sync works on it: the lister's shared cache entry
/// (borrowed, never deep-cloned) or the API server's reply to a write.
type RsRef = Arc<RsObj>;
type PodObj = Kube<Pod>;

/// `Deployment` reconciler.
pub struct DeploymentController<C, S> {
    ctx: ControllerContext<C, S>,
    d_lister: Lister<DObj>,
    rs_lister: Lister<RsObj>,
    pod_lister: Lister<PodObj>,
}

impl<C, S> core::fmt::Debug for DeploymentController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeploymentController")
            .finish_non_exhaustive()
    }
}

/// Parses `deprecated.deployment.rollback.to` (upstream `getRollbackTo`).
#[must_use]
pub fn rollback_to(d: &Deployment) -> Option<i64> {
    d.metadata
        .annotation(ROLLBACK_TO_ANNOTATION)
        .and_then(|v| v.parse().ok())
}

fn d_key(ns: &str, name: &str) -> ObjectKey {
    ObjectKey::namespaced(ns, name)
}

fn owner_deployment_of_rs(d_lister: &Lister<DObj>, rs: &ReplicaSet) -> Option<ObjectKey> {
    let cref = controller_ref(&rs.metadata)?;
    if cref.kind != "Deployment" {
        return None;
    }
    let d = d_lister.get(&rs.metadata.namespace, &cref.name)?;
    (d.metadata.uid == cref.uid).then(|| d_key(&rs.metadata.namespace, &cref.name))
}

fn deployments_matching_rs(d_lister: &Lister<DObj>, rs: &ReplicaSet) -> Vec<ObjectKey> {
    let labels = rs.metadata.labels_or_empty();
    d_lister
        .list_namespace(&rs.metadata.namespace)
        .iter()
        .filter(|d| selector_matches(d.spec.selector.as_deref(), labels))
        .map(|d| d_key(&d.metadata.namespace, &d.metadata.name))
        .collect()
}

fn map_rs_event(d_lister: &Lister<DObj>, event: &InformerEvent<RsObj>) -> Vec<ObjectKey> {
    let mut keys = Vec::new();
    if let Some(old) = event.old_object() {
        keys.extend(owner_deployment_of_rs(d_lister, old));
    }
    let rs = event.object();
    match owner_deployment_of_rs(d_lister, rs) {
        Some(k) => keys.push(k),
        None if controller_ref(&rs.metadata).is_none()
            && !matches!(event, InformerEvent::Deleted(_)) =>
        {
            keys.extend(deployments_matching_rs(d_lister, rs));
        }
        None => {}
    }
    keys.dedup();
    keys
}

fn map_pod_event(
    d_lister: &Lister<DObj>,
    rs_lister: &Lister<RsObj>,
    event: &InformerEvent<PodObj>,
) -> Option<ObjectKey> {
    let InformerEvent::Deleted(pod) = event else {
        return None;
    };
    let cref = controller_ref(&pod.metadata)?;
    if cref.kind != "ReplicaSet" {
        return None;
    }
    let rs = rs_lister.get(&pod.metadata.namespace, &cref.name)?;
    owner_deployment_of_rs(d_lister, &rs)
}

fn replace_rs(list: &mut [RsRef], updated: &RsRef) {
    if let Some(slot) = list
        .iter_mut()
        .find(|r| r.metadata.name == updated.metadata.name)
    {
        *slot = Arc::clone(updated);
    }
}

fn same_rs(a: &ReplicaSet, b: &ReplicaSet) -> bool {
    a.metadata.name == b.metadata.name && a.metadata.namespace == b.metadata.namespace
}

fn all_rs<'a>(old: &'a [RsRef], new_rs: Option<&'a RsObj>) -> Vec<&'a ReplicaSet> {
    old.iter()
        .map(|r| &r.0)
        .chain(new_rs.map(|r| &r.0))
        .collect()
}

/// Upstream `GetTerminatingReplicaCountForReplicaSets`
/// (`deployment_util.go`): sum of every owned ReplicaSet's
/// `status.terminatingReplicas`. A ReplicaSet the controller has never synced
/// (`observedGeneration == 0` and no `terminatingReplicas`) contributes
/// nothing; any SYNCED ReplicaSet that has not reported the field makes the
/// sum unknown (`None`).
#[must_use]
pub fn terminating_replica_sum<'a>(rss: impl IntoIterator<Item = &'a ReplicaSet>) -> Option<i32> {
    let mut sum = 0i32;
    for rs in rss {
        match rs.status.terminating_replicas {
            None if rs.status.observed_generation == 0 => {}
            None => return None,
            Some(n) => sum = sum.saturating_add(n),
        }
    }
    Some(sum)
}

/// Replica counts aggregated across all owned ReplicaSets in one pass.
struct StatusCounts {
    replicas: i32,
    updated_replicas: i32,
    ready_replicas: i32,
    available_replicas: i32,
    unavailable_replicas: i32,
    terminating_replicas: Option<i32>,
}

fn compute_status_counts<'a>(
    all: impl IntoIterator<Item = &'a ReplicaSet>,
    new_rs: Option<&ReplicaSet>,
) -> StatusCounts {
    let mut spec_total = 0i32;
    let mut replicas = 0i32;
    let mut ready = 0i32;
    let mut available = 0i32;
    let mut term_known = true;
    let mut term_sum = 0i32;
    for rs in all {
        spec_total += rs_spec_replicas(rs);
        replicas += rs.status.replicas;
        ready += rs.status.ready_replicas;
        available += rs.status.available_replicas;
        if term_known {
            match rs.status.terminating_replicas {
                None if rs.status.observed_generation == 0 => {}
                None => term_known = false,
                Some(n) => term_sum = term_sum.saturating_add(n),
            }
        }
    }
    StatusCounts {
        replicas,
        updated_replicas: new_rs.map_or(0, |r| r.status.replicas),
        ready_replicas: ready,
        available_replicas: available,
        unavailable_replicas: (spec_total - available).max(0),
        terminating_replicas: term_known.then_some(term_sum),
    }
}

fn available_condition_target(
    d: &Deployment,
    available: i32,
) -> (&'static str, &'static str, &'static str) {
    if available >= d_replicas(d) - max_unavailable(d) {
        (
            "True",
            reason::MIN_AVAILABLE,
            "Deployment has minimum availability.",
        )
    } else {
        (
            "False",
            reason::MIN_UNAVAILABLE,
            "Deployment does not have minimum availability.",
        )
    }
}

fn status_scalars_match(d: &Deployment, counts: &StatusCounts) -> bool {
    d.status.observed_generation == d.metadata.generation
        && d.status.replicas == counts.replicas
        && d.status.updated_replicas == counts.updated_replicas
        && d.status.ready_replicas == counts.ready_replicas
        && d.status.available_replicas == counts.available_replicas
        && d.status.unavailable_replicas == counts.unavailable_replicas
        && d.status.terminating_replicas == counts.terminating_replicas
}

fn build_status_from_counts(counts: &StatusCounts, d: &Deployment, now: Time) -> DeploymentStatus {
    let mut status = DeploymentStatus {
        observed_generation: d.metadata.generation,
        replicas: counts.replicas,
        updated_replicas: counts.updated_replicas,
        ready_replicas: counts.ready_replicas,
        available_replicas: counts.available_replicas,
        unavailable_replicas: counts.unavailable_replicas,
        terminating_replicas: counts.terminating_replicas,
        conditions: d.status.conditions.clone(),
        collision_count: d.status.collision_count,
    };
    let (avail_status, avail_reason, avail_msg) =
        available_condition_target(d, counts.available_replicas);
    if get_condition(&status, cond::AVAILABLE)
        .is_none_or(|c| c.status != avail_status || c.reason != avail_reason)
    {
        set_condition(
            &mut status,
            new_condition(
                cond::AVAILABLE,
                avail_status,
                avail_reason,
                avail_msg.to_owned(),
                now,
            ),
        );
    }
    status
}

fn rollout_status_unchanged(
    d: &Deployment,
    counts: &StatusCounts,
    has_deadline: bool,
    complete_rollout: bool,
    rf: Option<&rk_api_apps::ReplicaSetCondition>,
    now: Time,
) -> bool {
    if !status_scalars_match(d, counts) {
        return false;
    }
    let (avail_status, avail_reason, _) = available_condition_target(d, counts.available_replicas);
    if !get_condition(&d.status, cond::AVAILABLE)
        .is_some_and(|c| c.status == avail_status && c.reason == avail_reason)
    {
        return false;
    }
    let current = get_condition(&d.status, cond::PROGRESSING);
    let prog_ok = if !has_deadline {
        current.is_none()
    } else if complete_rollout {
        true
    } else if deployment_complete(d, &d.status) {
        current.is_some_and(|c| c.status == "True" && c.reason == reason::NEW_RS_AVAILABLE)
    } else if deployment_timed_out(d, &d.status, now) {
        current.is_some_and(|c| c.status == "False" && c.reason == reason::TIMED_OUT)
    } else {
        true
    };
    if !prog_ok {
        return false;
    }
    match rf {
        None => get_condition(&d.status, cond::REPLICA_FAILURE).is_none(),
        Some(c) => get_condition(&d.status, cond::REPLICA_FAILURE)
            .is_some_and(|cur| cur.status == c.status && cur.reason == c.reason),
    }
}

/// Upstream `calculateStatus(allRSs, newRS, d)`.
#[must_use]
pub fn calculate_status(
    all: &[&ReplicaSet],
    new_rs: Option<&ReplicaSet>,
    d: &Deployment,
    now: Time,
) -> DeploymentStatus {
    let counts = compute_status_counts(all.iter().copied(), new_rs);
    build_status_from_counts(&counts, d, now)
}

impl<C, S> DeploymentController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        d_informer: &SharedIndexInformer<DObj>,
        rs_informer: &SharedIndexInformer<RsObj>,
        pod_informer: &SharedIndexInformer<PodObj>,
    ) -> Self {
        ensure_owner_uid_index(rs_informer);
        ensure_owner_uid_index(pod_informer);
        Self {
            ctx,
            d_lister: d_informer.lister(),
            rs_lister: rs_informer.lister(),
            pod_lister: pod_informer.lister(),
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        d_informer: &SharedIndexInformer<DObj>,
        rs_informer: &SharedIndexInformer<RsObj>,
        pod_informer: &SharedIndexInformer<PodObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let d_lister = self.d_lister.clone();
        let d_lister2 = self.d_lister.clone();
        let rs_lister = self.rs_lister.clone();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(d_informer);
        ctrl.watch_informer_many(rs_informer, move |ev| map_rs_event(&d_lister, ev));
        ctrl.watch_informer(pod_informer, move |ev| {
            map_pod_event(&d_lister2, &rs_lister, ev)
        });
        Ok(ctrl)
    }

    async fn patch_status_from(
        &self,
        d: &DObj,
        old_status: &DeploymentStatus,
        ann_diff: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<DObj, ControllerError> {
        let bytes = status_diff_patch_bytes(&d.metadata, old_status, &d.status, ann_diff)?;
        send_status_patch::<S, Deployment>(
            &self.ctx.sink,
            &self.ctx.request,
            &d.metadata,
            bytes,
            || d.clone(),
        )
        .await
    }

    async fn patch_rs_fields(
        &self,
        before: &RsObj,
        after: &RsObj,
        replicas_changed: bool,
        min_ready_changed: bool,
    ) -> Result<RsObj, ControllerError> {
        let mut meta = meta_precondition(&before.metadata);
        if let Some(ann) = string_map_diff(
            before.metadata.annotations.as_ref(),
            after.metadata.annotations.as_ref(),
        ) {
            meta.insert("annotations".to_owned(), serde_json::Value::Object(ann));
        }
        let mut root = serde_json::Map::new();
        root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
        let mut spec = serde_json::Map::new();
        if replicas_changed {
            if let Some(r) = after.spec.replicas {
                spec.insert("replicas".to_owned(), serde_json::Value::Number(r.into()));
            }
        }
        if min_ready_changed {
            spec.insert(
                "minReadySeconds".to_owned(),
                serde_json::Value::Number(after.spec.min_ready_seconds.into()),
            );
        }
        if !spec.is_empty() {
            root.insert("spec".to_owned(), serde_json::Value::Object(spec));
        }
        let bytes = encode_root(root)?;
        send_object_patch::<S, ReplicaSet>(
            &self.ctx.sink,
            &self.ctx.request,
            &before.metadata,
            bytes,
            || after.clone(),
        )
        .await
    }

    async fn can_adopt(&self, d: &Deployment) -> Result<(), ControllerError> {
        let fresh: DObj = self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::namespaced(d.metadata.namespace.clone()),
                &d.metadata.name,
                &GetOptions::default(),
            )
            .await
            .map_err(client_err)?;
        if fresh.metadata.uid != d.metadata.uid || fresh.metadata.deletion_timestamp.is_some() {
            return Err(ControllerError::reconcile(format!(
                "Deployment {}/{} is gone or being deleted; refusing adoption",
                d.metadata.namespace, d.metadata.name
            )));
        }
        Ok(())
    }

    /// Upstream `getReplicaSetsForDeployment` (`ClaimReplicaSets`). Owned
    /// ReplicaSets are the lister's shared entries (no deep clone).
    async fn claim_replica_sets(&self, d: &Deployment) -> Result<Vec<RsRef>, ControllerError> {
        let selector = d.spec.selector.as_deref();
        let candidates = claim_candidates(
            &self.rs_lister,
            &d.metadata.namespace,
            &d.metadata.uid,
            selector,
        );
        // Most ReplicaSets in a large namespace can belong to other
        // Deployments. Bound the initial reservation for the owned subset.
        let mut out = Vec::with_capacity(candidates.len().min(64));
        let mut checked = false;
        for rs in candidates {
            let matches = selector_matches(selector, rs.metadata.labels_or_empty());
            match classify_claim(&d.metadata, &rs.metadata, matches) {
                ClaimDecision::Owned => out.push(rs),
                ClaimDecision::Ignore => {}
                ClaimDecision::Adopt => {
                    if !checked {
                        self.can_adopt(d).await?;
                        checked = true;
                    }
                    let mut refs = rs.metadata.owner_references.clone();
                    refs.push(new_controller_ref(d));
                    match patch_owner_references(&self.ctx.sink, &self.ctx.request, &rs, &refs)
                        .await
                    {
                        Ok(updated) => out.push(Arc::new(updated)),
                        Err(e) if is_not_found(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
                ClaimDecision::Release => {
                    let mut refs = rs.metadata.owner_references.clone();
                    refs.retain(|r| r.uid != d.metadata.uid);
                    match patch_owner_references(&self.ctx.sink, &self.ctx.request, &rs, &refs)
                        .await
                    {
                        Ok(_) => {}
                        Err(e) if is_not_found(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(out)
    }

    /// Upstream `deploymentutil.SetDeploymentRevision`
    /// (`pkg/controller/deployment/util/deployment_util.go:172-184`): updates
    /// `deployment.kubernetes.io/revision` in-memory and returns whether it
    /// changed. Callers persist it via `UpdateStatus` (per
    /// `pkg/controller/deployment/sync.go:171-188,289-298` and
    /// `pkg/registry/apps/deployment/strategy.go:170-177`) so
    /// `metadata.generation` is not bumped.
    fn set_deployment_revision(d: &mut Deployment, rev: &str) -> bool {
        if d.metadata
            .annotation(REVISION_ANNOTATION)
            .unwrap_or_default()
            == rev
        {
            return false;
        }
        d.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(REVISION_ANNOTATION.to_owned(), rev.to_owned());
        true
    }

    /// Existing-new-RS branch of upstream `getNewReplicaSet`
    /// (`pkg/controller/deployment/sync.go:159-190`): syncs revision/replica
    /// annotations and `minReadySeconds`, then persists the Deployment's
    /// revision annotation and `FoundNewReplicaSet` condition via `/status`.
    /// When neither object needs an update, returns the cached handle without
    /// cloning either the ReplicaSet or the Deployment.
    async fn sync_existing_new_rs(
        &self,
        d: &mut Arc<DObj>,
        existing: &RsRef,
        new_revision: i64,
    ) -> Result<RsRef, ControllerError> {
        if existing.spec.min_ready_seconds != d.spec.min_ready_seconds
            || existing_new_rs_annotations_need_update(d, existing, new_revision)
        {
            let mut copy = (**existing).clone();
            let ann_changed =
                set_new_rs_annotations(d, &mut copy, new_revision, true, max_surge(d));
            let min_ready_changed = copy.spec.min_ready_seconds != d.spec.min_ready_seconds;
            if ann_changed || min_ready_changed {
                copy.spec.min_ready_seconds = d.spec.min_ready_seconds;
                return self
                    .patch_rs_fields(existing, &copy, false, min_ready_changed)
                    .await
                    .map(Arc::new);
            }
        }
        let rev = existing
            .metadata
            .annotation(REVISION_ANNOTATION)
            .unwrap_or_default();
        let rev_needs = d
            .metadata
            .annotation(REVISION_ANNOTATION)
            .unwrap_or_default()
            != rev;
        let cond_needs =
            progress_deadline(d).is_some() && get_condition(&d.status, cond::PROGRESSING).is_none();
        if rev_needs || cond_needs {
            let old_status = d.status.clone();
            let dm = Arc::make_mut(d);
            let rev_changed = if rev_needs {
                Self::set_deployment_revision(dm, rev)
            } else {
                false
            };
            if cond_needs {
                let msg = format!("Found new replica set {:?}", existing.metadata.name);
                let now = self.ctx.now();
                set_condition(
                    &mut dm.status,
                    new_condition(cond::PROGRESSING, "True", reason::FOUND_NEW_RS, msg, now),
                );
            }
            let ann_diff = rev_changed.then(|| {
                let mut m = serde_json::Map::new();
                m.insert(
                    REVISION_ANNOTATION.to_owned(),
                    serde_json::Value::String(rev.to_owned()),
                );
                m
            });
            *d = Arc::new(self.patch_status_from(d, &old_status, ann_diff).await?);
        }
        Ok(Arc::clone(existing))
    }

    /// Upstream `getNewReplicaSet`.
    async fn get_new_rs(
        &self,
        d: &mut Arc<DObj>,
        existing: Option<&RsRef>,
        old: &[RsRef],
        create: bool,
    ) -> Result<Option<RsRef>, ControllerError> {
        let new_revision = max_revision(old.iter().map(|r| &r.0)) + 1;
        let now = self.ctx.now();
        if let Some(existing) = existing {
            return self
                .sync_existing_new_rs(d, existing, new_revision)
                .await
                .map(Some);
        }
        if !create {
            return Ok(None);
        }
        let rs = Kube::new(build_new_rs(d, old, new_revision));
        let (created, already_exists) = match self
            .ctx
            .sink
            .create_typed(&self.ctx.request, &rs, &CreateOptions::default())
            .await
        {
            Ok(created) => (created, false),
            Err(e) if is_already_exists(&e) => {
                let live: RsObj = self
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
                let ours = controller_ref(&live.metadata).is_some_and(|c| c.uid == d.metadata.uid);
                if ours && equal_ignore_hash(&d.spec.template, &live.spec.template) {
                    (live, true)
                } else {
                    let old_status = d.status.clone();
                    let cc = d.status.collision_count.unwrap_or(0).saturating_add(1);
                    Arc::make_mut(d).status.collision_count = Some(cc);
                    *d = Arc::new(self.patch_status_from(d, &old_status, None).await?);
                    return Err(ControllerError::reconcile(format!(
                        "pod-template-hash collision for {}; bumped collisionCount to {cc}",
                        rs.metadata.name
                    )));
                }
            }
            Err(e) => {
                if progress_deadline(d).is_some() {
                    let old_status = d.status.clone();
                    let msg = format!(
                        "Failed to create new replica set {:?}: {}",
                        rs.metadata.name,
                        e.message()
                    );
                    set_condition(
                        &mut Arc::make_mut(d).status,
                        new_condition(
                            cond::PROGRESSING,
                            "False",
                            reason::FAILED_RS_CREATE,
                            msg,
                            now,
                        ),
                    );
                    if let Ok(updated) = self.patch_status_from(d, &old_status, None).await {
                        *d = Arc::new(updated);
                    }
                }
                return Err(e);
            }
        };
        if !already_exists && rs_spec_replicas(&created) > 0 {
            self.ctx.emit_event(
                "deployment-controller",
                object_ref(&d.0),
                "Normal",
                "ScalingReplicaSet",
                format!(
                    "Scaled up replica set {} from 0 to {}",
                    created.metadata.name,
                    rs_spec_replicas(&created)
                ),
            );
        }
        let rev_str = new_revision.to_string();
        let rev_needs = d
            .metadata
            .annotation(REVISION_ANNOTATION)
            .unwrap_or_default()
            != rev_str;
        let cond_needs = !already_exists && progress_deadline(d).is_some();
        if rev_needs || cond_needs {
            let old_status = d.status.clone();
            let dm = Arc::make_mut(d);
            let rev_changed = if rev_needs {
                Self::set_deployment_revision(dm, &rev_str)
            } else {
                false
            };
            if cond_needs {
                let msg = format!("Created new replica set {:?}", created.metadata.name);
                set_condition(
                    &mut dm.status,
                    new_condition(cond::PROGRESSING, "True", reason::NEW_RS, msg, now),
                );
            }
            let ann_diff = rev_changed.then(|| {
                let mut m = serde_json::Map::new();
                m.insert(
                    REVISION_ANNOTATION.to_owned(),
                    serde_json::Value::String(rev_str),
                );
                m
            });
            *d = Arc::new(self.patch_status_from(d, &old_status, ann_diff).await?);
        }
        Ok(Some(Arc::new(created)))
    }

    /// Upstream `getAllReplicaSetsAndSyncRevision`; refreshes `rs_list` in place.
    async fn get_all_and_sync_revision(
        &self,
        d: &mut Arc<DObj>,
        rs_list: &mut Vec<RsRef>,
        create: bool,
    ) -> Result<(Option<RsRef>, Vec<RsRef>), ControllerError> {
        let new_ref = find_new_rs(d, rs_list).cloned();
        let mut old = Vec::with_capacity(rs_list.len());
        for r in rs_list.iter() {
            if new_ref.as_ref().is_none_or(|n| !same_rs(r, n)) {
                old.push(Arc::clone(r));
            }
        }
        let new_rs = Box::pin(self.get_new_rs(d, new_ref.as_ref(), &old, create)).await?;
        if let Some(n) = &new_rs {
            if new_ref.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, n)) {
                // Unchanged existing RS is already in `rs_list` at the same handle.
            } else if rs_list.iter().any(|r| same_rs(r, n)) {
                replace_rs(rs_list, n);
            } else {
                rs_list.push(Arc::clone(n));
            }
        }
        Ok((new_rs, old))
    }

    /// Scales `rs` to `new_scale` (and syncs its replicas annotations). An
    /// unchanged ReplicaSet is returned as the same shared handle.
    async fn scale_rs(
        &self,
        rs: &RsRef,
        new_scale: i32,
        d: &DObj,
    ) -> Result<(bool, RsRef), ControllerError> {
        let desired = d_replicas(d);
        let max = desired.saturating_add(max_surge(d));
        let old_scale = rs_spec_replicas(rs);
        let size_needs = old_scale != new_scale;
        if !size_needs && !replicas_annotations_need_update(rs, desired, max) {
            return Ok((false, Arc::clone(rs)));
        }
        let mut copy = (**rs).clone();
        copy.spec.replicas = Some(new_scale);
        set_replicas_annotations(&mut copy, desired, max);
        let updated = self.patch_rs_fields(rs, &copy, size_needs, false).await?;
        if size_needs {
            let dir = if new_scale > old_scale { "up" } else { "down" };
            self.ctx.emit_event(
                "deployment-controller",
                object_ref(&d.0),
                "Normal",
                "ScalingReplicaSet",
                format!(
                    "Scaled {dir} replica set {} from {old_scale} to {new_scale}",
                    updated.metadata.name
                ),
            );
        }
        Ok((size_needs, Arc::new(updated)))
    }

    async fn sync_deployment_status(
        &self,
        d: &mut Arc<DObj>,
        old: &[RsRef],
        new_rs: Option<&RsObj>,
    ) -> Result<ReconcileAction, ControllerError> {
        let new_inner = new_rs.map(|r| &r.0);
        let counts = compute_status_counts(old.iter().map(|r| &r.0).chain(new_inner), new_inner);
        let (avail_status, avail_reason, _) =
            available_condition_target(d, counts.available_replicas);
        let avail_ok = get_condition(&d.status, cond::AVAILABLE)
            .is_some_and(|c| c.status == avail_status && c.reason == avail_reason);
        if status_scalars_match(d, &counts) && avail_ok {
            return Ok(ReconcileAction::Done);
        }
        let status = build_status_from_counts(&counts, d, self.ctx.now());
        if d.status != status {
            let old_status = core::mem::replace(&mut Arc::make_mut(d).status, status);
            *d = Arc::new(self.patch_status_from(d, &old_status, None).await?);
        }
        Ok(ReconcileAction::Done)
    }

    /// Upstream `syncRolloutStatus` (+ `requeueStuckDeployment`).
    async fn sync_rollout_status(
        &self,
        d: &mut Arc<DObj>,
        old: &[RsRef],
        new_rs: Option<&RsObj>,
    ) -> Result<ReconcileAction, ControllerError> {
        let now = self.ctx.now();
        let new_inner = new_rs.map(|r| &r.0);
        let counts = compute_status_counts(old.iter().map(|r| &r.0).chain(new_inner), new_inner);
        let has_deadline = progress_deadline(d).is_some();
        let current = get_condition(&d.status, cond::PROGRESSING);
        let complete_rollout = counts.replicas == counts.updated_replicas
            && current.is_some_and(|c| c.reason == reason::NEW_RS_AVAILABLE);
        let rf = find_replica_failure(old, new_inner);
        if rollout_status_unchanged(d, &counts, has_deadline, complete_rollout, rf, now) {
            return Ok(requeue_stuck(d, &d.status, now));
        }
        let mut status = build_status_from_counts(&counts, d, now);
        if !has_deadline {
            remove_condition(&mut status, cond::PROGRESSING);
        }
        let rs_name = new_rs.map(|r| r.metadata.name.as_str());
        if has_deadline && !complete_rollout {
            if deployment_complete(d, &status) {
                let msg = rs_name.map_or_else(
                    || {
                        format!(
                            "Deployment {:?} has successfully progressed.",
                            d.metadata.name
                        )
                    },
                    |n| format!("ReplicaSet {n:?} has successfully progressed."),
                );
                set_condition(
                    &mut status,
                    new_condition(
                        cond::PROGRESSING,
                        "True",
                        reason::NEW_RS_AVAILABLE,
                        msg,
                        now,
                    ),
                );
            } else if deployment_progressing(d, &status) {
                let msg = rs_name.map_or_else(
                    || format!("Deployment {:?} is progressing.", d.metadata.name),
                    |n| format!("ReplicaSet {n:?} is progressing."),
                );
                let mut c = new_condition(cond::PROGRESSING, "True", reason::RS_UPDATED, msg, now);
                if let Some(cur) = current {
                    if cur.status == "True" {
                        c.last_transition_time = cur.last_transition_time;
                    }
                    remove_condition(&mut status, cond::PROGRESSING);
                }
                set_condition(&mut status, c);
            } else if deployment_timed_out(d, &status, now) {
                let msg = rs_name.map_or_else(
                    || {
                        format!(
                            "Deployment {:?} has timed out progressing.",
                            d.metadata.name
                        )
                    },
                    |n| format!("ReplicaSet {n:?} has timed out progressing."),
                );
                set_condition(
                    &mut status,
                    new_condition(cond::PROGRESSING, "False", reason::TIMED_OUT, msg, now),
                );
            }
        }
        match rf {
            Some(c) => set_condition(&mut status, deployment_condition_from_rs(c)),
            None => remove_condition(&mut status, cond::REPLICA_FAILURE),
        }
        if d.status == status {
            return Ok(requeue_stuck(d, &status, now));
        }
        let old_status = core::mem::replace(&mut Arc::make_mut(d).status, status);
        *d = Arc::new(self.patch_status_from(d, &old_status, None).await?);
        Ok(ReconcileAction::Done)
    }

    /// Upstream `cleanupDeployment` (`revisionHistoryLimit`).
    async fn cleanup(&self, old: &[RsRef], d: &DObj) -> Result<(), ControllerError> {
        let limit = usize::try_from(revision_history_limit(d).max(0)).unwrap_or(0);
        let cleanable_count = old
            .iter()
            .filter(|r| r.metadata.deletion_timestamp.is_none())
            .count();
        if cleanable_count <= limit {
            return Ok(());
        }
        let mut cleanable: Vec<&RsRef> = Vec::with_capacity(cleanable_count);
        cleanable.extend(
            old.iter()
                .filter(|r| r.metadata.deletion_timestamp.is_none()),
        );
        let diff = cleanable.len() - limit;
        cleanable.sort_by(|a, b| by_revision(a, b));
        for rs in cleanable.into_iter().take(diff) {
            if rs.status.replicas != 0
                || rs_spec_replicas(rs) != 0
                || rs.metadata.generation > rs.status.observed_generation
                || rs.metadata.deletion_timestamp.is_some()
            {
                continue;
            }
            // UID precondition: a same-name ReplicaSet recreated after the
            // cache snapshot is never deleted.
            let opts = DeleteOptions {
                preconditions: Some(Box::new(Preconditions {
                    uid: Some(rs.metadata.uid.clone()),
                    resource_version: None,
                })),
                ..DeleteOptions::default()
            };
            match self
                .ctx
                .sink
                .delete_typed::<RsObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(rs.metadata.namespace.clone()),
                    &rs.metadata.name,
                    &opts,
                )
                .await
            {
                Ok(_) => {}
                Err(e) if is_not_found(&e) || is_conflict(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Upstream `scale` (proportional scaling on scaling events / pause).
    async fn scale(
        &self,
        d: &DObj,
        new_rs: Option<RsRef>,
        mut old: Vec<RsRef>,
    ) -> Result<(Option<RsRef>, Vec<RsRef>), ControllerError> {
        // FindActiveOrLatest.
        old.sort_by(|a, b| by_creation(b, a));
        let active: Vec<RsRef> = old
            .iter()
            .chain(new_rs.iter())
            .filter(|r| rs_spec_replicas(r) > 0)
            .cloned()
            .collect();
        let target = match active.len() {
            0 => new_rs.clone().or_else(|| old.first().cloned()),
            1 => active.first().cloned(),
            _ => None,
        };
        if let Some(rs) = target {
            if rs_spec_replicas(&rs) == d_replicas(d) {
                return Ok((new_rs, old));
            }
            let (_, updated) = self.scale_rs(&rs, d_replicas(d), d).await?;
            return Ok(apply_update(new_rs, old, updated));
        }
        if is_saturated(d, new_rs.as_deref().map(|r| &r.0)) {
            let to_zero: Vec<&RsRef> = active
                .iter()
                .filter(|r| new_rs.as_ref().is_none_or(|n| !same_rs(r, n)))
                .collect();
            let mut new_rs = new_rs;
            for rs in to_zero {
                let (_, updated) = self.scale_rs(rs, 0, d).await?;
                (new_rs, old) = apply_update(new_rs, old, updated);
            }
            return Ok((new_rs, old));
        }
        if !is_rolling_update(d) {
            return Ok((new_rs, old));
        }
        let mut active = active;
        let current = spec_replica_sum(active.iter().map(|r| &r.0));
        let allowed = if d_replicas(d) > 0 {
            d_replicas(d).saturating_add(max_surge(d))
        } else {
            0
        };
        let to_add = allowed - current;
        if to_add > 0 {
            active.sort_by(|a, b| by_size_newer(a, b));
        } else if to_add < 0 {
            active.sort_by(|a, b| by_size_older(a, b));
        }
        let mut added = 0i32;
        let mut sizes = Vec::with_capacity(active.len());
        for rs in &active {
            if to_add == 0 {
                sizes.push(rs_spec_replicas(rs));
            } else {
                let p = rs_proportion(rs, d, to_add, added);
                sizes.push(rs_spec_replicas(rs) + p);
                added += p;
            }
        }
        if to_add != 0 {
            if let Some(first) = sizes.first_mut() {
                *first = (*first + (to_add - added)).max(0);
            }
        }
        let (mut new_rs, mut old) = (new_rs, old);
        for (rs, size) in active.iter().zip(sizes) {
            let (_, updated) = self.scale_rs(rs, size, d).await?;
            (new_rs, old) = apply_update(new_rs, old, updated);
        }
        Ok((new_rs, old))
    }

    /// Upstream `sync` (paused deployments and scaling events).
    async fn sync_scale(
        &self,
        d: &mut Arc<DObj>,
        mut rs_list: Vec<RsRef>,
    ) -> Result<ReconcileAction, ControllerError> {
        let (new_rs, old) =
            Box::pin(self.get_all_and_sync_revision(d, &mut rs_list, false)).await?;
        let (new_rs, old) = Box::pin(self.scale(d, new_rs, old)).await?;
        if d.spec.paused && rollback_to(d).is_none() {
            Box::pin(self.cleanup(&old, d)).await?;
        }
        Box::pin(self.sync_deployment_status(d, &old, new_rs.as_deref())).await
    }

    /// Upstream `isScalingEvent`.
    async fn is_scaling_event(
        &self,
        d: &mut Arc<DObj>,
        rs_list: &mut Vec<RsRef>,
    ) -> Result<bool, ControllerError> {
        let (new_rs, old) = self.get_all_and_sync_revision(d, rs_list, false).await?;
        Ok(old
            .iter()
            .chain(new_rs.iter())
            .filter(|r| rs_spec_replicas(r) > 0)
            .filter_map(|r| util::desired_replicas_annotation(r))
            .any(|desired| desired != d_replicas(d)))
    }

    /// Upstream `checkPausedConditions`.
    async fn check_paused_conditions(&self, d: &mut Arc<DObj>) -> Result<(), ControllerError> {
        if progress_deadline(d).is_none() {
            return Ok(());
        }
        let current = get_condition(&d.status, cond::PROGRESSING);
        if current.is_some_and(|c| c.reason == reason::TIMED_OUT) {
            return Ok(());
        }
        let paused_exists = current.is_some_and(|c| c.reason == reason::PAUSED);
        let now = self.ctx.now();
        let c = if d.spec.paused && !paused_exists {
            new_condition(
                cond::PROGRESSING,
                "Unknown",
                reason::PAUSED,
                "Deployment is paused".to_owned(),
                now,
            )
        } else if !d.spec.paused && paused_exists {
            new_condition(
                cond::PROGRESSING,
                "Unknown",
                reason::RESUMED,
                "Deployment is resumed".to_owned(),
                now,
            )
        } else {
            return Ok(());
        };
        let old_status = d.status.clone();
        set_condition(&mut Arc::make_mut(d).status, c);
        *d = Arc::new(self.patch_status_from(d, &old_status, None).await?);
        Ok(())
    }

    async fn clear_rollback_annotation(
        &self,
        d: &mut Arc<DObj>,
    ) -> Result<ReconcileAction, ControllerError> {
        let mut meta = meta_precondition(&d.metadata);
        let mut ann = serde_json::Map::new();
        ann.insert(ROLLBACK_TO_ANNOTATION.to_owned(), serde_json::Value::Null);
        meta.insert("annotations".to_owned(), serde_json::Value::Object(ann));
        let mut root = serde_json::Map::new();
        root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
        let bytes = encode_root(root)?;
        *d = Arc::new(
            send_object_patch::<S, Deployment>(
                &self.ctx.sink,
                &self.ctx.request,
                &d.metadata,
                bytes,
                || {
                    let mut copy = (**d).clone();
                    if let Some(a) = copy.metadata.annotations.as_mut() {
                        a.remove(ROLLBACK_TO_ANNOTATION);
                    }
                    copy
                },
            )
            .await?,
        );
        Ok(ReconcileAction::Done)
    }

    async fn update_and_clear_rollback(
        &self,
        d: &mut Arc<DObj>,
    ) -> Result<ReconcileAction, ControllerError> {
        let mut copy = (**d).clone();
        if let Some(ann) = copy.metadata.annotations.as_mut() {
            ann.remove(ROLLBACK_TO_ANNOTATION);
        }
        *d = Arc::new(
            self.ctx
                .sink
                .update_typed(&self.ctx.request, &copy, &UpdateOptions::default())
                .await?,
        );
        Ok(ReconcileAction::Done)
    }

    /// Upstream `rollback` / `rollbackToTemplate`.
    async fn rollback(
        &self,
        d: &mut Arc<DObj>,
        mut rs_list: Vec<RsRef>,
    ) -> Result<ReconcileAction, ControllerError> {
        let (new_rs, old) = self
            .get_all_and_sync_revision(d, &mut rs_list, true)
            .await?;
        let all = all_rs(&old, new_rs.as_deref());
        let mut target = rollback_to(d).unwrap_or(0);
        if target == 0 {
            target = last_revision(all.iter().copied());
            if target == 0 {
                return self.clear_rollback_annotation(d).await;
            }
        }
        let mut spec_changed = false;
        if let Some(rs) = all.iter().find(|rs| revision(rs) == target) {
            if !equal_ignore_hash(&d.spec.template, &rs.spec.template) {
                let dm = Arc::make_mut(d);
                dm.spec.template = strip_hash(&rs.spec.template);
                set_deployment_annotations_to(dm, rs);
                spec_changed = true;
            }
        }
        if spec_changed {
            self.update_and_clear_rollback(d).await
        } else {
            self.clear_rollback_annotation(d).await
        }
    }

    /// Upstream `reconcileNewReplicaSet`.
    async fn reconcile_new_rs(
        &self,
        old: &[RsRef],
        new_rs: &RsRef,
        d: &DObj,
    ) -> Result<(bool, RsRef), ControllerError> {
        let want = d_replicas(d);
        let have = rs_spec_replicas(new_rs);
        if have == want {
            return Ok((false, Arc::clone(new_rs)));
        }
        if have > want {
            return self.scale_rs(new_rs, want, d).await;
        }
        let all = all_rs(old, Some(&**new_rs));
        let count = new_rs_new_replicas(d, &all, new_rs);
        self.scale_rs(new_rs, count, d).await
    }

    /// Upstream `cleanupUnhealthyReplicas`.
    async fn cleanup_unhealthy(
        &self,
        old: &mut [RsRef],
        d: &DObj,
        max_cleanup: i32,
    ) -> Result<i32, ControllerError> {
        old.sort_by(|a, b| by_creation(a, b));
        let mut total = 0;
        for slot in old {
            if total >= max_cleanup {
                break;
            }
            let spec = rs_spec_replicas(slot);
            if spec == 0 || spec == slot.status.available_replicas {
                continue;
            }
            let n = (max_cleanup - total).min(spec - slot.status.available_replicas);
            // A stale status can report more available pods than `spec`; never
            // let a "scale down" grow an old ReplicaSet (upstream errors here).
            if n < 0 {
                return Err(ControllerError::reconcile(format!(
                    "when cleaning up unhealthy replicas, got invalid request to scale down {}/{} {spec} -> {}",
                    slot.metadata.namespace,
                    slot.metadata.name,
                    spec - n
                )));
            }
            let (_, updated) = self.scale_rs(slot, spec - n, d).await?;
            *slot = updated;
            total += n;
        }
        Ok(total)
    }

    /// Upstream `scaleDownOldReplicaSetsForRollingUpdate`.
    async fn scale_down_old_for_rolling(
        &self,
        old: &mut [RsRef],
        new_rs: &RsObj,
        d: &DObj,
    ) -> Result<i32, ControllerError> {
        let min_available = d_replicas(d) - max_unavailable(d);
        let available = available_replica_sum(old.iter().map(|r| &r.0).chain(Some(&new_rs.0)));
        if available <= min_available {
            return Ok(0);
        }
        old.sort_by(|a, b| by_creation(a, b));
        let budget = available - min_available;
        let mut total = 0;
        for slot in old {
            if total >= budget {
                break;
            }
            let spec = rs_spec_replicas(slot);
            if spec == 0 {
                continue;
            }
            let n = spec.min(budget - total);
            let (_, updated) = self.scale_rs(slot, spec - n, d).await?;
            *slot = updated;
            total += n;
        }
        Ok(total)
    }

    /// Upstream `reconcileOldReplicaSets`. ReplicaSets scaled before a failure
    /// stay updated in `old`, so the caller reports their live status.
    async fn reconcile_old_rss(
        &self,
        old: &mut [RsRef],
        new_rs: &RsObj,
        d: &DObj,
    ) -> Result<bool, ControllerError> {
        let old_pods = spec_replica_sum(old.iter().map(|r| &r.0));
        if old_pods == 0 {
            return Ok(false);
        }
        let all_pods = old_pods + rs_spec_replicas(new_rs);
        let min_available = d_replicas(d) - max_unavailable(d);
        let new_unavailable = rs_spec_replicas(new_rs) - new_rs.status.available_replicas;
        let max_scaled_down = all_pods - min_available - new_unavailable;
        if max_scaled_down <= 0 {
            return Ok(false);
        }
        let cleaned = self.cleanup_unhealthy(old, d, max_scaled_down).await?;
        let scaled = self.scale_down_old_for_rolling(old, new_rs, d).await?;
        Ok(cleaned + scaled > 0)
    }

    /// Upstream `reconcileRollingReplicaSets`: at most one of scale up, scale
    /// down or history cleanup per sync.
    async fn reconcile_rolling(
        &self,
        d: &DObj,
        old: &mut [RsRef],
        new_rs: &mut RsRef,
    ) -> Result<(), ControllerError> {
        let (scaled_up, updated) = Box::pin(self.reconcile_new_rs(old, new_rs, d)).await?;
        *new_rs = updated;
        if scaled_up || Box::pin(self.reconcile_old_rss(old, new_rs, d)).await? {
            return Ok(());
        }
        if deployment_complete(d, &d.status) {
            Box::pin(self.cleanup(old, d)).await?;
        }
        Ok(())
    }

    /// Upstream `syncRolloutStatusAfter` (v1.38): a failed reconciliation
    /// still reports the rollout status, so a Deployment whose ReplicaSet
    /// writes keep failing reaches its progress deadline. The reconcile error
    /// is returned either way and retries the key.
    async fn sync_rollout_status_after(
        &self,
        reconciled: Result<(), ControllerError>,
        d: &mut Arc<DObj>,
        old: &[RsRef],
        new_rs: Option<&RsObj>,
    ) -> Result<ReconcileAction, ControllerError> {
        let status = Box::pin(self.sync_rollout_status(d, old, new_rs)).await;
        match (reconciled, status) {
            (Ok(()), status) => status,
            (Err(err), Ok(_)) => Err(err),
            (Err(err), Err(status_err)) => Err(join_errors(&err, &status_err)),
        }
    }

    /// Upstream `rolloutRolling`.
    async fn rollout_rolling(
        &self,
        d: &mut Arc<DObj>,
        mut rs_list: Vec<RsRef>,
    ) -> Result<ReconcileAction, ControllerError> {
        let (new_rs, mut old) =
            Box::pin(self.get_all_and_sync_revision(d, &mut rs_list, true)).await?;
        let Some(mut new_rs) = new_rs else {
            return Box::pin(self.sync_rollout_status(d, &old, None)).await;
        };
        let reconciled = Box::pin(self.reconcile_rolling(d, &mut old, &mut new_rs)).await;
        self.sync_rollout_status_after(reconciled, d, &old, Some(&*new_rs))
            .await
    }

    /// Upstream `oldPodsRunning` over `getPodMapForDeployment`: `true` while
    /// any old ReplicaSet reports replicas, or any Pod CONTROLLED (by
    /// `controllerRef` UID) by an old ReplicaSet is not yet terminal —
    /// including Pods still terminating and Pods whose labels no longer match
    /// the Deployment selector. A `Recreate` rollout never starts the new
    /// revision while such a Pod is alive.
    fn old_pods_running(
        &self,
        d: &Deployment,
        new_rs: Option<&RsObj>,
        old: &[RsRef],
        rs_list: &[RsRef],
    ) -> bool {
        if actual_replica_sum(old.iter().map(|r| &r.0)) > 0 {
            return true;
        }
        let uids: Vec<&str> = rs_list
            .iter()
            .chain(old.iter())
            .filter(|r| new_rs.is_none_or(|n| !same_rs(r, n) && r.metadata.uid != n.metadata.uid))
            .map(|r| r.metadata.uid.as_str())
            .collect();
        uids.iter().any(|uid| {
            list_namespace_by_owner_uid(&self.pod_lister, &d.metadata.namespace, uid)
                .iter()
                .filter(|p| controller_ref(&p.metadata).is_some_and(|c| c.uid == *uid))
                .any(|p| !crate::util::is_pod_terminal(p))
        })
    }

    /// Upstream `scaleDownOldReplicaSetsForRecreate`.
    async fn scale_down_old_for_recreate(
        &self,
        old: &mut [RsRef],
        d: &DObj,
    ) -> Result<bool, ControllerError> {
        let mut scaled_down = false;
        for slot in old {
            if rs_spec_replicas(slot) == 0 {
                continue;
            }
            let (scaled, updated) = Box::pin(self.scale_rs(slot, 0, d)).await?;
            scaled_down |= scaled;
            *slot = updated;
        }
        Ok(scaled_down)
    }

    /// Upstream `rolloutRecreate`.
    async fn rollout_recreate(
        &self,
        d: &mut Arc<DObj>,
        mut rs_list: Vec<RsRef>,
    ) -> Result<ReconcileAction, ControllerError> {
        let (mut new_rs, mut old) =
            Box::pin(self.get_all_and_sync_revision(d, &mut rs_list, false)).await?;
        let scaled_down = Box::pin(self.scale_down_old_for_recreate(&mut old, d)).await;
        // Old Pods must be gone before the new ReplicaSet is scaled up.
        if !matches!(scaled_down, Ok(false))
            || self.old_pods_running(d, new_rs.as_deref(), &old, &rs_list)
        {
            return self
                .sync_rollout_status_after(scaled_down.map(|_| ()), d, &old, new_rs.as_deref())
                .await;
        }
        if new_rs.is_none() {
            (new_rs, old) = Box::pin(self.get_all_and_sync_revision(d, &mut rs_list, true)).await?;
        }
        let mut reconciled = Ok(());
        if let Some(rs) = new_rs.as_mut() {
            let scaled = Box::pin(self.scale_rs(rs, d_replicas(d), d)).await;
            match scaled {
                Ok((_, updated)) => *rs = updated,
                Err(err) => reconciled = Err(err),
            }
        }
        if reconciled.is_ok() && deployment_complete(d, &d.status) {
            Box::pin(self.cleanup(&old, d)).await?;
        }
        self.sync_rollout_status_after(reconciled, d, &old, new_rs.as_deref())
            .await
    }

    /// Upstream `syncDeployment`.
    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(mut d) = self.d_lister.get(key.namespace(), key.name()) else {
            return Ok(ReconcileAction::Done);
        };
        if d.spec
            .selector
            .as_deref()
            .is_some_and(LabelSelector::is_empty)
        {
            if d.status.observed_generation < d.metadata.generation {
                let old_status = d.status.clone();
                let generation = d.metadata.generation;
                Arc::make_mut(&mut d).status.observed_generation = generation;
                Box::pin(self.patch_status_from(&d, &old_status, None)).await?;
            }
            return Ok(ReconcileAction::Done);
        }
        let mut rs_list = Box::pin(self.claim_replica_sets(&d)).await?;
        if d.metadata.deletion_timestamp.is_some() {
            let (new_rs, old) =
                Box::pin(self.get_all_and_sync_revision(&mut d, &mut rs_list, false)).await?;
            return Box::pin(self.sync_deployment_status(&mut d, &old, new_rs.as_deref())).await;
        }
        Box::pin(self.check_paused_conditions(&mut d)).await?;
        if d.spec.paused {
            return Box::pin(self.sync_scale(&mut d, rs_list)).await;
        }
        if rollback_to(&d).is_some() {
            return Box::pin(self.rollback(&mut d, rs_list)).await;
        }
        if Box::pin(self.is_scaling_event(&mut d, &mut rs_list)).await? {
            return Box::pin(self.sync_scale(&mut d, rs_list)).await;
        }
        if d.spec.strategy.type_ == RECREATE {
            Box::pin(self.rollout_recreate(&mut d, rs_list)).await
        } else {
            Box::pin(self.rollout_rolling(&mut d, rs_list)).await
        }
    }
}

fn apply_update(
    new_rs: Option<RsRef>,
    mut old: Vec<RsRef>,
    updated: RsRef,
) -> (Option<RsRef>, Vec<RsRef>) {
    if new_rs.as_ref().is_some_and(|n| same_rs(n, &updated)) {
        return (Some(updated), old);
    }
    replace_rs(&mut old, &updated);
    (new_rs, old)
}

/// Upstream `FindNewReplicaSet`: oldest RS whose template equals the
/// Deployment's (ignoring `pod-template-hash`), without allocating or sorting.
fn find_new_rs<'a>(d: &Deployment, rs_list: &'a [RsRef]) -> Option<&'a RsRef> {
    let mut best: Option<&'a RsRef> = None;
    for rs in rs_list {
        if best.is_some_and(|cur| by_creation(rs, cur) != core::cmp::Ordering::Less) {
            continue;
        }
        if equal_ignore_hash(&rs.spec.template, &d.spec.template) {
            best = Some(rs);
        }
    }
    best
}

/// Upstream `getReplicaFailures`: finds the new RS's (else any old RS's)
/// `ReplicaFailure=True` condition without cloning unless needed.
fn find_replica_failure<'a>(
    old: &'a [RsRef],
    new_rs: Option<&'a ReplicaSet>,
) -> Option<&'a rk_api_apps::ReplicaSetCondition> {
    let pick = |rs: &'a ReplicaSet| {
        rs.status
            .conditions
            .iter()
            .find(|c| c.type_ == cond::REPLICA_FAILURE && c.status == "True")
    };
    if let Some(c) = new_rs.and_then(pick) {
        return Some(c);
    }
    old.iter().find_map(|rs| pick(&rs.0))
}

fn deployment_condition_from_rs(
    c: &rk_api_apps::ReplicaSetCondition,
) -> rk_api_apps::DeploymentCondition {
    rk_api_apps::DeploymentCondition {
        type_: c.type_.clone(),
        status: c.status.clone(),
        last_update_time: c.last_transition_time,
        last_transition_time: c.last_transition_time,
        reason: c.reason.clone(),
        message: c.message.clone(),
    }
}

/// Upstream `requeueStuckDeployment`.
fn requeue_stuck(d: &Deployment, status: &DeploymentStatus, now: Time) -> ReconcileAction {
    let Some(deadline) = progress_deadline(d) else {
        return ReconcileAction::Done;
    };
    let Some(current) = get_condition(&d.status, cond::PROGRESSING) else {
        return ReconcileAction::Done;
    };
    if deployment_complete(d, status) || current.reason == reason::TIMED_OUT {
        return ReconcileAction::Done;
    }
    let at = time_add_secs(current.last_update_time, i64::from(deadline));
    let after = at.unix_seconds() - now.unix_seconds();
    if after < 1 {
        return ReconcileAction::Requeue;
    }
    ReconcileAction::RequeueAfter(Duration::from_secs(u64::try_from(after).unwrap_or(1)))
}

impl<C, S> Reconciler<ObjectKey> for DeploymentController<C, S>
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

/// Builds the new ReplicaSet for `d` (hash-labelled template + selector,
/// controller ref, initial replicas within the surge budget, annotations).
fn build_new_rs(d: &DObj, old: &[RsRef], new_revision: i64) -> ReplicaSet {
    let mut template = d.spec.template.clone();
    let hash = compute_hash(&template, d.status.collision_count);
    template
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(POD_TEMPLATE_HASH_LABEL.to_owned(), hash.clone());
    let mut rs = ReplicaSet::default();
    rs.metadata.name = format!("{}-{hash}", d.metadata.name);
    rs.metadata.namespace.clone_from(&d.metadata.namespace);
    rs.metadata.owner_references = vec![new_controller_ref(&d.0)];
    rs.metadata.labels.clone_from(&template.metadata.labels);
    rs.spec = ReplicaSetSpec {
        replicas: Some(0),
        min_ready_seconds: d.spec.min_ready_seconds,
        selector: Some(Box::new(selector_with_label(
            d.spec.selector.as_deref(),
            POD_TEMPLATE_HASH_LABEL,
            &hash,
        ))),
        template,
    };
    let mut all: Vec<&ReplicaSet> = old.iter().map(|r| &r.0).collect();
    all.push(&rs);
    let new_replicas = new_rs_new_replicas(d, &all, &rs);
    rs.spec.replicas = Some(new_replicas);
    set_new_rs_annotations(d, &mut rs, new_revision, false, max_surge(d));
    rs
}

/// Returns the pod-template hash label value of a `ReplicaSet`, if any.
#[must_use]
pub fn rs_template_hash(rs: &ReplicaSet) -> Option<&str> {
    rs.metadata.label(POD_TEMPLATE_HASH_LABEL)
}

/// Shared pointer alias used by tests to inspect cached Deployments.
pub type SharedDeployment = Arc<DObj>;

#[cfg(test)]
mod tests {
    use super::*;

    /// R2 P2-8: a never-synced ReplicaSet (`observedGeneration == 0`, no
    /// `terminatingReplicas`) does not drop an existing count; a synced one
    /// that has not reported the field makes the sum unknown.
    #[test]
    fn r2_p2_8_terminating_sum_skips_never_synced_replica_sets() {
        let mut old = ReplicaSet::default();
        old.status.observed_generation = 3;
        old.status.terminating_replicas = Some(2);
        let fresh = ReplicaSet::default();
        assert_eq!(terminating_replica_sum([&old, &fresh]), Some(2));
        let mut synced_unreported = ReplicaSet::default();
        synced_unreported.status.observed_generation = 1;
        assert_eq!(terminating_replica_sum([&old, &synced_unreported]), None);
        let mut fresh_reported = ReplicaSet::default();
        fresh_reported.status.terminating_replicas = Some(1);
        assert_eq!(terminating_replica_sum([&old, &fresh_reported]), Some(3));
    }

    #[test]
    fn calculate_status_sets_available_condition() {
        let mut d = Deployment::default();
        d.spec.replicas = Some(3);
        d.metadata.generation = 4;
        let mut rs = ReplicaSet::default();
        rs.spec.replicas = Some(3);
        rs.status.replicas = 3;
        rs.status.ready_replicas = 3;
        rs.status.available_replicas = 3;
        let now = Time::from_unix_seconds(10);
        let s = calculate_status(&[&rs], Some(&rs), &d, now);
        assert_eq!(s.observed_generation, 4);
        assert_eq!(s.updated_replicas, 3);
        assert_eq!(s.unavailable_replicas, 0);
        let c = get_condition(&s, cond::AVAILABLE);
        assert!(c.is_some_and(|c| c.status == "True"));
        rs.status.available_replicas = 0;
        let s = calculate_status(&[&rs], Some(&rs), &d, now);
        assert_eq!(s.unavailable_replicas, 3);
        assert!(get_condition(&s, cond::AVAILABLE).is_some_and(|c| c.status == "False"));
    }

    #[test]
    fn requeue_stuck_uses_progress_deadline() {
        let mut d = Deployment::default();
        d.spec.replicas = Some(1);
        d.spec.progress_deadline_seconds = Some(30);
        d.status.conditions.push(new_condition(
            cond::PROGRESSING,
            "True",
            reason::RS_UPDATED,
            String::new(),
            Time::from_unix_seconds(100),
        ));
        let s = DeploymentStatus::default();
        assert_eq!(
            requeue_stuck(&d, &s, Time::from_unix_seconds(110)),
            ReconcileAction::RequeueAfter(Duration::from_secs(20))
        );
        assert_eq!(
            requeue_stuck(&d, &s, Time::from_unix_seconds(200)),
            ReconcileAction::Requeue
        );
        assert!(deployment_timed_out(
            &d,
            &d.status,
            Time::from_unix_seconds(200)
        ));
    }

    #[test]
    fn find_new_rs_matches_sort_by_creation_reference() {
        use rk_api_core::{Container, PodTemplateSpec};

        fn tmpl(image: &str, hash: Option<&str>) -> PodTemplateSpec {
            let mut t = PodTemplateSpec::default();
            let mut labels = BTreeMap::from([("app".to_owned(), "web".to_owned())]);
            if let Some(h) = hash {
                labels.insert(POD_TEMPLATE_HASH_LABEL.to_owned(), h.to_owned());
            }
            t.metadata.labels = Some(labels);
            t.spec.containers = Some(vec![Container {
                name: "c".to_owned(),
                image: image.to_owned(),
                ..Container::default()
            }]);
            t
        }

        fn make_rs(name: &str, secs: i64, image: &str, hash: Option<&str>) -> RsRef {
            let mut rs = ReplicaSet::default();
            rs.metadata.name = name.to_owned();
            rs.metadata.creation_timestamp = Time::from_unix_seconds(secs);
            rs.spec.template = tmpl(image, hash);
            Arc::new(Kube::new(rs))
        }

        fn reference<'a>(d: &Deployment, rs_list: &'a [RsRef]) -> Option<&'a RsRef> {
            let mut sorted: Vec<&RsRef> = rs_list.iter().collect();
            sorted.sort_by(|a, b| by_creation(a, b));
            sorted
                .into_iter()
                .find(|rs| strip_hash(&rs.spec.template) == strip_hash(&d.spec.template))
        }

        let mut d = Deployment::default();
        d.spec.template = tmpl("nginx:v2", None);

        // Empty list.
        assert!(find_new_rs(&d, &[]).is_none());

        // No match.
        let none_list = vec![
            make_rs("rs-a", 10, "nginx:v1", Some("h1")),
            make_rs("rs-b", 20, "nginx:v3", Some("h3")),
        ];
        assert!(find_new_rs(&d, &none_list).is_none());

        // Multiple matches out of creation order + timestamp tie broken by name.
        let list = vec![
            make_rs("rs-new", 30, "nginx:v2", Some("h3")),
            make_rs("rs-old-mismatch", 5, "nginx:v1", Some("h0")),
            make_rs("rs-tie-b", 10, "nginx:v2", Some("h2b")),
            make_rs("rs-tie-a", 10, "nginx:v2", Some("h2a")),
            make_rs("rs-mid", 20, "nginx:v2", Some("h2m")),
        ];
        let got = find_new_rs(&d, &list).map(|r| r.metadata.name.as_str());
        let want = reference(&d, &list).map(|r| r.metadata.name.as_str());
        assert_eq!(got, Some("rs-tie-a"));
        assert_eq!(got, want);

        // Exact tie on (creation_timestamp, name): first in slice wins (stable sort).
        let dup_list = vec![
            make_rs("rs-same", 10, "nginx:v2", Some("first")),
            make_rs("rs-same", 10, "nginx:v2", Some("second")),
        ];
        let got_dup = find_new_rs(&d, &dup_list);
        let want_dup = reference(&d, &dup_list);
        assert!(matches!(
            (got_dup, want_dup),
            (Some(g), Some(w)) if Arc::ptr_eq(g, w)
        ));
    }

    #[test]
    fn rollout_status_unchanged_agrees_with_full_recomputation() {
        let now = Time::from_unix_seconds(500);
        let mut d = Deployment::default();
        d.metadata.generation = 2;
        d.spec.replicas = Some(2);
        d.spec.progress_deadline_seconds = Some(60);

        let mut rs = ReplicaSet::default();
        rs.metadata.name = "web-abc".to_owned();
        rs.spec.replicas = Some(2);
        rs.status.replicas = 2;
        rs.status.ready_replicas = 2;
        rs.status.available_replicas = 2;
        rs.status.observed_generation = 1;
        rs.status.terminating_replicas = Some(0);
        let rs_ref = Arc::new(Kube::new(rs));

        // Seed steady-state complete status.
        d.status = calculate_status(&[&rs_ref.0], Some(&rs_ref.0), &d, now);
        set_condition(
            &mut d.status,
            new_condition(
                cond::PROGRESSING,
                "True",
                reason::NEW_RS_AVAILABLE,
                "ReplicaSet \"web-abc\" has successfully progressed.".to_owned(),
                now,
            ),
        );

        let counts = compute_status_counts(std::iter::once(&rs_ref.0), Some(&rs_ref.0));
        let has_deadline = progress_deadline(&d).is_some();
        let complete = counts.replicas == counts.updated_replicas
            && get_condition(&d.status, cond::PROGRESSING)
                .is_some_and(|c| c.reason == reason::NEW_RS_AVAILABLE);
        assert!(rollout_status_unchanged(
            &d,
            &counts,
            has_deadline,
            complete,
            None,
            now
        ));

        // Disabling progress deadline must invalidate fast path while Progressing exists.
        let mut no_deadline = d.clone();
        no_deadline.spec.progress_deadline_seconds = Some(i32::MAX);
        assert!(!rollout_status_unchanged(
            &no_deadline,
            &counts,
            false,
            false,
            None,
            now
        ));

        // A ReplicaFailure on the RS must invalidate the fast path.
        let rf = rk_api_apps::ReplicaSetCondition {
            type_: cond::REPLICA_FAILURE.to_owned(),
            status: "True".to_owned(),
            last_transition_time: now,
            reason: "FailedCreate".to_owned(),
            message: "quota".to_owned(),
        };
        assert!(!rollout_status_unchanged(
            &d,
            &counts,
            has_deadline,
            complete,
            Some(&rf),
            now
        ));

        // A changed scalar count must invalidate the fast path.
        let mut stale_d = d.clone();
        stale_d.status.ready_replicas = 1;
        assert!(!rollout_status_unchanged(
            &stale_d,
            &counts,
            has_deadline,
            complete,
            None,
            now
        ));
    }
}
