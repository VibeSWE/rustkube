//! Subresources with bespoke REST storage: `/scale`, `pods/binding` and
//! `pods/eviction`.
//!
//! * `/scale` honours `metadata.uid` / `metadata.resourceVersion`
//!   preconditions, rejects negative replicas, and runs admission on the
//!   `Scale` objects (sub-resource `scale`) instead of the parent kind.
//! * `pods/binding` and `pods/eviction` run CREATE admission on their
//!   payloads (`Binding` / `Eviction`).
//! * `pods/eviction` follows upstream `EvictionREST.Create`: the
//!   `deleteOptions.preconditions` (`uid` / `resourceVersion`) are verified
//!   **before** any PodDisruptionBudget is decremented. Every delete (PDB
//!   ignored, no matching PDB, or after the decrement) is pinned to the
//!   observed pod `resourceVersion`, so a pod whose labels / phase /
//!   readiness changed after the PDB decision is re-evaluated: a conflict
//!   re-reads the pod and retries, never charging the same budget twice
//!   (the pod is already in its `disruptedPods`). Unready pods honour
//!   `unhealthyPodEvictionPolicy` (`AlwaysAllow`, or the default
//!   `IfHealthyBudget` when `currentHealthy >= desiredHealthy > 0`), a
//!   conflict then surfacing as `429 TooManyRequests` unless the client
//!   supplied its own `resourceVersion` precondition. Every non-dry-run
//!   delete is preceded by the upstream `addConditionAndDeletePod` write of
//!   `DisruptionTarget=True` (`EvictionByEvictionAPI`), so a Job's
//!   `podFailurePolicy` can recognise (and `Ignore`) the evicted pod.

use std::collections::{BTreeMap, HashSet};

use rk_admission::{AdmissionObject, AdmissionOperation};
use rk_api_autoscaling::{Scale, ScaleSpec, ScaleStatus};
use rk_api_core::{Binding, Pod, PodCondition};
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath, TOTAL_ANNOTATION_SIZE_LIMIT};
use rk_api_meta::{DeleteOptions, ObjectMeta, Preconditions};
use rk_api_policy::{Eviction, PodDisruptionBudget};
use rk_store_api::{ExpectRev, KvStore};

use crate::admission::{Admit, BindingRoute};
use crate::error::{ApiError, ApiResult, gr};
use crate::kind::{ApiKind, label_lookup};
use crate::pipeline::{
    ApiPipeline, ClientOptions, MAX_RETRIES, PatchRetry, UpdateMode, WriteOpts,
    check_preconditions, encode_stored, qr, rv_string, validate_delete_options,
};
use crate::registry;

/// The `dryRun` values of a CREATE's query (upstream
/// `CreateOptions.DryRun`; only `All` is accepted).
fn query_dry_run(w: &WriteOpts<'_>) -> Vec<String> {
    let n = match w.options {
        ClientOptions::Write { dry_run, .. } => usize::from(dry_run),
        _ => usize::from(w.dry_run),
    };
    vec!["All".to_owned(); n]
}

/// Upstream `propagateDryRun` (`eviction.go:111-127`): the query `dryRun`
/// is pushed into an Eviction whose `deleteOptions` give none (validating
/// admission sees it there); the options the eviction deletes with are
/// returned. Non-matching non-empty values are refused like upstream's
/// plain error (a `500`).
fn propagate_dry_run(ev: &mut Eviction, query: Vec<String>) -> ApiResult<DeleteOptions> {
    let Some(d) = ev.delete_options.as_deref_mut() else {
        return Ok(DeleteOptions {
            dry_run: query,
            ..DeleteOptions::default()
        });
    };
    if d.dry_run.is_empty() {
        d.dry_run = query;
    } else if !query.is_empty() && query != d.dry_run {
        return Err(ApiError::internal(format!(
            "Non-matching dry-run options in request and content: [{}] and [{}]",
            query.join(" "),
            d.dry_run.join(" ")
        )));
    }
    Ok(d.clone())
}

/// Validates the effective [`DeleteOptions`] of an eviction before any Pod or
/// PDB storage write. Eviction always pins the target Pod's UID and
/// `resourceVersion` on the inner delete, so options incompatible with
/// `.preconditions` (such as
/// `ignoreStoreReadErrorWithClusterBreakingPotential`) are rejected up front
/// rather than after decrementing a PDB or marking the Pod.
fn validate_effective_eviction_delete_options(orig: &DeleteOptions) -> ApiResult<()> {
    if orig.preconditions.is_some() {
        return validate_delete_options(orig);
    }
    let mut effective = orig.clone();
    effective.preconditions = Some(Box::new(Preconditions::default()));
    validate_delete_options(&effective)
}

/// Applies an admitted `Binding` to `old` Pod (preconditions, node assignment,
/// annotation/label copy with overwriting, `PodScheduled=True`, and post-merge
/// Pod annotation validation matching upstream `setPodNodeAndMetadata`).
fn apply_binding_to_pod(
    target_name: &str,
    key: &str,
    b: &Binding,
    old: &Pod,
    now: rk_api_meta::Time,
) -> ApiResult<Pod> {
    let m = &old.metadata;
    if !b.metadata.uid.is_empty() && b.metadata.uid != m.uid {
        // Upstream `pkg/registry/core/pod/storage/storage.go:234,312-313`
        // -> `storage.Preconditions.Check` -> `storage.NewInvalidObjError`
        // -> `storeerr.InterpretUpdateError(..., api.Resource("pods"), podID)`.
        return Err(ApiError::storage_invalid_obj_conflict(
            qr::<Pod>(),
            target_name,
            key,
            &format!(
                "Precondition failed: UID in precondition: {}, UID in object meta: {}",
                b.metadata.uid, m.uid
            ),
        ));
    }
    if !b.metadata.resource_version.is_empty() && b.metadata.resource_version != m.resource_version
    {
        return Err(ApiError::storage_invalid_obj_conflict(
            qr::<Pod>(),
            target_name,
            key,
            &format!(
                "Precondition failed: ResourceVersion in precondition: {}, ResourceVersion in object meta: {}",
                b.metadata.resource_version, m.resource_version
            ),
        ));
    }
    if m.deletion_timestamp.is_some() {
        return Err(bind_conflict(
            target_name,
            &format!("pod {target_name} is being deleted, cannot be assigned to a host"),
        ));
    }
    if !old.spec.node_name.is_empty() {
        return Err(bind_conflict(
            target_name,
            &format!(
                "pod {target_name} is already assigned to node {:?}",
                old.spec.node_name
            ),
        ));
    }
    if !old.spec.scheduling_gates.is_empty() {
        return Err(bind_conflict(
            target_name,
            &format!("pod {target_name} has non-empty .spec.schedulingGates"),
        ));
    }
    // Checked on the very Pod version this CAS loop writes against:
    // a binding (with or without a resourceVersion precondition)
    // can never commit while a DRA claim cleanup holds its lease.
    if dra_cleanup_lease_active(old, now) {
        return Err(bind_conflict(
            target_name,
            &format!(
                "pod {target_name} has a dynamic resource claim cleanup in progress \
                 ({DRA_CLAIM_CLEANUP_CONDITION})"
            ),
        ));
    }
    let mut new = old.clone();
    b.target.name.clone_into(&mut new.spec.node_name);
    let merged_annotations = b.metadata.annotations.as_ref().filter(|a| !a.is_empty());
    if let Some(ann) = merged_annotations {
        new.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .extend(ann.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    if let Some(labels) = b.metadata.labels.as_ref().filter(|l| !l.is_empty()) {
        new.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .extend(labels.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    set_scheduled(&mut new, now);
    if merged_annotations.is_some() {
        let ann_path = FieldPath::new("metadata").child("annotations");
        let mut post_errs =
            rk_api_core::validation::validate_pod_specific_annotation_updates(&new, old, &ann_path);
        let total_size = new
            .metadata
            .annotations
            .iter()
            .flatten()
            .fold(0_usize, |acc, (k, v)| {
                acc.saturating_add(k.len()).saturating_add(v.len())
            });
        if total_size > TOTAL_ANNOTATION_SIZE_LIMIT {
            post_errs.push(FieldError::too_long(
                &ann_path,
                i64::try_from(TOTAL_ANNOTATION_SIZE_LIMIT).unwrap_or(256 * 1024),
            ));
        }
        if !post_errs.is_empty() {
            return Err(ApiError::invalid("", "Binding", "", &post_errs));
        }
    }
    Ok(new)
}

/// `MaxDisruptedPodSize` of the eviction REST.
const MAX_DISRUPTED_PODS: usize = 2000;

/// The `Scale` an admission phase left behind (a plugin replacing it with
/// another kind of object is an internal error).
pub(crate) fn scale_of_admission(ao: &AdmissionObject) -> ApiResult<Scale> {
    ao.as_scale().cloned().ok_or_else(|| {
        ApiError::internal("mutating admission replaced the Scale with another kind of object")
    })
}

/// `autoscaling/v1.Scale` view of `obj`.
pub fn scale_of<K: ApiKind>(obj: &K) -> ApiResult<Scale> {
    scale_of_erased(obj)
}

/// Non-generic [`scale_of`].
pub(crate) fn scale_of_erased(obj: &dyn crate::erased::DynApiObj) -> ApiResult<Scale> {
    let view = obj.scale().ok_or_else(ApiError::route_not_found)?;
    let m = obj.meta();
    Ok(Scale {
        type_meta: rk_api_meta::TypeMeta::new("autoscaling/v1", "Scale"),
        metadata: ObjectMeta {
            name: m.name.clone(),
            namespace: m.namespace.clone(),
            uid: m.uid.clone(),
            resource_version: m.resource_version.clone(),
            creation_timestamp: m.creation_timestamp,
            ..ObjectMeta::default()
        },
        spec: ScaleSpec {
            replicas: view.spec_replicas,
        },
        status: ScaleStatus {
            replicas: view.status_replicas,
            selector: view.selector,
        },
    })
}

/// A `/scale` write's `metadata.name` must match the URL
/// (`endpoints/handlers/update.go:151`).
pub(crate) fn check_scale_name(name: &str, scale: &Scale) -> ApiResult<()> {
    if scale.metadata.name != name {
        return Err(ApiError::bad_request(format!(
            "the name of the object ({}) does not match the name on the URL ({name})",
            scale.metadata.name
        )));
    }
    Ok(())
}

/// `autoscalingvalidation.ValidateScaleUpdate`: `spec.replicas` must be
/// non-negative (`apps/deployment/storage/storage.go:458`).
pub(crate) fn check_scale_replicas(name: &str, scale: &Scale) -> ApiResult<()> {
    if scale.spec.replicas < 0 {
        let mut errs = ErrorList::new();
        errs.append(rk_api_meta::validation::validate_nonnegative_field(
            i64::from(scale.spec.replicas),
            &FieldPath::new("spec").child("replicas"),
        ));
        return Err(ApiError::invalid("autoscaling", "Scale", name, &errs));
    }
    Ok(())
}

/// A `/scale` write's name must match the URL and its replicas must be
/// non-negative.
fn check_scale(name: &str, scale: &Scale) -> ApiResult<()> {
    check_scale_name(name, scale)?;
    check_scale_replicas(name, scale)
}

/// `rest.EnsureObjectNamespaceMatchesRequestNamespace` on a `/scale` write
/// (`endpoints/handlers/update.go:145`, `registry/rest/meta.go:47`): clears
/// `metadata.namespace` for cluster-scoped kinds, fills an omitted namespace
/// from the URL for namespaced kinds, and rejects an explicit mismatch with
/// `400 Bad Request` before admission runs.
fn ensure_scale_namespace<K: ApiKind>(ns: &str, scale: &mut Scale) -> ApiResult<()> {
    if !K::DEF.namespaced {
        scale.metadata.namespace.clear();
        return Ok(());
    }
    ensure_request_namespace(ns, &mut scale.metadata.namespace)
}

/// Namespaced branch of `EnsureObjectNamespaceMatchesRequestNamespace`
/// (v1.37.3 registry/rest/meta.go). Run before mutating admission.
fn ensure_request_namespace(ns: &str, namespace: &mut String) -> ApiResult<()> {
    if namespace.is_empty() {
        ns.clone_into(namespace);
        return Ok(());
    }
    if namespace != ns {
        return Err(ApiError::bad_request(
            "the namespace of the provided object does not match the namespace sent on the request",
        ));
    }
    Ok(())
}

/// Read-only namespace match check on a `/scale` object (post-mutation / SSA):
/// a non-empty namespace other than the URL's is a `400`.
pub(crate) fn check_scale_namespace<K: ApiKind>(ns: &str, scale: &Scale) -> ApiResult<()> {
    check_scale_namespace_def(K::DEF, ns, scale)
}

pub(crate) fn check_scale_namespace_def(
    def: &registry::ResourceDef,
    ns: &str,
    scale: &Scale,
) -> ApiResult<()> {
    let got = &scale.metadata.namespace;
    let want = if def.namespaced { ns } else { "" };
    if got.is_empty() || got == want || want.is_empty() {
        return Ok(());
    }
    Err(ApiError::bad_request(
        "the namespace of the provided object does not match the namespace sent on the request",
    ))
}

/// The `Scale`'s `metadata.uid` precondition against the parent
/// (`apps/deployment/storage/storage.go:463`).
pub(crate) fn check_scale_uid_erased(
    def: &registry::ResourceDef,
    obj: &dyn crate::erased::DynApiObj,
    scale: &Scale,
    name: &str,
) -> ApiResult<()> {
    let uid = &scale.metadata.uid;
    if uid.is_empty() || *uid == obj.meta().uid {
        return Ok(());
    }
    let scale_gr = format!("{}/scale", def.resource);
    Err(ApiError::conflict(
        gr(def.group, &scale_gr),
        name,
        &format!(
            "Precondition failed: UID in precondition: {uid}, UID in object meta: {}",
            obj.meta().uid
        ),
    ))
}

/// Post-mutation `Scale` validation and UID check
/// (`apps/deployment/storage/storage.go:458-469`).
pub(crate) fn validate_scale_update_erased(
    def: &registry::ResourceDef,
    ns: &str,
    name: &str,
    obj: &dyn crate::erased::DynApiObj,
    scale: &Scale,
) -> ApiResult<()> {
    check_scale_namespace_def(def, ns, scale)?;
    check_scale(name, scale)?;
    check_scale_uid_erased(def, obj, scale, name)
}

fn bind_conflict(name: &str, why: &str) -> ApiError {
    ApiError::conflict(gr("", "pods/binding"), name, why)
}

/// Pod condition type of a **dynamic resource claim cleanup lease**.
///
/// A component that is about to strip a pending Pod's `ResourceClaim`
/// reservation / allocation (the scheduler's rollback of a failed bind
/// attempt, or its PostFilter deallocation) first sets this condition to
/// `True` with a `(uid, resourceVersion)`-conditional `pods/status` write,
/// stamping `lastTransitionTime`. While the lease is active
/// (`lastTransitionTime + DRA_CLAIM_CLEANUP_LEASE_SECS` is in the future),
/// `pods/binding` refuses the Pod with `409 Conflict` — whether or not the
/// `Binding` carries a `resourceVersion` precondition — so no binding can
/// commit between the cleanup's Pod fence and its destructive claim writes.
/// The holder sets the condition back to `False` once those writes are
/// settled; a crashed holder's lease simply expires.
pub const DRA_CLAIM_CLEANUP_CONDITION: &str = "resource.rk.io/ClaimCleanup";

/// Lifetime (seconds after `lastTransitionTime`) of a
/// [`DRA_CLAIM_CLEANUP_CONDITION`] lease.
pub const DRA_CLAIM_CLEANUP_LEASE_SECS: i64 = 120;

/// `true` while `pod` holds an active [`DRA_CLAIM_CLEANUP_CONDITION`] lease
/// at `now`. A lease without a timestamp is treated as expired, so a
/// malformed condition can never block binding forever.
#[must_use]
pub fn dra_cleanup_lease_active(pod: &Pod, now: rk_api_meta::Time) -> bool {
    pod.status.conditions.iter().any(|c| {
        c.type_ == DRA_CLAIM_CLEANUP_CONDITION
            && c.status == "True"
            && !c.last_transition_time.is_zero()
            && now.unix_seconds()
                < c.last_transition_time
                    .unix_seconds()
                    .saturating_add(DRA_CLAIM_CLEANUP_LEASE_SECS)
    })
}

/// `podutil.UpdatePodCondition` for `PodScheduled=True`.
fn set_scheduled(pod: &mut Pod, now: rk_api_meta::Time) {
    let conds = &mut pod.status.conditions;
    if let Some(c) = conds.iter_mut().find(|c| c.type_ == "PodScheduled") {
        if c.status != "True" {
            c.last_transition_time = now;
        }
        "True".clone_into(&mut c.status);
        c.reason.clear();
        c.message.clear();
    } else {
        // Upstream `BindingREST.setPodNodeAndMetadata` sets only
        // `Type`/`Status` (no `observedGeneration`); the kubelet
        // recomputes it on its next status write.
        conds.push(PodCondition {
            type_: "PodScheduled".to_owned(),
            status: "True".to_owned(),
            last_transition_time: now,
            ..PodCondition::default()
        });
    }
}

/// A PDB with a `nil` selector selects nothing; an empty one selects every
/// pod (`policy/v1`).
fn pdb_selects(pdb: &PodDisruptionBudget, pod: &Pod) -> bool {
    let Some(sel) = pdb.spec.selector.as_deref() else {
        return false;
    };
    let Some(s) = rk_wire::table::selector_string(Some(sel)) else {
        return true;
    };
    rk_meta_soa::LabelSelector::parse(&s)
        .is_ok_and(|parsed| parsed.matches_with(label_lookup(&pod.metadata)))
}

/// `s` as the `autoscaling/v1 Scale` admission JSON.
pub(crate) fn scale_value(s: &Scale) -> ApiResult<serde_json::Value> {
    let mut v = crate::webhook::dispatch::to_value(s).map_err(ApiError::internal)?;
    if let Some(m) = v.as_object_mut() {
        m.insert("apiVersion".to_owned(), "autoscaling/v1".into());
        m.insert("kind".to_owned(), "Scale".into());
    }
    Ok(v)
}

/// `podutil.IsPodReady`.
fn is_pod_ready(pod: &Pod) -> bool {
    pod.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

/// `policyv1.AlwaysAllow` unhealthy-pod eviction policy.
const ALWAYS_ALLOW: &str = "AlwaysAllow";

fn pin_resource_version(opts: &mut DeleteOptions, rv: &str) {
    opts.preconditions
        .get_or_insert_with(|| Box::new(Preconditions::default()))
        .resource_version = Some(rv.to_owned());
}

/// `DisruptionTarget` reason written by the eviction subresource.
pub const EVICTION_BY_EVICTION_API: &str = "EvictionByEvictionAPI";

/// Upstream `addConditionAndDeletePod`'s `conditionAppender`
/// (`podutil.UpdatePodCondition`): sets `DisruptionTarget=True` with reason
/// [`EVICTION_BY_EVICTION_API`] and message `Eviction API: evicting`.
/// `lastTransitionTime` is `now` for a new condition or a status change, else
/// kept. The appender sets no `observedGeneration`, so the pods/status
/// strategy (`preserveOldObservedGeneration`, v1.37.3
/// `pkg/registry/core/pod/strategy.go`) keeps the replaced condition's value
/// (`0` for a new one): a graceful delete bumping `metadata.generation` never
/// makes a re-eviction rewrite the condition. `false` when the pod already
/// carries the identical condition (nothing to write).
///
/// A Job's `podFailurePolicy` matches this condition (`onPodConditions`), so
/// an evicted pod's failure can be `Ignore`d instead of counted against
/// `backoffLimit`.
pub fn add_eviction_disruption_target(pod: &mut Pod, now: rk_api_meta::Time) -> bool {
    let mut cond = PodCondition {
        type_: "DisruptionTarget".to_owned(),
        status: "True".to_owned(),
        last_transition_time: now,
        reason: EVICTION_BY_EVICTION_API.to_owned(),
        message: "Eviction API: evicting".to_owned(),
        ..PodCondition::default()
    };
    let conds = &mut pod.status.conditions;
    let Some(old) = conds.iter_mut().find(|c| c.type_ == cond.type_) else {
        conds.push(cond);
        return true;
    };
    if old.status == cond.status {
        cond.last_transition_time = old.last_transition_time;
    }
    cond.observed_generation = old.observed_generation;
    let changed = *old != cond;
    *old = cond;
    changed
}

/// `canIgnorePDB`.
fn can_ignore_pdb(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
        || matches!(
            pod.status.phase.as_str(),
            "Succeeded" | "Failed" | "Pending"
        )
}

impl<S: KvStore> ApiPipeline<S> {
    /// GET `/scale`.
    pub async fn get_scale<K: ApiKind>(&self, ns: &str, name: &str) -> ApiResult<Scale> {
        crate::pipeline::check_item_scope_def(K::DEF, ns)?;
        let obj = self.get::<K>(ns, name, "").await?;
        scale_of(&obj)
    }

    /// Non-PUT `/scale` update (merge / JSON / strategic PATCH): sets
    /// `spec.replicas` through the shared `GuaranteedUpdate` loop without a
    /// storage UID precondition (`ValidateScaleUpdate` runs before the
    /// `<kind>/scale` UID check, matching upstream
    /// `scaleUpdatedObjectInfo.UpdatedObject`).
    pub async fn update_scale<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        scale: &Scale,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Scale> {
        self.update_scale_with::<K>(ns, name, scale, w, false).await
    }

    /// PUT `/scale`: forwards a non-empty `scale.metadata.uid` as the parent
    /// store's storage UID precondition (`deployment/storage/storage.go:403`,
    /// `replicaset/storage/storage.go:298`, `statefulset/storage/storage.go:292`,
    /// `replicationcontroller/storage/storage.go:264`), checked in storage
    /// (`etcd3/store.go:510`) **before** `ValidateScaleUpdate` (`replicas`)
    /// and `resourceVersion`.
    pub async fn update_scale_put<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        scale: &Scale,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Scale> {
        self.update_scale_with::<K>(ns, name, scale, w, true).await
    }

    async fn update_scale_with<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        scale: &Scale,
        w: &WriteOpts<'_>,
        is_put: bool,
    ) -> ApiResult<Scale> {
        crate::pipeline::check_item_scope_def(K::DEF, ns)?;
        let mut scale = scale.clone();
        ensure_scale_namespace::<K>(ns, &mut scale)?;
        check_scale_name(name, &scale)?;
        let out = self
            .update_scale_locked::<K>(ns, name, &scale, w, is_put)
            .await?;
        scale_of(&out)
    }

    /// PATCH `/scale` (non-PUT): pinned to the revision the patch was computed
    /// from so a lost CAS race surfaces as `409` `storage_race` for the outer
    /// patch retry loop.
    pub(crate) async fn update_scale_patch<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        scale: &Scale,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Scale> {
        self.update_scale_with::<K>(ns, name, scale, w, false).await
    }

    /// Server-side apply PATCH of `/scale` (`application/apply-patch+yaml`
    /// with an `autoscaling/v1.Scale` configuration): applied in `Scale`
    /// space against the parent's `spec.replicas` ownership
    /// ([`crate::ssa::apply_scale`]), then written through the main update
    /// strategy pinned to the revision the apply was computed from. A
    /// configuration's non-empty `metadata.resourceVersion` must equal that
    /// revision (else a final `409`); a lost race re-applies unless the
    /// configuration pins a resourceVersion.
    pub(crate) async fn apply_scale<K: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        req: &crate::ssa::ApplyRequest<'_>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(Scale, Vec<String>)> {
        crate::pipeline::check_item_scope_def(K::DEF, ns)?;
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let (entry, mut obj) = self.fetch_obj::<K>(ns, name).await?;
            obj.stamp_type_meta();
            let live_scale = scale_of(&obj)?;
            let out = crate::ssa::apply_scale(&obj, &live_scale, req)?;
            let scale = &out.obj.scale;
            check_scale_namespace::<K>(ns, scale)?;
            check_scale(name, scale)?;
            check_scale_uid_erased(K::DEF, &obj, scale, name)?;
            let read_rv = rv_string(entry.mod_rev);
            let pinned =
                crate::rest::check_apply_rv(qr::<K>(), name, out.pinned.as_deref(), entry.mod_rev)?;
            if out.pinned.is_some() && !pinned && !K::DEF.unconditional_update {
                return Err(crate::pipeline::unconditional_update_invalid_def(
                    K::DEF,
                    name,
                ));
            }
            let admitted = self
                .admit_scale_mutate_erased(K::DEF, &obj, scale, ns, name, w)
                .await?;
            if !obj.set_replicas(admitted.spec.replicas) {
                return Err(ApiError::route_not_found());
            }
            obj.meta_mut().managed_fields = out.obj.parent_managed;
            obj.meta_mut().resource_version = read_rv;
            match Box::pin(self.update::<K>(ns, name, obj, UpdateMode::Scale, w)).await {
                Ok((written, _)) => return Ok((scale_of(&written)?, out.warnings)),
                Err(e) if !pinned && e.is_storage_race() => {}
                Err(e) => return Err(e),
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// Mutating admission phase of a `/scale` write (`autoscaling/v1 Scale`,
    /// sub-resource `scale`), matching upstream `scaleUpdatedObjectInfo.UpdatedObject`
    /// (`apps/deployment/storage/storage.go:445`): built-in mutating chain, then
    /// dynamic mutating hooks. Runs BEFORE the RV comparison on client PUT.
    pub(crate) async fn admit_scale_mutate_erased(
        &self,
        def: &'static registry::ResourceDef,
        obj: &dyn crate::erased::DynApiObj,
        scale: &Scale,
        ns: &str,
        name: &str,
        w: &WriteOpts<'_>,
    ) -> ApiResult<Scale> {
        let old_scale = scale_of_erased(obj)?;
        let a = Admit {
            op: AdmissionOperation::Update,
            ns,
            name,
            sub: "scale",
            ns_pin: None,
        };
        let old_ao = AdmissionObject::scale(old_scale.clone());
        let mut out = scale.clone();
        if self.static_admits() {
            let mut ao = AdmissionObject::scale(out);
            let _ = self
                .admit_mutate_raw(def, &a, &mut ao, Some(&old_ao), w)
                .await?;
            out = scale_of_admission(&ao)?;
        }
        if self.hooks.active() {
            let mut req = self.hook_request((def.group, def.version, def.resource), "Scale", &a, w);
            req.kind_gv = Some(("autoscaling".to_owned(), "v1".to_owned()));
            let old = scale_value(&old_scale)?;
            let mut v = scale_value(&out)?;
            Box::pin(self.hooks_mutate(&req, &mut v, Some(&old), None)).await?;
            out = crate::webhook::dispatch::from_value(&v).map_err(|e| {
                ApiError::internal(format!("mutating admission produced an invalid Scale: {e}"))
            })?;
        }
        Ok(out)
    }

    pub(crate) async fn admit_scale_validate_erased(
        &self,
        def: &'static registry::ResourceDef,
        obj: &dyn crate::erased::DynApiObj,
        scale: &Scale,
        ns: &str,
        name: &str,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        let old_scale = scale_of_erased(obj)?;
        let a = Admit {
            op: AdmissionOperation::Update,
            ns,
            name,
            sub: "scale",
            ns_pin: None,
        };
        let old_ao = AdmissionObject::scale(old_scale.clone());
        if self.static_admits() {
            let ao = AdmissionObject::scale(scale.clone());
            self.admit_validate_raw(def, &a, &ao, Some(&old_ao), w)
                .await?;
        }
        if self.hooks.active() {
            let mut req = self.hook_request((def.group, def.version, def.resource), "Scale", &a, w);
            req.kind_gv = Some(("autoscaling".to_owned(), "v1".to_owned()));
            let old = scale_value(&old_scale)?;
            let v = scale_value(scale)?;
            Box::pin(self.hooks_validate(&req, Some(&v), Some(&old), None)).await?;
        }
        Ok(())
    }

    /// POST `pods/{name}/binding`; returns the bound Pod's
    /// `resourceVersion` (the stored one in a dry run).
    pub async fn bind(
        &self,
        ns: &str,
        name: &str,
        b: &Binding,
        w: &WriteOpts<'_>,
    ) -> ApiResult<String> {
        self.bind_with_route(BindingRoute::PodSubresource, ns, name, b, w)
            .await
    }

    /// Shared implementation of `POST pods/{name}/binding` and legacy
    /// `POST bindings` (`BindingREST.Create` / `LegacyBindingREST.Create`),
    /// preserving the caller's actual route resource identity through mutating
    /// and validating admission, persisting the post-mutation `Binding`,
    /// copying both annotations and labels onto the Pod, and running post-merge
    /// Pod annotation validation before committing.
    pub(crate) async fn bind_with_route(
        &self,
        route: BindingRoute,
        ns: &str,
        name: &str,
        b: &Binding,
        w: &WriteOpts<'_>,
    ) -> ApiResult<String> {
        if route == BindingRoute::PodSubresource
            && !b.metadata.name.is_empty()
            && b.metadata.name != name
        {
            return Err(ApiError::bad_request(
                "name in URL does not match name in Binding object",
            ));
        }
        let mut b = b.clone();
        if b.metadata.namespace.is_empty() {
            b.metadata.namespace = ns.to_owned();
        }
        if route == BindingRoute::PodSubresource && b.metadata.name.is_empty() {
            b.metadata.name = name.to_owned();
        }
        // Mutating admission first (built-in chain + plugins + dynamic hooks)
        // under the actual route resource identity (`pods/binding` vs
        // `bindings`), so validation and persistence see the mutated Binding.
        b = self.admit_binding_mutate(route, ns, name, b, w).await?;
        if route == BindingRoute::PodSubresource
            && !b.metadata.name.is_empty()
            && b.metadata.name != name
        {
            return Err(ApiError::bad_request(
                "name in URL does not match name in Binding object",
            ));
        }
        if route == BindingRoute::LegacyBindings && b.metadata.name.is_empty() {
            return Err(ApiError::bad_request(
                "metadata.name: Required value: name of the pod to bind",
            ));
        }
        if !b.metadata.namespace.is_empty() && b.metadata.namespace != ns {
            return Err(ApiError::bad_request(
                "the namespace of the provided object does not match the namespace sent on the request",
            ));
        }
        let target_name = if route == BindingRoute::PodSubresource {
            name.to_owned()
        } else {
            b.metadata.name.clone()
        };
        let errs = rk_api_core::validation::validate_binding(&b);
        if !errs.is_empty() {
            return Err(ApiError::invalid("", "Binding", &target_name, &errs));
        }
        // Validating admission runs on the post-mutation, schema-valid Binding.
        self.admit_binding_validate(route, ns, &target_name, &b, w)
            .await?;
        let key = registry::PODS.key(ns, &target_name);
        for _ in 0..MAX_RETRIES {
            let (entry, old) = self.fetch_obj::<Pod>(ns, &target_name).await?;
            let mut new = apply_binding_to_pod(&target_name, &key, &b, &old, self.now())?;
            if w.dry_run {
                return Ok(rv_string(entry.mod_rev));
            }
            let value = encode_stored(&mut new)?;
            if let Some(rev) = self
                .write::<Pod>(
                    &target_name,
                    &key,
                    ExpectRev::Exact(entry.mod_rev),
                    crate::pipeline::put_value::<Pod>(value),
                )
                .await?
            {
                return Ok(rv_string(rev));
            }
        }
        Err(ApiError::conflict_modified(qr::<Pod>(), &target_name))
    }

    /// POST `pods/{name}/eviction`: PDB-guarded delete (see the module
    /// docs for the exact upstream flow). Returns the `resourceVersion` of
    /// the deleted (or now terminating) Pod.
    pub async fn evict(
        &self,
        ns: &str,
        name: &str,
        ev: &Eviction,
        w: &WriteOpts<'_>,
    ) -> ApiResult<String> {
        // Upstream order (`create.go:182-206`, `eviction.go:130-157`):
        // mutating admission over the Eviction the client sent, under the
        // client's `CreateOptions` and the query `dryRun`; then the storage's
        // name check and `propagateDryRun`; then validating admission over
        // the post-mutation Eviction. The eviction acts on the admitted
        // Eviction's `deleteOptions`.
        let mut ev = ev.clone();
        ensure_request_namespace(ns, &mut ev.metadata.namespace)?;
        let mut ev = Box::pin(self.admit_eviction_mutate(ns, name, ev, w)).await?;
        // Storage compares the resulting name, including an empty name.
        // A mutating hook can supply it first (eviction.go:130-147).
        if ev.metadata.name != name {
            return Err(ApiError::bad_request(
                "name in URL does not match name in Eviction object",
            ));
        }
        let mut orig = propagate_dry_run(&mut ev, query_dry_run(w))?;
        Box::pin(self.admit_eviction_validate(ns, name, &ev, w)).await?;
        validate_effective_eviction_delete_options(&orig)?;
        let dry_run = !orig.dry_run.is_empty();
        let wo = WriteOpts::new(w.identity, dry_run);
        let user_rv = orig
            .preconditions
            .as_ref()
            .and_then(|p| p.resource_version.as_deref())
            .is_some_and(|r| !r.is_empty());
        // Every PDB incarnation (name, uid) this request already charged for
        // the pod: a delete that loses a CAS race after the decrement
        // re-reads the pod and retries without charging any budget twice
        // (also when the pod's labels move it A -> B -> A across conflicts).
        // A charge only counts while the same incarnation still records the
        // pod in `status.disruptedPods`: a budget re-created under the name,
        // or one whose controller already dropped the pod, is re-checked.
        let mut charged: HashSet<(String, String)> = HashSet::new();
        for _ in 0..MAX_RETRIES {
            let (_, pod) = self.fetch_obj::<Pod>(ns, name).await?;
            // Preconditions first: a mismatching uid / resourceVersion must
            // never consume a disruption.
            check_preconditions(&pod, &orig)?;
            // Pin the uid observed on the first attempt for every retry: a
            // pod replaced under the same name is a `409` precondition
            // failure, never silently evicted with the old pod's charge.
            let pre = orig
                .preconditions
                .get_or_insert_with(|| Box::new(Preconditions::default()));
            if pre.uid.is_none() {
                pre.uid = Some(pod.metadata.uid.clone());
            }
            let mut opts = orig.clone();
            // Every delete below is pinned to the observed pod state (the
            // PDB decision — ignorable, selected budget, readiness — was
            // made against it); a conflict re-evaluates from scratch.
            if !user_rv {
                pin_resource_version(&mut opts, &pod.metadata.resource_version);
            }
            if can_ignore_pdb(&pod) {
                match Box::pin(self.add_condition_and_delete_pod(ns, name, &opts, &wo)).await {
                    Err(e) if e.code() == 409 && !user_rv => continue,
                    r => return r.map(|out| self.evicted_rv(&out)),
                }
            }
            let Some((entry, pdb)) = self.pod_pdb(ns, &pod).await? else {
                match Box::pin(self.add_condition_and_delete_pod(ns, name, &opts, &wo)).await {
                    Err(e) if e.code() == 409 && !user_rv => continue,
                    r => return r.map(|out| self.evicted_rv(&out)),
                }
            };
            let pdb_name = pdb.metadata.name.clone();
            let pdb_id = (pdb_name.clone(), pdb.metadata.uid.clone());
            // Dry-run never records the pod in `disruptedPods`, so a
            // simulated charge is never reused: every dry-run retry re-checks
            // the live budget (it may have dropped to 0 allowed disruptions).
            let still_charged = !pdb_id.1.is_empty()
                && charged.contains(&pdb_id)
                && pdb
                    .status
                    .disrupted_pods
                    .as_ref()
                    .is_some_and(|m| m.contains_key(&pod.metadata.name));
            let unhealthy_ok = !is_pod_ready(&pod)
                && (pdb.spec.unhealthy_pod_eviction_policy.as_deref() == Some(ALWAYS_ALLOW)
                    || (pdb.status.current_healthy >= pdb.status.desired_healthy
                        && pdb.status.desired_healthy > 0));
            if !unhealthy_ok && !still_charged {
                if !self.check_and_decrement(&pod, entry, pdb, dry_run).await? {
                    // PDB CAS race: re-read pod and budget.
                    continue;
                }
                // Only a real, persisted PDB decrement is ever recorded: a
                // dry-run charge must never let a retry skip the budget
                // check (another eviction may have consumed the last
                // allowance and recorded this pod in `disruptedPods`).
                if !dry_run {
                    charged.insert(pdb_id);
                }
            }
            match Box::pin(self.add_condition_and_delete_pod(ns, name, &opts, &wo)).await {
                Err(e) if e.code() == 409 && unhealthy_ok && !user_rv => {
                    return Err(ApiError::disruption_budget(&format!(
                        "The disruption budget {pdb_name} is still being processed by the server."
                    )));
                }
                // The pod changed after the budget was charged: re-read it
                // and reconcile (the charge is not repeated).
                Err(e) if e.code() == 409 && !user_rv => {}
                r => return r.map(|out| self.evicted_rv(&out)),
            }
        }
        Err(ApiError::conflict_modified(qr::<Pod>(), name))
    }

    /// The `resourceVersion` an eviction's `Status` carries: the DELETE's,
    /// or, for a Pod another client removed meanwhile, the revision it was
    /// found gone at (`setRVFromNotFound`,
    /// `staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:703-721`;
    /// the eviction storage has `ReturnDeletedObject` off).
    fn evicted_rv(&self, out: &crate::pipeline::DeleteOutcome<Pod>) -> String {
        match out {
            crate::pipeline::DeleteOutcome::Deleted(p)
                if p.metadata.resource_version.is_empty() =>
            {
                rv_string(self.store.current_revision())
            }
            crate::pipeline::DeleteOutcome::Deleted(p)
            | crate::pipeline::DeleteOutcome::Pending(p)
            | crate::pipeline::DeleteOutcome::Unfilled(p) => p.metadata.resource_version.clone(),
        }
    }

    /// Upstream `addConditionAndDeletePod`: unless dry-run, first writes
    /// `DisruptionTarget=True` / [`EVICTION_BY_EVICTION_API`]
    /// ([`add_eviction_disruption_target`]) onto the latest pod — after
    /// re-checking `opts` preconditions (`uid` / `resourceVersion`) against
    /// that very version, CAS-pinned to it — then deletes the pod. A
    /// `resourceVersion` precondition is advanced to the condition write's
    /// revision (upstream "bump the resource version, since we are the one
    /// who modified it"). A lost CAS race or a failed precondition is a
    /// `409` the caller re-evaluates exactly like a conflicting delete.
    async fn add_condition_and_delete_pod(
        &self,
        ns: &str,
        name: &str,
        opts: &DeleteOptions,
        wo: &WriteOpts<'_>,
    ) -> ApiResult<crate::pipeline::DeleteOutcome<Pod>> {
        let mut bumped = None;
        if !wo.dry_run {
            let (entry, mut pod) = self.fetch_obj::<Pod>(ns, name).await?;
            check_preconditions(&pod, opts)?;
            if add_eviction_disruption_target(&mut pod, self.now()) {
                let key = registry::PODS.key(ns, name);
                let value = encode_stored(&mut pod)?;
                let Some(rev) = self
                    .write::<Pod>(
                        name,
                        &key,
                        ExpectRev::Exact(entry.mod_rev),
                        crate::pipeline::put_value::<Pod>(value),
                    )
                    .await?
                else {
                    return Err(ApiError::conflict_modified(qr::<Pod>(), name));
                };
                let pinned = opts
                    .preconditions
                    .as_ref()
                    .and_then(|p| p.resource_version.as_deref())
                    .is_some_and(|rv| !rv.is_empty());
                if pinned {
                    let mut o = opts.clone();
                    pin_resource_version(&mut o, &rv_string(rev));
                    bumped = Some(o);
                }
            }
        }
        let opts = bumped.as_ref().unwrap_or(opts);
        // The eviction's own request deadline bounds this DELETE too
        // (`eviction.go:167-192,302,318-371`: the same context).
        Box::pin(self.delete_with::<Pod>(ns, name, opts, wo, false)).await
    }

    /// The single PodDisruptionBudget selecting `pod` (`500` for several).
    async fn pod_pdb(
        &self,
        ns: &str,
        pod: &Pod,
    ) -> ApiResult<Option<(rk_store_api::KvEntry, PodDisruptionBudget)>> {
        let prefix = registry::PODDISRUPTIONBUDGETS.collection_prefix(ns);
        // Every page at one pinned revision: a store that paginates must
        // never hide a selecting budget on a later page.
        let (entries, _) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(qr::<PodDisruptionBudget>(), "", &e))?;
        let mut matching = Vec::new();
        for e in &entries {
            let pdb = crate::pipeline::decode_stored::<PodDisruptionBudget>(e)?;
            if pdb_selects(&pdb, pod) {
                matching.push((e.clone(), pdb));
            }
        }
        match matching.len() {
            0 => Ok(None),
            1 => Ok(matching.pop()),
            _ => Err(ApiError::internal(
                "This pod has more than one PodDisruptionBudget, which the eviction subresource does not support.",
            )),
        }
    }

    /// `checkAndDecrement`: `Ok(false)` on a PDB CAS race (retry).
    async fn check_and_decrement(
        &self,
        pod: &Pod,
        entry: rk_store_api::KvEntry,
        mut pdb: PodDisruptionBudget,
        dry_run: bool,
    ) -> ApiResult<bool> {
        let ns = pod.metadata.namespace.as_str();
        let name = pdb.metadata.name.clone();
        if pdb.status.observed_generation < pdb.metadata.generation {
            return Err(ApiError::disruption_budget(&format!(
                "The disruption budget {name} is still being processed by the server."
            )));
        }
        if pdb.status.disruptions_allowed < 0 {
            return Err(ApiError::forbidden(
                qr::<Pod>(),
                &pod.metadata.name,
                "pdb disruptions allowed is negative",
            ));
        }
        if pdb
            .status
            .disrupted_pods
            .as_ref()
            .is_some_and(|m| m.len() > MAX_DISRUPTED_PODS)
        {
            return Err(ApiError::forbidden(
                qr::<Pod>(),
                &pod.metadata.name,
                "DisruptedPods map too big - too many evictions not confirmed by PDB controller",
            ));
        }
        // A non-dry-run eviction whose target pod is already recorded in
        // `status.disruptedPods` (e.g. a concurrent eviction of the same pod
        // charged the budget before the pod gained a `deletionTimestamp`)
        // must not decrement `disruptionsAllowed` a second time. Dry-run
        // never reuses another request's charge.
        if !dry_run
            && pdb
                .status
                .disrupted_pods
                .as_ref()
                .is_some_and(|m| m.contains_key(&pod.metadata.name))
        {
            return Ok(true);
        }
        if pdb.status.disruptions_allowed == 0 {
            return Err(ApiError::disruption_budget(&format!(
                "The disruption budget {name} needs {} healthy pods and has {} currently",
                pdb.status.desired_healthy, pdb.status.current_healthy
            )));
        }
        pdb.status.disruptions_allowed -= 1;
        if dry_run {
            return Ok(true);
        }
        pdb.status
            .disrupted_pods
            .get_or_insert_with(BTreeMap::new)
            .insert(pod.metadata.name.clone(), self.now());
        let key = registry::PODDISRUPTIONBUDGETS.key(ns, &name);
        let value = encode_stored(&mut pdb)?;
        Ok(self
            .write::<PodDisruptionBudget>(
                &name,
                &key,
                ExpectRev::Exact(entry.mod_rev),
                crate::pipeline::put_value::<PodDisruptionBudget>(value),
            )
            .await?
            .is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::Time;

    /// `TestStoreDeleteRaceRV`: a Pod removed by someone else has no
    /// revision of its own; the eviction reports the one it was gone at.
    #[test]
    fn an_eviction_of_a_pod_already_gone_reports_the_store_revision() {
        use crate::pipeline::DeleteOutcome;
        let api = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let at = |rv: &str| {
            let mut p = Pod::default();
            rv.clone_into(&mut p.metadata.resource_version);
            p
        };
        let head = rv_string(api.store.current_revision());
        assert_eq!(api.evicted_rv(&DeleteOutcome::Deleted(at(""))), head);
        assert_eq!(api.evicted_rv(&DeleteOutcome::Deleted(at("7"))), "7");
        assert_eq!(api.evicted_rv(&DeleteOutcome::Pending(at("8"))), "8");
        assert_eq!(api.evicted_rv(&DeleteOutcome::Unfilled(at(""))), "");
    }

    fn leased(status: &str, at: i64) -> Pod {
        let mut p = Pod::default();
        p.status.conditions.push(PodCondition {
            type_: DRA_CLAIM_CLEANUP_CONDITION.to_owned(),
            status: status.to_owned(),
            last_transition_time: Time::from_unix_seconds(at),
            ..PodCondition::default()
        });
        p
    }

    /// `podutil.UpdatePodCondition` semantics of the eviction's
    /// `DisruptionTarget`: added once, idempotent (no write, transition time
    /// kept, even after a generation bump), and a `False` condition flipped
    /// with a fresh transition time and its `observedGeneration` kept.
    #[test]
    fn eviction_disruption_target_follows_update_pod_condition() {
        let (t0, t1) = (Time::from_unix_seconds(100), Time::from_unix_seconds(200));
        let mut p = Pod::default();
        p.metadata.generation = 3;
        assert!(add_eviction_disruption_target(&mut p, t0));
        let c = p.status.conditions.first().cloned().unwrap_or_default();
        assert_eq!(
            (c.type_.as_str(), c.status.as_str(), c.reason.as_str()),
            ("DisruptionTarget", "True", EVICTION_BY_EVICTION_API)
        );
        assert_eq!(c.message, "Eviction API: evicting");
        // No `observedGeneration` is stamped (upstream's appender sets none).
        assert_eq!((c.last_transition_time, c.observed_generation), (t0, 0));
        assert!(!add_eviction_disruption_target(&mut p, t1));
        assert_eq!(p.status.conditions, vec![c.clone()]);
        // A graceful delete bumping the generation changes nothing either.
        p.metadata.generation = 4;
        assert!(!add_eviction_disruption_target(&mut p, t1));
        assert_eq!(p.status.conditions, vec![c]);

        let mut p = Pod::default();
        p.status.conditions.push(PodCondition {
            type_: "DisruptionTarget".to_owned(),
            status: "False".to_owned(),
            last_transition_time: t0,
            observed_generation: 2,
            ..PodCondition::default()
        });
        p.metadata.generation = 5;
        assert!(add_eviction_disruption_target(&mut p, t1));
        assert_eq!(p.status.conditions.len(), 1);
        let c = p.status.conditions.first().cloned().unwrap_or_default();
        assert_eq!((c.status.as_str(), c.last_transition_time), ("True", t1));
        // `preserveOldObservedGeneration`: the replaced condition's value.
        assert_eq!(c.observed_generation, 2);
    }

    /// Upstream `propagateDryRun`: the query `dryRun` fills an Eviction's
    /// empty `deleteOptions.dryRun` (and only the returned options when the
    /// Eviction has none); body-only values stand; differing values are
    /// refused.
    #[test]
    fn propagate_dry_run_follows_upstream() {
        let all = || vec!["All".to_owned()];
        let mut ev = Eviction::default();
        let out = propagate_dry_run(&mut ev, all()).unwrap_or_default();
        assert_eq!((out.dry_run, ev.delete_options), (all(), None));

        let mut ev = Eviction {
            delete_options: Some(Box::default()),
            ..Eviction::default()
        };
        let out = propagate_dry_run(&mut ev, all()).unwrap_or_default();
        let seen = ev.delete_options.map(|d| d.dry_run).unwrap_or_default();
        assert_eq!((out.dry_run, seen), (all(), all()));

        let body = DeleteOptions {
            dry_run: all(),
            ..DeleteOptions::default()
        };
        let mut ev = Eviction {
            delete_options: Some(Box::new(body)),
            ..Eviction::default()
        };
        let out = propagate_dry_run(&mut ev, Vec::new()).unwrap_or_default();
        assert_eq!(out.dry_run, all());

        let twice = vec!["All".to_owned(), "All".to_owned()];
        let err = propagate_dry_run(&mut ev, twice)
            .err()
            .map(|e| e.to_string());
        assert!(
            err.as_deref().is_some_and(|e| e.contains(
                "Non-matching dry-run options in request and content: [All All] and [All]"
            )),
            "{err:?}"
        );
    }

    /// The DRA claim cleanup lease blocks `pods/binding` only while it is
    /// `True` and unexpired; a released, expired or timestamp-less lease
    /// never blocks.
    #[test]
    fn dra_cleanup_lease_is_active_only_while_true_and_unexpired() {
        let t0 = 1_000_000;
        let now = Time::from_unix_seconds(t0 + 5);
        assert!(dra_cleanup_lease_active(&leased("True", t0), now));
        assert!(!dra_cleanup_lease_active(&leased("False", t0), now));
        let expired = Time::from_unix_seconds(t0 + DRA_CLAIM_CLEANUP_LEASE_SECS);
        assert!(!dra_cleanup_lease_active(&leased("True", t0), expired));
        assert!(!dra_cleanup_lease_active(&leased("True", 0), now));
        assert!(!dra_cleanup_lease_active(&Pod::default(), now));
    }

    #[test]
    fn eviction_validates_effective_delete_options_with_injected_preconditions() {
        let valid = DeleteOptions {
            propagation_policy: Some("Background".to_owned()),
            dry_run: vec!["All".to_owned()],
            ..DeleteOptions::default()
        };
        assert!(validate_effective_eviction_delete_options(&valid).is_ok());

        let bogus = DeleteOptions {
            propagation_policy: Some("Bogus".to_owned()),
            ..DeleteOptions::default()
        };
        let err = validate_effective_eviction_delete_options(&bogus).unwrap_err();
        assert_eq!(err.code(), 422);
        assert!(err.message().contains("propagationPolicy"), "{err}");

        let conflicting = DeleteOptions {
            orphan_dependents: Some(true),
            propagation_policy: Some("Background".to_owned()),
            ..DeleteOptions::default()
        };
        let err = validate_effective_eviction_delete_options(&conflicting).unwrap_err();
        assert_eq!(err.code(), 422);
        assert!(err.message().contains("orphanDependents"), "{err}");

        let bad_dry = DeleteOptions {
            dry_run: vec!["Bogus".to_owned()],
            ..DeleteOptions::default()
        };
        let err = validate_effective_eviction_delete_options(&bad_dry).unwrap_err();
        assert_eq!(err.code(), 422);
        assert!(err.message().contains("dryRun"), "{err}");

        let unsafe_read = DeleteOptions {
            ignore_store_read_error_with_cluster_breaking_potential: Some(true),
            ..DeleteOptions::default()
        };
        let err = validate_effective_eviction_delete_options(&unsafe_read).unwrap_err();
        assert_eq!(err.code(), 422);
        assert!(err.message().contains(".preconditions"), "{err}");
    }
}
