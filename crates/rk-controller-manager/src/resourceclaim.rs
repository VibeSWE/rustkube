//! Dynamic Resource Allocation `ResourceClaim` lifecycle controller (upstream
//! `pkg/controller/resourceclaim/controller.go`).
//!
//! Watches `core/v1` `Pod`s, `resource.k8s.io/v1` `ResourceClaim`s, and
//! `resource.k8s.io/v1` `ResourceClaimTemplate`s to:
//!
//! * Create a generated `ResourceClaim` for each template-backed
//!   `pod.spec.resourceClaims[*].resourceClaimTemplateName` with a Pod
//!   controller `OwnerReference`, `resource.kubernetes.io/pod-claim-name`
//!   annotation, template labels/annotations/spec, and proportional
//!   `generateName`, then publish the mapping in
//!   `pod.status.resourceClaimStatuses`.
//! * Reserve an allocated claim for an already-scheduled Pod when its
//!   reservation is missing.
//! * Remove deleted, replaced, or terminal (`Succeeded` / `Failed` /
//!   deleted-unscheduled) Pod consumers from `claim.status.reservedFor`,
//!   verifying cache misses against the live API server before removal so a
//!   newly scheduled Pod is never stripped while the informer lags.
//! * Deallocate (`status.allocation = nil`, prune `status.devices`) and remove
//!   the `resource.kubernetes.io/delete-protection` finalizer when the last
//!   consumer is removed from `status.reservedFor`, or when a deleting claim
//!   has no remaining consumers.
//! * Delete unused Pod-owned generated claims once their owning Pod is
//!   deleted, replaced, or terminal and no consumers remain.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::{Pod, PodResourceClaim, PodResourceClaimStatus};
use rk_api_meta::{ObjectMeta, OwnerReference, Preconditions};
use rk_api_resource::{ResourceClaim, ResourceClaimConsumerReference, ResourceClaimTemplate};
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, NamespaceScope, RkClient, UpdateOptions,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{ControllerContext, client_err, is_conflict, is_not_found, object_ref};

/// Finalizer protecting an allocated `ResourceClaim` from deletion while its
/// devices are in use (upstream `resource.k8s.io/v1.Finalizer`).
pub const DELETE_PROTECTION_FINALIZER: &str = "resource.kubernetes.io/delete-protection";

/// Annotation tying a template-generated `ResourceClaim` back to the
/// `pod.spec.resourceClaims[*].name` slot (upstream
/// `resource.k8s.io/v1.PodResourceClaimAnnotation`).
pub const POD_CLAIM_NAME_ANNOTATION: &str = "resource.kubernetes.io/pod-claim-name";

/// Finalizer that holds a superseded / unpublished generated claim while
/// its deletion is re-verified against the live owner Pod.
///
/// The deletion is issued **with this finalizer in place** (UID +
/// `resourceVersion` preconditions), so the claim only becomes terminating;
/// then the live owner Pod is read again. A writer that assigned the claim
/// to a slot between the cleanup's first Pod read and its DELETE (a Pod
/// status write leaves the claim's `resourceVersion` untouched) is seen
/// here: the claim is kept — terminating, never gone — instead of leaving
/// the slot pointing at a deleted claim. Only an owner that is gone, done,
/// or no longer references the claim lets the finalizer go.
pub const SUPERSEDED_CLEANUP_FINALIZER: &str = "resource.rk.io/generated-claim-cleanup";

/// Maximum entries in `claim.status.reservedFor` (upstream
/// `ResourceClaimReservedForMaxSize`).
pub const MAX_RESERVED_FOR: usize = 256;

/// Maximum `generateName` base length before proportional truncation (upstream
/// `controller.go:1089`: leaves room for `-` + 5 random chars within 63).
pub const MAX_GENERATE_NAME_BASE_LEN: usize = 57;

/// Maximum deleted Pod UIDs retained in the bounded FIFO lookup cache
/// (upstream `maxUIDCacheEntries`).
pub const MAX_DELETED_UIDS: usize = 500;

/// Maximum recently created claims retained in the bounded mutation cache
/// (upstream `claimMutationCacheSize`).
pub const MAX_MUTATION_CACHE_ENTRIES: usize = 1000;

/// Event component name matching upstream `resource_claim`.
const EVENT_COMPONENT: &str = "resource_claim";

/// Maximum conflict retries when merging `pod.status.resourceClaimStatuses`.
const POD_STATUS_CONFLICT_RETRIES: usize = 4;

type PodObj = Kube<Pod>;

/// Typed informer wrapper for `ResourceClaim`.
pub type ResourceClaimObj = Kube<ResourceClaim>;

/// Typed informer wrapper for `ResourceClaimTemplate`.
pub type ResourceClaimTemplateObj = Kube<ResourceClaimTemplate>;

/// Informers watched by [`ResourceClaimController`].
#[derive(Clone)]
pub struct ResourceClaimInformers {
    /// Pods (`core/v1`).
    pub pods: SharedIndexInformer<PodObj>,
    /// ResourceClaims (`resource.k8s.io/v1`).
    pub claims: SharedIndexInformer<ResourceClaimObj>,
    /// ResourceClaimTemplates (`resource.k8s.io/v1`).
    pub templates: SharedIndexInformer<ResourceClaimTemplateObj>,
}

impl core::fmt::Debug for ResourceClaimInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResourceClaimInformers")
            .finish_non_exhaustive()
    }
}

/// Workqueue key distinguishing Pod reconciliation from ResourceClaim
/// reconciliation (mirroring upstream `pod:` and `claim:` prefixes).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ResourceClaimKey {
    /// Reconcile a Pod's template-backed claims and scheduled reservations.
    Pod(ObjectKey),
    /// Reconcile a ResourceClaim's `reservedFor`, deallocation, finalizer, and
    /// unused-generated-claim cleanup.
    Claim(ObjectKey),
}

/// Bounded FIFO cache of recently deleted Pod UIDs (mirrors upstream
/// `uidCache`).
#[derive(Default)]
struct DeletedUidCache {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl DeletedUidCache {
    fn insert(&mut self, uid: String) {
        if uid.is_empty() || self.set.contains(&uid) {
            return;
        }
        if self.order.len() >= MAX_DELETED_UIDS {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.set.insert(uid.clone());
        self.order.push_back(uid);
    }

    fn contains(&self, uid: &str) -> bool {
        !uid.is_empty() && self.set.contains(uid)
    }
}

/// Bounded mutation cache of recently created `ResourceClaim`s so a retry
/// after a failed Pod status update sees the claim before the informer catches
/// up (mirrors upstream `claimCache`).
#[derive(Default)]
struct ClaimMutationCache {
    order: VecDeque<ObjectKey>,
    entries: HashMap<ObjectKey, ResourceClaim>,
}

impl ClaimMutationCache {
    fn record(&mut self, claim: ResourceClaim) {
        let key = ObjectKey::namespaced(&claim.metadata.namespace, &claim.metadata.name);
        if !self.entries.contains_key(&key) {
            if self.order.len() >= MAX_MUTATION_CACHE_ENTRIES {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, claim);
    }

    fn get(&self, ns: &str, name: &str) -> Option<ResourceClaim> {
        let key = ObjectKey::namespaced(ns, name);
        self.entries.get(&key).cloned()
    }

    fn find_for_pod(&self, pod: &Pod, pod_claim_name: &str) -> Option<ResourceClaim> {
        self.entries
            .values()
            .find(|c| {
                is_for_pod(pod, c)
                    && c.metadata.deletion_timestamp.is_none()
                    && c.metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(POD_CLAIM_NAME_ANNOTATION))
                        .map(String::as_str)
                        == Some(pod_claim_name)
            })
            .cloned()
    }

    fn observe_informer(&mut self, claim: &ResourceClaim, deleted: bool) {
        let key = ObjectKey::namespaced(&claim.metadata.namespace, &claim.metadata.name);
        let should_remove = if deleted {
            true
        } else if let Some(cached) = self.entries.get(&key) {
            match (
                cached.metadata.resource_version.parse::<u64>(),
                claim.metadata.resource_version.parse::<u64>(),
            ) {
                (Ok(cached_rv), Ok(live_rv)) => live_rv >= cached_rv,
                _ => true,
            }
        } else {
            false
        };
        if should_remove {
            self.entries.remove(&key);
        }
    }
}

/// Returns `true` when `pod` is in a terminal phase (`Succeeded` or `Failed`).
#[must_use]
pub fn is_pod_terminal(pod: &Pod) -> bool {
    matches!(pod.status.phase.as_str(), "Succeeded" | "Failed")
}

/// Returns `true` when none of `pod`'s containers are running and never will
/// run (upstream `isPodDone`).
#[must_use]
pub fn is_pod_done(pod: &Pod) -> bool {
    is_pod_terminal(pod)
        || (pod.metadata.deletion_timestamp.is_some() && pod.spec.node_name.is_empty())
}

/// Returns `true` when `pod` still requires its claims to stay reserved
/// (upstream `podNeedsClaims`).
#[must_use]
pub fn pod_needs_claims(pod: &Pod, deleted: bool) -> bool {
    !deleted && !is_pod_done(pod)
}

/// Returns `(owner_name, owner_uid)` if `claim` has a Pod controller
/// `OwnerReference` (`apiVersion == "v1"`, `kind == "Pod"`, `controller == true`).
#[must_use]
pub fn owning_pod(claim: &ResourceClaim) -> Option<(&str, &str)> {
    claim.metadata.owner_references.iter().find_map(|owner| {
        if owner.controller == Some(true) && owner.api_version == "v1" && owner.kind == "Pod" {
            Some((owner.name.as_str(), owner.uid.as_str()))
        } else {
            None
        }
    })
}

/// Returns `true` when `claim` is in `pod`'s namespace and controlled by `pod`
/// (upstream `resourceclaim.IsForPod`).
#[must_use]
pub fn is_for_pod(pod: &Pod, claim: &ResourceClaim) -> bool {
    claim.metadata.namespace == pod.metadata.namespace
        && owning_pod(claim).is_some_and(|(_, uid)| !uid.is_empty() && uid == pod.metadata.uid)
}

/// Returns `true` when `claim.status.reservedFor` already includes `pod`.
#[must_use]
pub fn is_reserved_for_pod(pod: &Pod, claim: &ResourceClaim) -> bool {
    claim
        .status
        .reserved_for
        .iter()
        .any(|r| !pod.metadata.uid.is_empty() && r.uid == pod.metadata.uid)
}

fn delete_precondition_with_rv(claim: &ResourceClaim) -> DeleteOptions {
    DeleteOptions {
        preconditions: Some(Box::new(Preconditions {
            uid: Some(claim.metadata.uid.clone()),
            resource_version: Some(claim.metadata.resource_version.clone()),
        })),
        ..DeleteOptions::default()
    }
}

struct PendingPodClaim {
    claim_name: String,
    /// Present when this `sync_pod` call created the claim itself (so it can
    /// be cleaned up if a concurrent writer resolves or waives the slot first).
    created: Option<ResourceClaim>,
}

fn prune_superseded_slots(
    fresh: &Pod,
    initial_slots: &BTreeMap<String, Option<String>>,
    pending: &mut BTreeMap<String, PendingPodClaim>,
    superseded: &mut Vec<ResourceClaim>,
) {
    let fresh_slots: BTreeMap<&str, Option<&str>> = fresh
        .status
        .resource_claim_statuses
        .iter()
        .map(|st| (st.name.as_str(), st.resource_claim_name.as_deref()))
        .collect();
    // Every claim name the fresh Pod still references through ANY slot (or its
    // extended-resource claim): a claim created for a superseded slot may have
    // been reassigned to another slot and must never be deleted.
    let still_referenced =
        |claim: &ResourceClaim| pod_references_claim(fresh, &claim.metadata.name);
    // A Pod bound meanwhile keeps whatever claim its slot names: a pending
    // replacement of that claim (e.g. of a terminating one the bound Pod
    // still holds) is aborted, never published over the bound Pod's slot.
    let bound = !fresh.spec.node_name.is_empty();
    pending.retain(|slot, pend| {
        let Some(fresh_val) = fresh_slots.get(slot.as_str()) else {
            return true;
        };
        if matches!(fresh_val, Some("")) {
            return true;
        }
        if let Some(fresh_name) = *fresh_val {
            let same_stale_initial =
                initial_slots.get(slot).and_then(Option::as_deref) == Some(fresh_name);
            if same_stale_initial && !bound {
                return true;
            }
            if fresh_name != pend.claim_name {
                if let Some(created) = pend.created.take() {
                    if !still_referenced(&created) {
                        superseded.push(created);
                    }
                }
            }
            return false;
        }
        // Explicit waiver (`resourceClaimName: None`): preserve it.
        if let Some(created) = pend.created.take() {
            if !still_referenced(&created) {
                superseded.push(created);
            }
        }
        false
    });
    // A claim queued by an earlier conflict round may since have been
    // reassigned to a slot on this fresher Pod.
    superseded.retain(|c| !still_referenced(c));
}

/// `true` when `pod` references claim `name` through any
/// `status.resourceClaimStatuses` slot, any resolved `spec.resourceClaims`
/// slot, or its `status.extendedResourceClaimStatus`.
fn pod_references_claim(pod: &Pod, name: &str) -> bool {
    pod.status
        .resource_claim_statuses
        .iter()
        .any(|st| st.resource_claim_name.as_deref() == Some(name))
        || pod_referenced_claim_names(pod).iter().any(|n| n == name)
}

/// The `pod.spec.resourceClaims` slot a template-generated claim was created
/// for ([`POD_CLAIM_NAME_ANNOTATION`]).
fn generated_claim_slot(claim: &ResourceClaim) -> Option<&str> {
    claim
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(POD_CLAIM_NAME_ANNOTATION))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

/// What the **persisted** state of `pod` says about `claim`, a
/// template-generated claim controlled by `pod` and reserved for nobody.
///
/// Recoverable from server state alone (no in-memory retry record), so a
/// superseded claim whose DELETE was lost to a controller restart is still
/// found and cleaned up.
#[derive(Clone, Debug, Eq, PartialEq)]
enum GeneratedClaimUse {
    /// The claim is referenced (by any slot or the extended-resource
    /// status), its slot is still unpopulated (`sync_pod` may be about to
    /// publish it), or it is not an unreserved template claim of `pod` at
    /// all: never deleted.
    Keep,
    /// Its slot is persisted as waived (`resourceClaimName: null`).
    Waived,
    /// Its slot is persisted as resolved to the claim named here.
    ResolvedTo(String),
    /// Its slot was never published and never will be: the owner is
    /// terminating, and `sync_pod` publishes no slot of a terminating Pod (a
    /// publication built on the pre-deletion Pod version can only `409`).
    Unpublished,
}

fn generated_claim_use(pod: &Pod, claim: &ResourceClaim) -> GeneratedClaimUse {
    if !is_for_pod(pod, claim) || !claim.status.reserved_for.is_empty() {
        return GeneratedClaimUse::Keep;
    }
    let Some(slot) = generated_claim_slot(claim) else {
        return GeneratedClaimUse::Keep;
    };
    if !pod
        .spec
        .resource_claims
        .iter()
        .any(|pc| pc.name == slot && pc.resource_claim_template_name.is_some())
    {
        return GeneratedClaimUse::Keep;
    }
    if pod_references_claim(pod, &claim.metadata.name) {
        return GeneratedClaimUse::Keep;
    }
    let terminating = pod.metadata.deletion_timestamp.is_some();
    // No persisted entry for the slot yet: a claim created for it may still be
    // in flight to `pod.status.resourceClaimStatuses` — unless the owner is
    // terminating, whose slots are never published any more.
    let Some(st) = pod
        .status
        .resource_claim_statuses
        .iter()
        .find(|st| st.name == slot)
    else {
        return if terminating {
            GeneratedClaimUse::Unpublished
        } else {
            GeneratedClaimUse::Keep
        };
    };
    match st.resource_claim_name.as_deref() {
        None => GeneratedClaimUse::Waived,
        Some("") if terminating => GeneratedClaimUse::Unpublished,
        Some("") => GeneratedClaimUse::Keep,
        Some(other) => GeneratedClaimUse::ResolvedTo(other.to_owned()),
    }
}

/// Bounded `409 Conflict` re-validation rounds for one superseded-claim DELETE.
const SUPERSEDED_DELETE_CONFLICT_RETRIES: usize = 4;

/// Result of [`ResourceClaimController::delete_held`].
enum HeldDelete {
    /// Done: deleted or gone.
    Settled,
    /// The claim moved since it was judged (`409`): judge it again.
    Conflict(Box<ResourceClaim>),
    /// Transient failure, or a slot of the live owner still names the
    /// terminating claim (re-resolved by `sync_pod`): retry later from this
    /// snapshot.
    Retry(Box<ResourceClaim>),
}

/// Returns `true` when the claim `fresh` (re-read after a DELETE conflict on
/// the superseded snapshot `stale`) is still the same unused generated claim
/// of the same Pod, so retrying the DELETE at its newer RV is safe.
fn superseded_claim_still_unused(stale: &ResourceClaim, fresh: &ResourceClaim) -> bool {
    fresh.metadata.uid == stale.metadata.uid
        && fresh.metadata.namespace == stale.metadata.namespace
        && owning_pod(stale).is_some_and(|(_, stale_uid)| {
            owning_pod(fresh).is_some_and(|(_, uid)| !uid.is_empty() && uid == stale_uid)
        })
        && fresh.status.reserved_for.is_empty()
}

/// Returns `true` when `meta.finalizers` contains `finalizer`.
fn has_finalizer(meta: &ObjectMeta, finalizer: &str) -> bool {
    meta.finalizers.iter().any(|f| f == finalizer)
}

/// Resolution result for one `PodResourceClaim` slot (mirrors upstream
/// `resourceclaim.Name`).
enum ResolvedPodClaim<'a> {
    /// Direct claim name (`must_check_owner = false`) or template-generated
    /// claim name from `pod.status.resourceClaimStatuses` (`must_check_owner = true`).
    Named {
        name: &'a str,
        must_check_owner: bool,
    },
    /// Template-backed claim has no status entry yet (needs creation).
    NotCreated,
    /// Status entry exists with `resourceClaimName == None` (no claim needed).
    NotNeeded,
    /// Neither `resourceClaimName` nor `resourceClaimTemplateName` is set.
    Unsupported,
}

fn resolve_pod_claim<'a>(pod: &'a Pod, pod_claim: &'a PodResourceClaim) -> ResolvedPodClaim<'a> {
    if let Some(name) = pod_claim.resource_claim_name.as_deref() {
        return ResolvedPodClaim::Named {
            name,
            must_check_owner: false,
        };
    }
    if pod_claim.resource_claim_template_name.is_some() {
        for status in &pod.status.resource_claim_statuses {
            if status.name == pod_claim.name {
                return match status.resource_claim_name.as_deref() {
                    Some(name) if !name.is_empty() => ResolvedPodClaim::Named {
                        name,
                        must_check_owner: true,
                    },
                    Some(_) => ResolvedPodClaim::NotCreated,
                    None => ResolvedPodClaim::NotNeeded,
                };
            }
        }
        return ResolvedPodClaim::NotCreated;
    }
    ResolvedPodClaim::Unsupported
}

/// Collects every `ResourceClaim` name referenced by `pod` (direct claims,
/// template-generated claims in `status.resourceClaimStatuses`, and any
/// `status.extendedResourceClaimStatus` claim).
fn pod_referenced_claim_names(pod: &Pod) -> Vec<String> {
    let mut out = Vec::new();
    for pod_claim in &pod.spec.resource_claims {
        if let ResolvedPodClaim::Named { name, .. } = resolve_pod_claim(pod, pod_claim) {
            if !name.is_empty() && !out.iter().any(|existing| existing == name) {
                out.push(name.to_owned());
            }
        }
    }
    if let Some(ext) = pod.status.extended_resource_claim_status.as_deref() {
        if !ext.resource_claim_name.is_empty()
            && !out
                .iter()
                .any(|existing| existing == &ext.resource_claim_name)
        {
            out.push(ext.resource_claim_name.clone());
        }
    }
    out
}

/// Upstream `resourceclaim.PodClaims` as `(claim name, must_check_owner)`:
/// direct claims (`false`), template-generated claims from
/// `status.resourceClaimStatuses` (`true`), and the
/// `status.extendedResourceClaimStatus` claim (`true`); deduplicated.
#[must_use]
pub fn pod_claim_refs(pod: &Pod) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut push = |name: &str, owner: bool| {
        if !name.is_empty() && !out.iter().any(|(n, _)| n == name) {
            out.push((name.to_owned(), owner));
        }
    };
    for pod_claim in &pod.spec.resource_claims {
        if let ResolvedPodClaim::Named {
            name,
            must_check_owner,
        } = resolve_pod_claim(pod, pod_claim)
        {
            push(name, must_check_owner);
        }
    }
    if let Some(ext) = pod.status.extended_resource_claim_status.as_deref() {
        push(&ext.resource_claim_name, true);
    }
    out
}

fn truncate_char_boundary(s: &str, max_bytes: usize) -> &str {
    let mut cut = s.len().min(max_bytes);
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or("")
}

/// Builds the upstream `<pod>-<claim>-` `generateName` prefix, proportionally
/// truncating both segments when the combined base exceeds
/// [`MAX_GENERATE_NAME_BASE_LEN`] (`57`).
#[must_use]
pub fn build_generate_name(pod_name: &str, pod_claim_name: &str) -> String {
    let total = pod_name
        .len()
        .saturating_add(1)
        .saturating_add(pod_claim_name.len())
        .saturating_add(1);
    if total <= MAX_GENERATE_NAME_BASE_LEN {
        return format!("{pod_name}-{pod_claim_name}-");
    }
    let pod_len = pod_name.len().saturating_mul(MAX_GENERATE_NAME_BASE_LEN) / total;
    let claim_len = pod_claim_name
        .len()
        .saturating_mul(MAX_GENERATE_NAME_BASE_LEN)
        / total;
    let p = truncate_char_boundary(pod_name, pod_len);
    let c = truncate_char_boundary(pod_claim_name, claim_len);
    format!("{p}-{c}-")
}

/// Returns `true` when `pod` needs [`ResourceClaimController::sync_pod`] work
/// (missing template claim, missing status mapping, or unreserved allocated
/// claim on a scheduled pod).
fn pod_needs_work(pod: &Pod, claim_lister: &Lister<ResourceClaimObj>) -> bool {
    if pod.metadata.deletion_timestamp.is_some() || is_pod_terminal(pod) {
        return false;
    }
    let ns = &pod.metadata.namespace;
    for pod_claim in &pod.spec.resource_claims {
        match resolve_pod_claim(pod, pod_claim) {
            ResolvedPodClaim::NotCreated | ResolvedPodClaim::Unsupported => return true,
            ResolvedPodClaim::NotNeeded => continue,
            ResolvedPodClaim::Named {
                name,
                must_check_owner,
            } => {
                if name.is_empty() {
                    return pod_claim.resource_claim_template_name.is_some();
                }
                let Some(claim) = claim_lister.get(ns, name) else {
                    if pod_claim.resource_claim_template_name.is_some() {
                        return true;
                    }
                    continue;
                };
                // A terminating claim can never be scheduled: the template
                // slot of an **unbound** Pod naming it is replaced with a
                // usable claim. A bound Pod keeps it (its protection keeps it
                // available to that Pod) — never redirected to an
                // unallocated replacement.
                if claim.metadata.deletion_timestamp.is_some()
                    && pod.spec.node_name.is_empty()
                    && pod_claim.resource_claim_template_name.is_some()
                {
                    return true;
                }
                if must_check_owner && !is_for_pod(pod, &claim) {
                    if pod_claim.resource_claim_template_name.is_some() {
                        return true;
                    }
                    continue;
                }
                if !pod.spec.node_name.is_empty()
                    && claim.status.allocation.is_some()
                    && !is_reserved_for_pod(pod, &claim)
                    && claim.status.reserved_for.len() < MAX_RESERVED_FOR
                {
                    return true;
                }
            }
        }
    }
    false
}

/// DRA `ResourceClaim` lifecycle controller.
pub struct ResourceClaimController<C, S> {
    ctx: ControllerContext<C, S>,
    pod_lister: Lister<PodObj>,
    claim_lister: Lister<ResourceClaimObj>,
    template_lister: Lister<ResourceClaimTemplateObj>,
    deleted_pods: Arc<Mutex<DeletedUidCache>>,
    mutation_cache: Arc<Mutex<ClaimMutationCache>>,
    /// Superseded generated claims whose DELETE has not yet been confirmed by a
    /// `200`/`404`, keyed by `(namespace, claim name)`. The owning Pod's key is
    /// requeued until every entry settles (never silently discarded).
    pending_superseded: Arc<Mutex<BTreeMap<(String, String), ResourceClaim>>>,
}

impl<C, S> core::fmt::Debug for ResourceClaimController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResourceClaimController")
            .finish_non_exhaustive()
    }
}

impl<C, S> ResourceClaimController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates a new [`ResourceClaimController`] backed by shared informers.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, inf: &ResourceClaimInformers) -> Self {
        Self {
            ctx,
            pod_lister: inf.pods.lister(),
            claim_lister: inf.claims.lister(),
            template_lister: inf.templates.lister(),
            deleted_pods: Arc::new(Mutex::new(DeletedUidCache::default())),
            mutation_cache: Arc::new(Mutex::new(ClaimMutationCache::default())),
            pending_superseded: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Builds the informer-wired [`Controller`] watching Pods, ResourceClaims,
    /// and ResourceClaimTemplates.
    #[allow(clippy::too_many_lines)]
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &ResourceClaimInformers,
    ) -> Result<Arc<Controller<ResourceClaimKey, Self>>, ControllerError> {
        let pod_lister = self.pod_lister.clone();
        let claim_lister = self.claim_lister.clone();
        let deleted_pods = Arc::clone(&self.deleted_pods);
        let mutation_cache = Arc::clone(&self.mutation_cache);

        let ctrl = Arc::new(Controller::new(self, config)?);

        // 1. Pod watch -> enqueue affected ResourceClaims on delete/terminal,
        //    and enqueue Pod when claims need creation or reservation.
        {
            let claims = claim_lister;
            let deleted = deleted_pods;
            ctrl.watch_informer_many(&inf.pods, move |ev: &InformerEvent<PodObj>| {
                let mut keys = Vec::new();
                let is_deleted = matches!(ev, InformerEvent::Deleted(_));
                let pod = ev.object();
                let ns = &pod.metadata.namespace;
                let owned_claims: Vec<String> =
                    if !pod_needs_claims(pod, is_deleted) && !pod.metadata.uid.is_empty() {
                        claims
                            .list_namespace(ns)
                            .into_iter()
                            .filter(|c| is_for_pod(pod, c))
                            .map(|c| c.metadata.name.clone())
                            .collect()
                    } else {
                        Vec::new()
                    };
                let has_claims = !pod.spec.resource_claims.is_empty()
                    || pod.status.extended_resource_claim_status.is_some()
                    || !owned_claims.is_empty();
                if !has_claims {
                    return keys;
                }
                if is_deleted {
                    deleted
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(pod.metadata.uid.clone());
                }
                if !pod_needs_claims(pod, is_deleted) {
                    for claim_name in pod_referenced_claim_names(pod) {
                        keys.push(ResourceClaimKey::Claim(ObjectKey::namespaced(
                            ns,
                            &claim_name,
                        )));
                    }
                    for claim_name in owned_claims {
                        let key = ResourceClaimKey::Claim(ObjectKey::namespaced(ns, &claim_name));
                        if !keys.contains(&key) {
                            keys.push(key);
                        }
                    }
                } else if !pod.metadata.uid.is_empty() {
                    // A live Pod whose slot resolution changed (a slot waived,
                    // resolved to another claim, or — on a terminating Pod —
                    // never to be published) leaves an owned generated claim
                    // superseded: its reconciliation may have run (and kept
                    // it) while the Pod still referenced it, and no claim event
                    // follows, so the Pod event queues it.
                    for c in claims.list_namespace(ns) {
                        if generated_claim_use(pod, &c) != GeneratedClaimUse::Keep {
                            let key = ResourceClaimKey::Claim(ObjectKey::namespaced(
                                ns,
                                &c.metadata.name,
                            ));
                            if !keys.contains(&key) {
                                keys.push(key);
                            }
                        }
                    }
                }
                if !is_deleted && pod_needs_work(pod, &claims) {
                    keys.push(ResourceClaimKey::Pod(ObjectKey::namespaced(
                        ns,
                        &pod.metadata.name,
                    )));
                }
                keys
            });
        }

        // 2. ResourceClaim watch -> enqueue claim (except on delete) and any
        //    Pod in the same namespace referencing or owning this claim.
        {
            let pods = pod_lister.clone();
            let mutations = mutation_cache;
            ctrl.watch_informer_many(&inf.claims, move |ev: &InformerEvent<ResourceClaimObj>| {
                let mut keys = Vec::new();
                let is_deleted = matches!(ev, InformerEvent::Deleted(_));
                let claim = ev.object();
                mutations
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .observe_informer(claim, is_deleted);
                let ns = &claim.metadata.namespace;
                let cname = &claim.metadata.name;
                if !is_deleted {
                    keys.push(ResourceClaimKey::Claim(ObjectKey::namespaced(ns, cname)));
                }
                let owner_uid = owning_pod(claim).map(|(_, uid)| uid);
                for pod in pods.list_namespace(ns) {
                    let references_claim =
                        pod_referenced_claim_names(&pod).iter().any(|n| n == cname)
                            || owner_uid.is_some_and(|uid| pod.metadata.uid == uid);
                    if references_claim && pod.metadata.deletion_timestamp.is_none() {
                        keys.push(ResourceClaimKey::Pod(ObjectKey::namespaced(
                            ns,
                            &pod.metadata.name,
                        )));
                    }
                }
                keys
            });
        }

        // 3. ResourceClaimTemplate watch -> enqueue every Pod in the same
        //    namespace referencing that template (handles Pod created before
        //    its ResourceClaimTemplate).
        {
            let pods = pod_lister;
            ctrl.watch_informer_many(
                &inf.templates,
                move |ev: &InformerEvent<ResourceClaimTemplateObj>| {
                    if matches!(ev, InformerEvent::Deleted(_)) {
                        return Vec::new();
                    }
                    let tpl = ev.object();
                    let ns = &tpl.metadata.namespace;
                    let tname = &tpl.metadata.name;
                    pods.list_namespace(ns)
                        .into_iter()
                        .filter(|p| {
                            p.metadata.deletion_timestamp.is_none()
                                && p.spec.resource_claims.iter().any(|rc| {
                                    rc.resource_claim_template_name.as_deref() == Some(tname)
                                })
                        })
                        .map(|p| ResourceClaimKey::Pod(ObjectKey::namespaced(ns, &p.metadata.name)))
                        .collect::<Vec<_>>()
                },
            );
        }

        Ok(ctrl)
    }

    /// Checks whether `ns/claim_name` exists and passes ownership verification
    /// (mutation cache -> informer cache -> live API GET fallback, matching
    /// upstream `claimExists`).
    ///
    /// For an **unbound** Pod a **terminating** claim does not count: the
    /// scheduler rejects every claim with a `deletionTimestamp`, so a
    /// template slot naming one (e.g. a claim a writer assigned to the slot
    /// while its superseded-claim DELETE was in flight) is re-resolved to a
    /// usable claim instead of leaving the Pod unschedulable for good. A
    /// **bound** Pod (`spec.nodeName` set) keeps its terminating claim: it
    /// was allocated and reserved for that Pod and its protection keeps it
    /// available, so the slot is never redirected to an unallocated
    /// replacement.
    async fn claim_exists_for_pod(
        &self,
        pod: &Pod,
        claim_name: &str,
        must_check_owner: bool,
    ) -> Result<bool, ControllerError> {
        let ns = &pod.metadata.namespace;
        let cached = self
            .mutation_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ns, claim_name);
        let claim = if let Some(c) = cached {
            Some(c)
        } else if let Some(c) = self.claim_lister.get(ns, claim_name) {
            Some(c.0.clone())
        } else {
            match self
                .ctx
                .client
                .get_typed::<ResourceClaimObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(ns),
                    claim_name,
                    &GetOptions::default(),
                )
                .await
            {
                Ok(c) => Some(c.into_inner()),
                Err(e) if e.is_not_found() => None,
                Err(e) => return Err(client_err(e)),
            }
        };
        let Some(claim) = claim else {
            return Ok(false);
        };
        if claim.metadata.deletion_timestamp.is_some() && pod.spec.node_name.is_empty() {
            return Ok(false);
        }
        Ok(!must_check_owner || is_for_pod(pod, &claim))
    }

    /// Finds an already-created (possibly orphaned) generated `ResourceClaim`
    /// for `(pod, pod_claim_name)` in the mutation cache or informer cache.
    fn find_pod_resource_claim(&self, pod: &Pod, pod_claim_name: &str) -> Option<ResourceClaim> {
        if let Some(c) = self
            .mutation_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .find_for_pod(pod, pod_claim_name)
        {
            return Some(c);
        }
        // A terminating claim (e.g. one a superseded-claim cleanup is
        // deleting) is never assigned to a slot.
        self.claim_lister
            .list_namespace(&pod.metadata.namespace)
            .into_iter()
            .find(|c| {
                is_for_pod(pod, c)
                    && c.metadata.deletion_timestamp.is_none()
                    && c.metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(POD_CLAIM_NAME_ANNOTATION))
                        .map(String::as_str)
                        == Some(pod_claim_name)
            })
            .map(|c| c.0.clone())
    }

    /// Ensures a single `PodResourceClaim` slot has its generated claim created
    /// (when template-backed), recording `(slot_name -> pending claim)` in
    /// `new_pod_claims`.
    async fn handle_pod_claim(
        &self,
        pod: &Pod,
        pod_claim: &PodResourceClaim,
        new_pod_claims: &mut BTreeMap<String, PendingPodClaim>,
    ) -> Result<(), ControllerError> {
        match resolve_pod_claim(pod, pod_claim) {
            ResolvedPodClaim::NotNeeded => return Ok(()),
            ResolvedPodClaim::Unsupported => {
                return Err(ControllerError::reconcile(format!(
                    "pod {}/{} spec.resourceClaim {:?}: neither resourceClaimName nor resourceClaimTemplateName is set",
                    pod.metadata.namespace, pod.metadata.name, pod_claim.name
                )));
            }
            ResolvedPodClaim::Named {
                name,
                must_check_owner,
            } if !name.is_empty() => {
                if self
                    .claim_exists_for_pod(pod, name, must_check_owner)
                    .await?
                {
                    return Ok(());
                }
            }
            ResolvedPodClaim::Named { .. } | ResolvedPodClaim::NotCreated => {}
        }

        let Some(template_name) = pod_claim.resource_claim_template_name.as_deref() else {
            return Ok(());
        };

        let (claim_name, created_here) =
            if let Some(existing) = self.find_pod_resource_claim(pod, &pod_claim.name) {
                (existing.metadata.name, None)
            } else {
                let Some(template) = self
                    .template_lister
                    .get(&pod.metadata.namespace, template_name)
                else {
                    let msg = format!(
                        "ResourceClaimTemplate {}/{template_name} not found",
                        pod.metadata.namespace
                    );
                    self.ctx.emit_event(
                        EVENT_COMPONENT,
                        object_ref(pod),
                        "Warning",
                        "FailedResourceClaimCreation",
                        format!("PodResourceClaim {}: {msg}", pod_claim.name),
                    );
                    return Err(ControllerError::reconcile(msg));
                };

                let mut annotations = template
                    .spec
                    .metadata
                    .annotations
                    .clone()
                    .unwrap_or_default();
                annotations.insert(POD_CLAIM_NAME_ANNOTATION.to_owned(), pod_claim.name.clone());
                let claim = ResourceClaim {
                    type_meta: ResourceClaim::type_meta(),
                    metadata: ObjectMeta {
                        namespace: pod.metadata.namespace.clone(),
                        generate_name: build_generate_name(&pod.metadata.name, &pod_claim.name),
                        labels: template.spec.metadata.labels.clone(),
                        annotations: Some(annotations),
                        owner_references: vec![OwnerReference {
                            api_version: "v1".to_owned(),
                            kind: "Pod".to_owned(),
                            name: pod.metadata.name.clone(),
                            uid: pod.metadata.uid.clone(),
                            controller: Some(true),
                            block_owner_deletion: None,
                        }],
                        ..ObjectMeta::default()
                    },
                    spec: template.spec.spec.clone(),
                    ..ResourceClaim::default()
                };

                let created = match self
                    .ctx
                    .sink
                    .create_typed(
                        &self.ctx.request,
                        &Kube::new(claim),
                        &CreateOptions::default(),
                    )
                    .await
                {
                    Ok(c) => c.into_inner(),
                    Err(e) => {
                        self.ctx.emit_event(
                            EVENT_COMPONENT,
                            object_ref(pod),
                            "Warning",
                            "FailedResourceClaimCreation",
                            format!("PodResourceClaim {}: {e}", pod_claim.name),
                        );
                        return Err(e);
                    }
                };
                self.mutation_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record(created.clone());
                (created.metadata.name.clone(), Some(created))
            };

        new_pod_claims.insert(
            pod_claim.name.clone(),
            PendingPodClaim {
                claim_name,
                created: created_here,
            },
        );
        Ok(())
    }

    async fn cleanup_superseded_claims(&self, claims: Vec<ResourceClaim>) {
        for claim in claims {
            self.mutation_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .observe_informer(&claim, true);
            let key = (
                claim.metadata.namespace.clone(),
                claim.metadata.name.clone(),
            );
            let unsettled = self.delete_superseded_claim(claim).await;
            let mut pending = self
                .pending_superseded
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match unsettled {
                Some(c) => {
                    pending.insert(key, c);
                }
                None => {
                    pending.remove(&key);
                }
            }
        }
    }

    /// Whether the owning Pod, read **live** from the API server (the
    /// informer may still hold an older Pod), references `claim` through any
    /// slot: `Some(true)` referenced, `Some(false)` not referenced (or the
    /// owner is gone / replaced, or done — [`is_pod_done`]: a `Succeeded` /
    /// `Failed` Pod retained in the API never runs again and `sync_pod`
    /// never moves its slots, so it holds no claim), `None` the read failed.
    async fn superseded_claim_referenced_live(&self, claim: &ResourceClaim) -> Option<bool> {
        let Some((pod_name, pod_uid)) = owning_pod(claim) else {
            return Some(false);
        };
        match self
            .ctx
            .client
            .get_typed::<PodObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(&claim.metadata.namespace),
                pod_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(pod) => Some(
                pod.metadata.uid == pod_uid
                    && !is_pod_done(&pod)
                    && pod_references_claim(&pod, &claim.metadata.name),
            ),
            Err(e) if e.is_not_found() => Some(false),
            Err(_) => None,
        }
    }

    /// Deletes one superseded generated claim ([`Self::delete_held`]).
    /// Returns `None` once settled (deleted, `404`, replaced, kept — not
    /// terminating — because a slot of the live owner references it, or no
    /// longer an unused claim of the same Pod) and `Some(latest snapshot)`
    /// when the cleanup must be retried (transient error, exhausted
    /// conflicts, or a terminating claim a slot still names until that slot
    /// is re-resolved).
    async fn delete_superseded_claim(&self, mut claim: ResourceClaim) -> Option<ResourceClaim> {
        for _ in 0..SUPERSEDED_DELETE_CONFLICT_RETRIES {
            // Revalidated against the live Pod before every DELETE (also a
            // deferred retry): a claim a fresher Pod assigned to another slot
            // is still in use, whatever the informer shows. A claim already
            // terminating under the cleanup finalizer is re-verified by
            // `delete_held` itself.
            if claim.metadata.deletion_timestamp.is_none() {
                match self.superseded_claim_referenced_live(&claim).await {
                    Some(true) => {
                        return self.release_hold(claim).await.err().map(|c| *c);
                    }
                    Some(false) => {}
                    None => return Some(claim),
                }
            }
            match self.delete_held(claim).await {
                HeldDelete::Settled => return None,
                HeldDelete::Retry(c) => return Some(*c),
                HeldDelete::Conflict(stale) => match self.reread_claim(&stale).await {
                    Ok(Some(fresh)) if superseded_claim_still_unused(&stale, &fresh) => {
                        claim = fresh;
                    }
                    Ok(Some(fresh)) => return self.release_hold(fresh).await.err().map(|c| *c),
                    Ok(None) => return None,
                    Err(()) => return Some(*stale),
                },
            }
        }
        Some(claim)
    }

    /// Live `GET` of `claim` (`Ok(None)`: gone or replaced by another UID).
    async fn reread_claim(&self, claim: &ResourceClaim) -> Result<Option<ResourceClaim>, ()> {
        match self
            .ctx
            .client
            .get_typed::<ResourceClaimObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(&claim.metadata.namespace),
                &claim.metadata.name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(fresh) => {
                let fresh = fresh.into_inner();
                Ok((fresh.metadata.uid == claim.metadata.uid).then_some(fresh))
            }
            Err(e) if e.is_not_found() => Ok(None),
            Err(_) => Err(()),
        }
    }

    /// Deletes the generated claim `claim` (judged superseded / orphaned on
    /// a live-Pod read) **without ever losing a claim a slot names**:
    ///
    /// 1. [`SUPERSEDED_CLEANUP_FINALIZER`] is added (conditional on the
    ///    judged `resourceVersion`);
    /// 2. the DELETE (UID + `resourceVersion` preconditions) only makes the
    ///    claim terminating — and a terminating claim is never assigned to a
    ///    slot by `sync_pod`;
    /// 3. the live owner Pod is read **again**: if a writer assigned the
    ///    claim to any slot meanwhile (e.g. after the first Pod read; its Pod
    ///    status write did not change the claim's version, so the DELETE
    ///    succeeded), the finalizer stays only until `sync_pod` replaced that
    ///    slot with a fresh, usable claim (a terminating claim is never
    ///    accepted for an unbound Pod's slot, see
    ///    [`Self::claim_exists_for_pod`]) or the owner is done — the claim
    ///    never disappears under a slot; otherwise the finalizer is removed
    ///    and the claim goes.
    async fn delete_held(&self, claim: ResourceClaim) -> HeldDelete {
        let claim = if claim.metadata.deletion_timestamp.is_some() {
            claim
        } else {
            let held = if has_finalizer(&claim.metadata, SUPERSEDED_CLEANUP_FINALIZER) {
                claim
            } else {
                let mut upd = claim.clone();
                upd.metadata
                    .finalizers
                    .push(SUPERSEDED_CLEANUP_FINALIZER.to_owned());
                match self
                    .ctx
                    .sink
                    .update_typed(
                        &self.ctx.request,
                        &Kube::new(upd),
                        &UpdateOptions::default(),
                    )
                    .await
                {
                    Ok(c) => c.into_inner(),
                    Err(e) if is_not_found(&e) => return HeldDelete::Settled,
                    Err(e) if is_conflict(&e) => return HeldDelete::Conflict(Box::new(claim)),
                    Err(_) => return HeldDelete::Retry(Box::new(claim)),
                }
            };
            let opts = delete_precondition_with_rv(&held);
            match self
                .ctx
                .sink
                .delete_typed::<ResourceClaimObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(&held.metadata.namespace),
                    &held.metadata.name,
                    &opts,
                )
                .await
            {
                Ok(_) => {}
                Err(e) if is_not_found(&e) => return HeldDelete::Settled,
                Err(e) if is_conflict(&e) => return HeldDelete::Conflict(Box::new(held)),
                Err(_) => return HeldDelete::Retry(Box::new(held)),
            }
            match self.reread_claim(&held).await {
                Ok(Some(terminating)) => terminating,
                Ok(None) => return HeldDelete::Settled,
                Err(()) => return HeldDelete::Retry(Box::new(held)),
            }
        };
        self.finish_held(claim).await
    }

    /// Step 3 of [`Self::delete_held`] for the terminating, held `claim`:
    /// releases the finalizer — finishing the deletion — once the live owner
    /// no longer references it or is done ([`is_pod_done`]: a terminal Pod
    /// retained in the API would otherwise keep the claim terminating
    /// forever, as `sync_pod` skips it) (bounded `409` re-reads). While a
    /// slot of a live, not-done owner still names it, the deletion is
    /// retried: for an unbound owner the terminating claim is unusable, so
    /// `sync_pod` (queued by the claim's own update to terminating) replaces
    /// that slot with a fresh claim, after which the hold goes; a bound owner
    /// keeps it until it is done.
    async fn finish_held(&self, mut claim: ResourceClaim) -> HeldDelete {
        for _ in 0..SUPERSEDED_DELETE_CONFLICT_RETRIES {
            if !has_finalizer(&claim.metadata, SUPERSEDED_CLEANUP_FINALIZER) {
                return HeldDelete::Settled;
            }
            match self.superseded_claim_referenced_live(&claim).await {
                // A slot of the live owner still names it: kept (never lost
                // under the slot) until that slot is re-resolved.
                Some(true) | None => return HeldDelete::Retry(Box::new(claim)),
                Some(false) => {}
            }
            match self.release_hold(claim).await {
                Ok(()) => return HeldDelete::Settled,
                Err(c) => match self.reread_claim(&c).await {
                    Ok(Some(fresh)) => claim = fresh,
                    Ok(None) => return HeldDelete::Settled,
                    Err(()) => return HeldDelete::Retry(c),
                },
            }
        }
        HeldDelete::Retry(Box::new(claim))
    }

    /// Removes [`SUPERSEDED_CLEANUP_FINALIZER`] from `claim` (conditional on
    /// its `resourceVersion`). `Err(claim)`: not removed (conflict or
    /// transient failure) — retry from a fresh read.
    async fn release_hold(&self, claim: ResourceClaim) -> Result<(), Box<ResourceClaim>> {
        if !has_finalizer(&claim.metadata, SUPERSEDED_CLEANUP_FINALIZER) {
            return Ok(());
        }
        let mut upd = claim.clone();
        upd.metadata
            .finalizers
            .retain(|f| f != SUPERSEDED_CLEANUP_FINALIZER);
        match self
            .ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(upd),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(_) => Err(Box::new(claim)),
        }
    }

    /// Retries every pending superseded-claim DELETE owned by Pod `ns/pod_name`.
    /// Returns `true` once none remain.
    async fn retry_pending_superseded(&self, ns: &str, pod_name: &str) -> bool {
        let claims: Vec<ResourceClaim> = {
            let mut pending = self
                .pending_superseded
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let keys: Vec<(String, String)> = pending
                .iter()
                .filter(|((cns, _), c)| {
                    cns == ns && owning_pod(c).is_some_and(|(owner, _)| owner == pod_name)
                })
                .map(|(k, _)| k.clone())
                .collect();
            keys.iter().filter_map(|k| pending.remove(k)).collect()
        };
        if claims.is_empty() {
            return true;
        }
        self.cleanup_superseded_claims(claims).await;
        !self
            .pending_superseded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|((cns, _), c)| {
                cns == ns && owning_pod(c).is_some_and(|(owner, _)| owner == pod_name)
            })
    }

    /// Merges `new_pod_claims` into `pod.status.resourceClaimStatuses` and
    /// persists via `/status`, retrying on optimistic-concurrency conflicts.
    ///
    /// On a `409 Conflict`, re-inspects the fresh Pod and preserves any slot
    /// that another writer has since resolved or explicitly waived
    /// (`resourceClaimName: None`), cleaning up any newly created claims that
    /// were superseded.
    async fn update_pod_claim_statuses(
        &self,
        initial_pod: &Pod,
        mut pending: BTreeMap<String, PendingPodClaim>,
    ) -> Result<Pod, ControllerError> {
        let initial_slots: BTreeMap<String, Option<String>> = initial_pod
            .status
            .resource_claim_statuses
            .iter()
            .map(|st| (st.name.clone(), st.resource_claim_name.clone()))
            .collect();
        let mut superseded: Vec<ResourceClaim> = Vec::new();
        let mut current = initial_pod.clone();

        for attempt in 0..POD_STATUS_CONFLICT_RETRIES {
            if pending.is_empty() {
                self.cleanup_superseded_claims(superseded).await;
                return Ok(current);
            }
            let mut merged: BTreeMap<String, Option<String>> = BTreeMap::new();
            for st in &current.status.resource_claim_statuses {
                merged.insert(st.name.clone(), st.resource_claim_name.clone());
            }
            for (slot, pend) in &pending {
                merged.insert(slot.clone(), Some(pend.claim_name.clone()));
            }
            let statuses: Vec<PodResourceClaimStatus> = merged
                .into_iter()
                .map(|(name, resource_claim_name)| PodResourceClaimStatus {
                    name,
                    resource_claim_name,
                })
                .collect();
            if current.status.resource_claim_statuses == statuses {
                self.cleanup_superseded_claims(superseded).await;
                return Ok(current);
            }
            current.status.resource_claim_statuses = statuses;
            match self
                .ctx
                .sink
                .update_status(
                    &self.ctx.request,
                    &Kube::new(current.clone()),
                    &UpdateOptions::default(),
                )
                .await
            {
                Ok(updated) => {
                    self.cleanup_superseded_claims(superseded).await;
                    return Ok(updated.into_inner());
                }
                Err(e) if is_not_found(&e) => {
                    superseded.extend(pending.into_values().filter_map(|p| p.created));
                    self.cleanup_superseded_claims(superseded).await;
                    return Ok(current);
                }
                Err(e) if is_conflict(&e) && attempt + 1 < POD_STATUS_CONFLICT_RETRIES => {
                    match self
                        .ctx
                        .client
                        .get_typed::<PodObj>(
                            &self.ctx.request,
                            NamespaceScope::namespaced(&initial_pod.metadata.namespace),
                            &initial_pod.metadata.name,
                            &GetOptions::default(),
                        )
                        .await
                    {
                        Ok(fresh) => {
                            if fresh.metadata.uid != initial_pod.metadata.uid {
                                superseded.extend(pending.into_values().filter_map(|p| p.created));
                                self.cleanup_superseded_claims(superseded).await;
                                return Ok(fresh.into_inner());
                            }
                            if fresh.metadata.deletion_timestamp.is_some() {
                                // The same Pod is terminating: no slot is
                                // published any more, but a claim this pass
                                // created may already be referenced by
                                // another slot of the fresh Pod — it is still
                                // in use and is never deleted.
                                superseded.extend(pending.into_values().filter_map(|p| p.created));
                                superseded
                                    .retain(|c| !pod_references_claim(&fresh, &c.metadata.name));
                                self.cleanup_superseded_claims(superseded).await;
                                return Ok(fresh.into_inner());
                            }
                            prune_superseded_slots(
                                &fresh,
                                &initial_slots,
                                &mut pending,
                                &mut superseded,
                            );
                            current = fresh.into_inner();
                            if pending.is_empty() {
                                self.cleanup_superseded_claims(superseded).await;
                                return Ok(current);
                            }
                        }
                        Err(ge) if ge.is_not_found() => {
                            superseded.extend(pending.into_values().filter_map(|p| p.created));
                            self.cleanup_superseded_claims(superseded).await;
                            return Ok(current);
                        }
                        Err(ge) => return Err(client_err(ge)),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(ControllerError::reconcile(format!(
            "conflict retries exhausted updating pod {}/{} resourceClaimStatuses",
            initial_pod.metadata.namespace, initial_pod.metadata.name
        )))
    }

    async fn sync_pod(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(pod_arc) = self.pod_lister.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        let mut pod = pod_arc.0.clone();
        if pod.metadata.deletion_timestamp.is_some() || is_pod_terminal(&pod) {
            return Ok(ReconcileAction::Done);
        }

        let mut new_pod_claims = BTreeMap::new();
        for pod_claim in &pod.spec.resource_claims {
            self.handle_pod_claim(&pod, pod_claim, &mut new_pod_claims)
                .await?;
        }
        if !new_pod_claims.is_empty() {
            pod = self.update_pod_claim_statuses(&pod, new_pod_claims).await?;
        }

        if pod.spec.node_name.is_empty() {
            return Ok(ReconcileAction::Done);
        }

        // Scheduled pod: reserve any already-allocated claims that do not yet
        // list this pod in `status.reservedFor` (upstream `controller.go:941-984`).
        for pod_claim in &pod.spec.resource_claims {
            let ResolvedPodClaim::Named {
                name: claim_name,
                must_check_owner,
            } = resolve_pod_claim(&pod, pod_claim)
            else {
                continue;
            };
            if claim_name.is_empty() {
                continue;
            }
            let Some(claim_arc) = self.claim_lister.get(ns, claim_name) else {
                continue;
            };
            if must_check_owner && !is_for_pod(&pod, &claim_arc) {
                return Err(ControllerError::reconcile(format!(
                    "ResourceClaim {ns}/{claim_name} is not owned by Pod {ns}/{name}"
                )));
            }
            if claim_arc.status.allocation.is_some()
                && !is_reserved_for_pod(&pod, &claim_arc)
                && claim_arc.status.reserved_for.len() < MAX_RESERVED_FOR
            {
                let mut updated = claim_arc.0.clone();
                updated
                    .status
                    .reserved_for
                    .push(ResourceClaimConsumerReference {
                        api_group: String::new(),
                        resource: "pods".to_owned(),
                        name: pod.metadata.name.clone(),
                        uid: pod.metadata.uid.clone(),
                    });
                match self
                    .ctx
                    .sink
                    .update_status(
                        &self.ctx.request,
                        &Kube::new(updated),
                        &UpdateOptions::default(),
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(e) if is_not_found(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }

        Ok(ReconcileAction::Done)
    }

    async fn should_keep_pod_consumer(
        &self,
        ns: &str,
        rf: &ResourceClaimConsumerReference,
    ) -> Result<bool, ControllerError> {
        if self
            .deleted_pods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&rf.uid)
        {
            return Ok(false);
        }
        if let Some(pod) = self.pod_lister.get(ns, &rf.name) {
            if pod.metadata.uid == rf.uid {
                return Ok(!is_pod_done(&pod));
            }
            // Cached under another UID: the Pod informer may still hold the
            // old incarnation while the consumer is its live replacement.
            // Never strip a reservation (and allocation) on that alone.
        }
        // Not in informer cache (or cached under another UID) and not in the
        // deleted UID cache: double-check with the live API server so a pod
        // being scheduled is never stripped prematurely (upstream
        // `controller.go:1491-1504`).
        match self
            .ctx
            .client
            .get_typed::<PodObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns),
                &rf.name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(live_pod) => Ok(live_pod.metadata.uid == rf.uid && !is_pod_done(&live_pod)),
            Err(e) if e.is_not_found() => Ok(false),
            Err(e) => Err(client_err(e)),
        }
    }

    async fn update_claim_status(
        &self,
        claim: ResourceClaim,
    ) -> Result<Option<ResourceClaim>, ControllerError> {
        match self
            .ctx
            .sink
            .update_status(
                &self.ctx.request,
                &Kube::new(claim),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(c) => Ok(Some(c.into_inner())),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn remove_delete_protection_finalizer(
        &self,
        mut claim: ResourceClaim,
    ) -> Result<Option<ResourceClaim>, ControllerError> {
        if !has_finalizer(&claim.metadata, DELETE_PROTECTION_FINALIZER) {
            return Ok(Some(claim));
        }
        claim
            .metadata
            .finalizers
            .retain(|f| f != DELETE_PROTECTION_FINALIZER);
        match self
            .ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(claim),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(c) => Ok(Some(c.into_inner())),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Deletes `claim` (an unused claim with a Pod controller owner) when its
    /// owner is deleted, replaced or done — or, while the owner lives, when
    /// the owner's **persisted** status shows the claim's template slot as
    /// waived or resolved to another claim (a superseded claim). The latter
    /// is derived from server state only, so a superseded-claim DELETE that
    /// failed before a controller restart (losing `pending_superseded`) is
    /// still completed by the restarted controller's claim reconciliation.
    async fn cleanup_unused_generated_claim(
        &self,
        ns: &str,
        name: &str,
        claim: &ResourceClaim,
    ) -> Result<ReconcileAction, ControllerError> {
        let held = has_finalizer(&claim.metadata, SUPERSEDED_CLEANUP_FINALIZER);
        if claim.metadata.deletion_timestamp.is_some() {
            if !held {
                return Ok(ReconcileAction::Done);
            }
            // A held deletion (in progress, interrupted, or waiting for the
            // slot naming the claim to be re-resolved): finish it once
            // nothing references it.
            return Ok(match self.finish_held(claim.clone()).await {
                HeldDelete::Settled => ReconcileAction::Done,
                HeldDelete::Conflict(_) | HeldDelete::Retry(_) => ReconcileAction::Requeue,
            });
        }
        let Some((pod_name, pod_uid)) = owning_pod(claim) else {
            return Ok(ReconcileAction::Done);
        };
        if pod_name.is_empty() {
            return Ok(ReconcileAction::Done);
        }
        let owner_deleted = self
            .deleted_pods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(pod_uid);
        // `Some(owner)`: the owner lives (same UID, not done).
        let live_owner: Option<Pod> = if owner_deleted {
            None
        } else {
            match self.pod_lister.get(ns, pod_name) {
                Some(pod) if pod.metadata.uid == pod_uid => {
                    (!is_pod_done(&pod)).then(|| pod.0.clone())
                }
                // Absent from both `deleted_pods` and `pod_lister` (e.g.
                // after a controller restart), or cached under **another**
                // UID (the Pod informer may lag a replacement that owns this
                // very claim): confirm via a live API GET before treating
                // the owner as gone, so a live (replacement) owner's claim is
                // never deleted on a stale cache while post-restart orphans
                // are still cleaned up reliably.
                _ => self
                    .get_live_pod(ns, pod_name)
                    .await?
                    .filter(|p| p.metadata.uid == pod_uid && !is_pod_done(p)),
            }
        };
        if let Some(owner) = live_owner {
            if !self.generated_claim_superseded(&owner, claim) {
                return Ok(self.drop_stale_hold(claim, held).await);
            }
            // Superseded per a possibly stale owner snapshot: confirm against
            // the live Pod before deleting.
            let Some(live) = self.get_live_pod(ns, pod_name).await? else {
                return Ok(ReconcileAction::Requeue);
            };
            if live.metadata.uid != pod_uid {
                return Ok(ReconcileAction::Requeue);
            }
            if !is_pod_done(&live) && !self.generated_claim_superseded(&live, claim) {
                return Ok(self.drop_stale_hold(claim, held).await);
            }
            // The owner lives: a writer may still assign the claim to a slot
            // after the read above — delete it held, re-verified after the
            // DELETE ([`Self::delete_held`]).
            return Ok(match self.delete_held(claim.clone()).await {
                HeldDelete::Settled => ReconcileAction::Done,
                HeldDelete::Conflict(_) | HeldDelete::Retry(_) => ReconcileAction::Requeue,
            });
        }
        let opts = delete_precondition_with_rv(claim);
        match self
            .ctx
            .sink
            .delete_typed::<ResourceClaimObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns),
                name,
                &opts,
            )
            .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
            Err(e) if is_conflict(&e) => Ok(ReconcileAction::Requeue),
            Err(e) => Err(e),
        }
    }

    /// A live owner keeps `claim`: a [`SUPERSEDED_CLEANUP_FINALIZER`] an
    /// interrupted cleanup left on it (before its DELETE) is removed again.
    async fn drop_stale_hold(&self, claim: &ResourceClaim, held: bool) -> ReconcileAction {
        if !held {
            return ReconcileAction::Done;
        }
        match self.release_hold(claim.clone()).await {
            Ok(()) => ReconcileAction::Done,
            Err(_) => ReconcileAction::Requeue,
        }
    }

    /// Live `GET` of Pod `ns/name` (`None`: not found).
    async fn get_live_pod(&self, ns: &str, name: &str) -> Result<Option<Pod>, ControllerError> {
        match self
            .ctx
            .client
            .get_typed::<PodObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(p) => Ok(Some(p.into_inner())),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(client_err(e)),
        }
    }

    /// `true` when `claim` is a superseded template-generated claim of the
    /// live owner `pod` ([`generated_claim_use`]): its slot is persisted as
    /// waived, or as resolved to **another existing claim of `pod`**. A slot
    /// naming a claim that does not exist (yet) or is not the Pod's own is
    /// treated as still in flight: `sync_pod` may re-resolve it to `claim`.
    fn generated_claim_superseded(&self, pod: &Pod, claim: &ResourceClaim) -> bool {
        match generated_claim_use(pod, claim) {
            GeneratedClaimUse::Keep => false,
            GeneratedClaimUse::Waived | GeneratedClaimUse::Unpublished => true,
            GeneratedClaimUse::ResolvedTo(other) => {
                let ns = &pod.metadata.namespace;
                let cached = self
                    .mutation_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(ns, &other);
                cached
                    .or_else(|| self.claim_lister.get(ns, &other).map(|c| c.0.clone()))
                    .is_some_and(|c| is_for_pod(pod, &c))
            }
        }
    }

    async fn sync_claim(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(claim_arc) = self.claim_lister.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        let claim = claim_arc.0.clone();

        let mut remaining = Vec::with_capacity(claim.status.reserved_for.len());
        for rf in &claim.status.reserved_for {
            if rf.api_group.is_empty() && rf.resource == "pods" {
                if self.should_keep_pod_consumer(ns, rf).await? {
                    remaining.push(rf.clone());
                }
            } else {
                // Keep unknown/non-pod consumer types untouched (upstream `controller.go:1570`).
                remaining.push(rf.clone());
            }
        }

        let had_finalizer = has_finalizer(&claim.metadata, DELETE_PROTECTION_FINALIZER);
        let latest_claim = if remaining.len() < claim.status.reserved_for.len() {
            // Consumers removed (upstream `controller.go:1578-1626`).
            let mut updated = claim;
            updated.status.reserved_for.clone_from(&remaining);
            if remaining.is_empty() && had_finalizer {
                updated.status.allocation = None;
                updated.status.devices.clear();
            }
            let Some(after) = self.update_claim_status(updated).await? else {
                return Ok(ReconcileAction::Done);
            };
            if after.status.allocation.is_none() {
                let Some(released) = self.remove_delete_protection_finalizer(after).await? else {
                    return Ok(ReconcileAction::Done);
                };
                released
            } else {
                after
            }
        } else if had_finalizer
            && claim.metadata.deletion_timestamp.is_some()
            && remaining.is_empty()
        {
            // Deleting claim with no consumers: clear allocation if still set
            // and release delete-protection finalizer (upstream `controller.go:1627-1648`).
            let mut cur = claim;
            if cur.status.allocation.is_some() {
                cur.status.allocation = None;
                cur.status.devices.clear();
                let Some(after) = self.update_claim_status(cur).await? else {
                    return Ok(ReconcileAction::Done);
                };
                cur = after;
            }
            let Some(released) = self.remove_delete_protection_finalizer(cur).await? else {
                return Ok(ReconcileAction::Done);
            };
            released
        } else {
            claim
        };

        if remaining.is_empty() {
            return self
                .cleanup_unused_generated_claim(ns, name, &latest_claim)
                .await;
        }
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<ResourceClaimKey> for ResourceClaimController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ResourceClaimKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        match key {
            ResourceClaimKey::Pod(k) => {
                let res = Box::pin(self.sync_pod(k.namespace(), k.name())).await;
                // Superseded-claim DELETEs that did not confirm `200`/`404`
                // keep this Pod key requeued until they settle.
                let settled = self.retry_pending_superseded(k.namespace(), k.name()).await;
                match res {
                    Ok(ReconcileAction::Done) if !settled => Ok(ReconcileAction::Requeue),
                    other => other,
                }
            }
            ResourceClaimKey::Claim(k) => Box::pin(self.sync_claim(k.namespace(), k.name())).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::Time;

    #[test]
    fn generate_name_keeps_short_names_and_truncates_long_names_proportionally() {
        assert_eq!(build_generate_name("web-0", "gpu"), "web-0-gpu-");

        let long_pod = "p".repeat(50);
        let long_claim = "c".repeat(50);
        let gen_name = build_generate_name(&long_pod, &long_claim);
        assert!(
            gen_name.len() <= MAX_GENERATE_NAME_BASE_LEN + 1,
            "generated base {gen_name:?} len={} exceeds 58",
            gen_name.len()
        );
        assert!(gen_name.ends_with('-'));
        assert!(gen_name.contains('p') && gen_name.contains('c'));
    }

    #[test]
    fn pod_done_matches_upstream_semantics() {
        let mut p = Pod::default();
        assert!(!is_pod_done(&p));

        p.status.phase = "Running".to_owned();
        assert!(!is_pod_done(&p));

        p.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_000));
        // Deleting AND unscheduled -> done.
        assert!(is_pod_done(&p));

        // Deleting AND scheduled -> still running until terminal/deleted.
        p.spec.node_name = "node-1".to_owned();
        assert!(!is_pod_done(&p));

        // Terminal phase -> done even when scheduled.
        p.status.phase = "Succeeded".to_owned();
        assert!(is_pod_done(&p));
        p.status.phase = "Failed".to_owned();
        assert!(is_pod_done(&p));
    }

    #[test]
    fn deleted_uid_cache_bounds_memory() {
        let mut cache = DeletedUidCache::default();
        for i in 0..(MAX_DELETED_UIDS + 25) {
            cache.insert(format!("uid-{i}"));
        }
        assert_eq!(cache.order.len(), MAX_DELETED_UIDS);
        assert_eq!(cache.set.len(), MAX_DELETED_UIDS);
        assert!(!cache.contains("uid-0"));
        assert!(cache.contains(&format!("uid-{}", MAX_DELETED_UIDS + 24)));
    }
}
