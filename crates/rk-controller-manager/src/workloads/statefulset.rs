//! `StatefulSet` controller (upstream `pkg/controller/statefulset`).
//!
//! * Stable identities: pods `<set>-<ordinal>` (from `spec.ordinals.start`)
//!   labelled `statefulset.kubernetes.io/pod-name` and
//!   `apps.kubernetes.io/pod-index`, `hostname = <pod>`, `subdomain =
//!   serviceName`; identity / storage drift is repaired in place.
//! * `volumeClaimTemplates` PVCs `<template>-<set>-<ordinal>` created before
//!   their pod, with `persistentVolumeClaimRetentionPolicy` (`whenDeleted`
//!   / `whenScaled`: `Retain` | `Delete`) expressed through CONTROLLER
//!   owner references exactly like upstream v1.32+
//!   (`updateClaimOwnerRefForSetAndPod`: refs to the CURRENT set / pod
//!   UIDs are re-added as `controller: true` as the policy demands, never
//!   duplicated; a claim with an unexpected controller — a stale set / pod
//!   incarnation (same name, other UID) or a third party — is left
//!   untouched, and stale refs are never stripped, so the garbage
//!   collector handles it and a replacement set never claims it). Under
//!   `whenScaled: Delete` a claim whose ref to the POD's name carries
//!   another UID blocks the pod's re-creation until the garbage collector
//!   removes it (`PodClaimIsStale` / `hasStaleOwnerRef`), and a Pending pod
//!   gets its missing claims re-created.
//! * `OrderedReady` (one ordinal at a time, waiting for Running + Ready +
//!   `minReadySeconds`; scale-down in reverse ordinal order) and `Parallel`;
//!   `minReadySeconds` availability wakeups are scheduled in BOTH modes.
//! * `ControllerRevision` history (`currentRevision` / `updateRevision`,
//!   `collisionCount`, rollback, `revisionHistoryLimit`), `RollingUpdate`
//!   (`MaxUnavailableStatefulSet`, two passes: outdated pods at or
//!   above `partition` that are ALREADY unavailable are replaced first —
//!   deleting them costs no availability, and an unready old pod must not
//!   block its own repair — then every unavailable replica in that same
//!   range (missing, unhealthy or Ready-not-yet-available) consumes
//!   `maxUnavailable` (default 1) and up to the remaining budget of
//!   available outdated pods are deleted, highest ordinal first),
//!   `OnDelete` and `Recreate` (v1.38 `StatefulSetRecreateStrategy`: every
//!   pod of another revision is deleted at once and must be GONE before
//!   the first new pod is created, reported by the `Progressing`
//!   condition). With EVERY strategy `currentRevision` advances to
//!   `updateRevision` once `updatedReplicas`, `readyReplicas` and
//!   `replicas` all equal `spec.replicas`.
//! * Status (`replicas`, `readyReplicas`, `availableReplicas`,
//!   `currentReplicas`, `updatedReplicas`, revisions, `observedGeneration`,
//!   `collisionCount`) written only when it changed.

use core::time::Duration;
use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use rk_api_apps::{ControllerRevision, StatefulSet, StatefulSetCondition, StatefulSetStatus};
use rk_api_core::{
    PersistentVolumeClaim, PersistentVolumeClaimVolumeSource, Pod, PodTemplateSpec, Volume,
    VolumeSource,
};
use rk_api_meta::{OwnerReference, Time};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, PatchBody, PatchOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{Lister, ObjectKey, SharedIndexInformer};

use crate::patch::{
    encode_message_array, encode_root, meta_precondition, patch_owner_references,
    status_diff_patch_bytes, string_map_diff,
};
use crate::resource::{ApiKind, Kube};
use crate::util::{
    ControllerContext, client_err, controller_ref, is_already_exists, is_not_found,
    is_pod_available, is_pod_ready, new_controller_ref, phase, pod_from_template, pod_ready_time,
    scaled_value_from_int_or_percent, time_add_secs,
};
use crate::workloads::common::{
    child_event_keys, claim_children, delete_with_uid, owner_key, until, with_labels,
};
use crate::workloads::history::{
    CONTROLLER_REVISION_HASH_LABEL, CrObj, RevisionNaming, sync_update_revision,
    template_from_revision, truncate_history,
};
use crate::workloads::timer::DeadlineTimer;

/// `statefulset.kubernetes.io/pod-name`.
pub const POD_NAME_LABEL: &str = "statefulset.kubernetes.io/pod-name";
/// `apps.kubernetes.io/pod-index`.
pub const POD_INDEX_LABEL: &str = "apps.kubernetes.io/pod-index";
/// `OrderedReady` pod management policy.
pub const ORDERED_READY: &str = "OrderedReady";
/// `Parallel` pod management policy.
pub const PARALLEL: &str = "Parallel";
/// `OnDelete` update strategy.
pub const ON_DELETE: &str = "OnDelete";
/// `Recreate` update strategy.
pub const RECREATE: &str = "Recreate";
/// Condition type `Progressing`.
pub const PROGRESSING: &str = "Progressing";
/// `Progressing` reason while a `Recreate` update runs.
pub const RECREATE_IN_PROGRESS: &str = "RecreateInProgress";
/// `Progressing` reason once a `Recreate` update is done.
pub const RECREATE_COMPLETED: &str = "RecreateCompleted";
const DELETING_OLD_PODS: &str = "Deleting old revision pods";
const WAITING_FOR_NEW_PODS: &str = "Waiting for new-revision pods to be created";
const ALL_PODS_RECREATED: &str = "All pods recreated successfully";
/// `Retain` PVC retention.
pub const RETAIN: &str = "Retain";
/// `Delete` PVC retention.
pub const DELETE: &str = "Delete";

type SetObj = Kube<StatefulSet>;
type PodObj = Kube<Pod>;
type PvcObj = Kube<PersistentVolumeClaim>;

/// Splits `<parent>-<ordinal>` (`None` when the suffix is not an ordinal).
#[must_use]
pub fn parent_and_ordinal(name: &str) -> Option<(&str, i32)> {
    let (parent, ord) = name.rsplit_once('-')?;
    if ord.is_empty() || !ord.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    ord.parse::<i32>().ok().map(|o| (parent, o))
}

/// Upstream `isMemberOf`: the name must be exactly `<set>-<ordinal>`, so
/// `web-01` is not ordinal 1 of `web`.
#[must_use]
pub fn is_member_of(set: &StatefulSet, pod: &Pod) -> bool {
    parent_and_ordinal(&pod.metadata.name)
        .is_some_and(|(p, ord)| p == set.metadata.name && pod.metadata.name == format!("{p}-{ord}"))
}

fn ordinal_of(pod: &Pod) -> i32 {
    parent_and_ordinal(&pod.metadata.name).map_or(-1, |(_, o)| o)
}

/// `spec.ordinals.start` (default `0`).
#[must_use]
pub fn start_ordinal(set: &StatefulSet) -> i32 {
    set.spec.ordinals.as_deref().map_or(0, |o| o.start.max(0))
}

/// `spec.replicas` (default `1`).
#[must_use]
pub fn set_replicas(set: &StatefulSet) -> i32 {
    set.spec.replicas.unwrap_or(1).max(0)
}

/// `<template>-<set>-<ordinal>`.
#[must_use]
pub fn claim_name(template: &str, set: &str, ordinal: i32) -> String {
    format!("{template}-{set}-{ordinal}")
}

fn retention(set: &StatefulSet) -> (&str, &str) {
    set.spec
        .persistent_volume_claim_retention_policy
        .as_deref()
        .map_or((RETAIN, RETAIN), |p| {
            (
                if p.when_deleted == DELETE {
                    DELETE
                } else {
                    RETAIN
                },
                if p.when_scaled == DELETE {
                    DELETE
                } else {
                    RETAIN
                },
            )
        })
}

fn is_created(pod: &Pod) -> bool {
    !pod.status.phase.is_empty()
}

fn is_terminating(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
}

fn is_running_and_ready(pod: &Pod) -> bool {
    pod.status.phase == phase::RUNNING && is_pod_ready(pod)
}

fn is_healthy(pod: &Pod) -> bool {
    is_running_and_ready(pod) && !is_terminating(pod)
}

fn revision_of(pod: &Pod) -> &str {
    pod.metadata
        .label(CONTROLLER_REVISION_HASH_LABEL)
        .unwrap_or_default()
}

/// Upstream `newStatefulSetPod` + `setPodRevision`
/// (`pkg/controller/statefulset/stateful_set_utils.go:523-529`).
#[must_use]
pub fn new_set_pod(
    set: &StatefulSet,
    template: &PodTemplateSpec,
    ordinal: i32,
    revision: &str,
) -> Kube<Pod> {
    let mut pod = pod_from_template(
        template,
        &set.metadata.namespace,
        String::new(),
        new_controller_ref(set),
    );
    pod.metadata.name = format!("{}-{ordinal}", set.metadata.name);
    pod.metadata.labels = Some(with_labels(
        pod.metadata.labels.as_ref(),
        &[(CONTROLLER_REVISION_HASH_LABEL, revision)],
    ));
    init_identity(set, &mut pod);
    fix_storage(set, &mut pod);
    pod
}

/// Upstream `identityMatches`
/// (`pkg/controller/statefulset/stateful_set_utils.go:380-395`): checks name,
/// namespace and identity labels only — `hostname` and `subdomain` are
/// immutable after creation and are never repaired on adoption.
#[must_use]
pub fn identity_matches(set: &StatefulSet, pod: &Pod) -> bool {
    let ord = ordinal_of(pod);
    ord >= 0
        && pod.metadata.name == format!("{}-{ord}", set.metadata.name)
        && pod.metadata.namespace == set.metadata.namespace
        && pod.metadata.label(POD_NAME_LABEL) == Some(pod.metadata.name.as_str())
        && pod.metadata.label(POD_INDEX_LABEL) == Some(ord.to_string().as_str())
}

/// Upstream `initIdentity` (`pkg/controller/statefulset/stateful_set_utils.go:446-451`):
/// sets the immutable `spec.hostname` and `spec.subdomain` ONLY at pod creation.
fn init_identity(set: &StatefulSet, pod: &mut Pod) {
    fix_identity(set, pod);
    pod.spec.hostname.clone_from(&pod.metadata.name);
    pod.spec.subdomain.clone_from(&set.spec.service_name);
}

/// Upstream `updateIdentity` (`pkg/controller/statefulset/stateful_set_utils.go:455-464`):
/// repairs mutable identity labels on existing/adopted pods without touching
/// immutable `spec.hostname` or `spec.subdomain`.
fn fix_identity(_set: &StatefulSet, pod: &mut Pod) {
    let ord = ordinal_of(pod).to_string();
    let name = pod.metadata.name.clone();
    pod.metadata.labels = Some(with_labels(
        pod.metadata.labels.as_ref(),
        &[(POD_NAME_LABEL, &name), (POD_INDEX_LABEL, &ord)],
    ));
}

fn claim_volume(pod: &Pod, name: &str) -> Option<String> {
    pod.spec
        .volumes
        .iter()
        .find(|v| v.name == name)
        .and_then(|v| v.volume_source.persistent_volume_claim.as_deref())
        .map(|c| c.claim_name.clone())
}

/// Upstream `storageMatches`.
#[must_use]
pub fn storage_matches(set: &StatefulSet, pod: &Pod) -> bool {
    let ord = ordinal_of(pod);
    ord >= 0
        && set.spec.volume_claim_templates.iter().all(|t| {
            claim_volume(pod, &t.metadata.name)
                == Some(claim_name(&t.metadata.name, &set.metadata.name, ord))
        })
}

/// Upstream `updateStorage`: every claim template mounts its PVC.
fn fix_storage(set: &StatefulSet, pod: &mut Pod) {
    let ord = ordinal_of(pod);
    for t in &set.spec.volume_claim_templates {
        let vol = Volume {
            name: t.metadata.name.clone(),
            volume_source: VolumeSource {
                persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: claim_name(&t.metadata.name, &set.metadata.name, ord),
                    read_only: false,
                })),
                ..VolumeSource::default()
            },
        };
        match pod.spec.volumes.iter_mut().find(|v| v.name == vol.name) {
            Some(v) => *v = vol,
            None => pod.spec.volumes.push(vol),
        }
    }
}

/// Upstream `matchesRef`: same API group, kind and name (any UID).
fn matches_ref<T: ApiKind>(r: &OwnerReference, owner: &T) -> bool {
    let group = r.api_version.rsplit_once('/').map_or("", |(g, _)| g);
    group == T::GROUP && r.kind == T::KIND && r.name == owner.meta().name
}

/// Upstream `hasUnexpectedController`: under a `Delete` policy, a ref to a
/// stale incarnation of the set / pod (same name, other UID) or any other
/// controller ref.
#[must_use]
pub fn has_unexpected_controller(refs: &[OwnerReference], set: &StatefulSet, pod: &Pod) -> bool {
    let (when_deleted, when_scaled) = retention(set);
    if when_deleted == RETAIN && when_scaled == RETAIN {
        return false;
    }
    refs.iter().any(|r| {
        if matches_ref(r, set) {
            return r.uid != set.metadata.uid;
        }
        if !pod.metadata.name.is_empty() && matches_ref(r, pod) {
            return r.uid != pod.metadata.uid;
        }
        r.controller == Some(true)
    })
}

/// A ref to a stale incarnation of the set or pod: same kind + name, other
/// UID (a pod not created yet has no UID, so any UID is stale). Checked
/// under EVERY retention policy, `Retain/Retain` included.
#[must_use]
pub fn has_stale_set_or_pod_ref(refs: &[OwnerReference], set: &StatefulSet, pod: &Pod) -> bool {
    refs.iter().any(|r| {
        (matches_ref(r, set) && r.uid != set.metadata.uid)
            || (!pod.metadata.name.is_empty() && matches_ref(r, pod) && r.uid != pod.metadata.uid)
    })
}

/// Upstream `PodClaimIsStale` / `hasStaleOwnerRef`: under `whenScaled:
/// Delete`, a claim whose (first) ref to the pod's NAME carries another
/// UID (the pod not created yet has none) belongs to a previous
/// incarnation the garbage collector is about to delete. Pod creation must
/// wait for it. Only the POD reference is checked (as upstream).
#[must_use]
pub fn claim_is_stale(refs: &[OwnerReference], set: &StatefulSet, pod: &Pod) -> bool {
    if retention(set).1 != DELETE {
        return false;
    }
    refs.iter()
        .find(|r| matches_ref(r, pod))
        .is_some_and(|r| r.uid != pod.metadata.uid)
}

fn same_refs(a: &[OwnerReference], b: &[OwnerReference]) -> bool {
    a.len() == b.len() && a.iter().all(|x| b.contains(x))
}

/// Upstream v1.32+ `updateClaimOwnerRefForSetAndPod`: a claim referencing
/// a stale set / pod incarnation ([`has_stale_set_or_pod_ref`], checked
/// FIRST under every policy, `Retain/Retain` included: scrubbing the live
/// set ref would leave only the dead ref and let the garbage collector
/// delete a retained claim) or with an unexpected controller (a third
/// party, see [`has_unexpected_controller`]) is left UNTOUCHED. Otherwise
/// refs to the CURRENT set / pod (by kind + name + UID) are scrubbed and
/// re-added as `controller: true` as the retention policy demands.
/// Returns `true` when `refs` changed (order is ignored, so a no-op never
/// rewrites the claim).
#[must_use]
pub fn apply_retention_owner_refs(
    refs: &mut Vec<OwnerReference>,
    set: &StatefulSet,
    pod: &Pod,
    scaled_down: bool,
) -> bool {
    if has_stale_set_or_pod_ref(refs, set, pod) || has_unexpected_controller(refs, set, pod) {
        return false;
    }
    let (when_deleted, when_scaled) = retention(set);
    let ours = |r: &OwnerReference| {
        (matches_ref(r, set) && r.uid == set.metadata.uid)
            || (!pod.metadata.name.is_empty()
                && !pod.metadata.uid.is_empty()
                && matches_ref(r, pod)
                && r.uid == pod.metadata.uid)
    };
    let mut out: Vec<OwnerReference> = refs.iter().filter(|r| !ours(r)).cloned().collect();
    let want_set = when_deleted == DELETE && !(when_scaled == DELETE && scaled_down);
    let want_pod = when_scaled == DELETE && scaled_down && !pod.metadata.uid.is_empty();
    if want_set {
        out.push(new_controller_ref(set));
    }
    if want_pod {
        out.push(new_controller_ref(pod));
    }
    if same_refs(refs, &out) {
        return false;
    }
    *refs = out;
    true
}

/// PVC event → the sets in its namespace whose claim templates name it.
fn claim_owner_keys(lister: &Lister<SetObj>, pvc: &PersistentVolumeClaim) -> Vec<ObjectKey> {
    let ns = &pvc.metadata.namespace;
    lister
        .list_namespace(ns)
        .iter()
        .filter(|set| {
            set.spec.volume_claim_templates.iter().any(|t| {
                pvc.metadata
                    .name
                    .strip_prefix(t.metadata.name.as_str())
                    .and_then(|rest| rest.strip_prefix('-'))
                    .and_then(parent_and_ordinal)
                    .is_some_and(|(parent, _)| parent == set.metadata.name)
            })
        })
        .map(|set| ObjectKey::namespaced(ns, &set.metadata.name))
        .collect()
}

/// Upstream `getStatefulSetMaxUnavailable`: a percentage is rounded DOWN
/// against the update range (`replicas - partition`), at least 1 (default 1).
#[must_use]
pub fn max_unavailable(set: &StatefulSet, replicas: i32) -> usize {
    let rolling = set.spec.update_strategy.rolling_update.as_deref();
    let partition = rolling.and_then(|r| r.partition).unwrap_or(0);
    let range = replicas.saturating_sub(partition).max(0);
    let mu = rolling.and_then(|r| r.max_unavailable.as_ref());
    let n = mu.map_or(Ok(1), |v| {
        scaled_value_from_int_or_percent(Some(v), range, false)
    });
    usize::try_from(n.unwrap_or(1).max(1)).unwrap_or(1)
}

/// Upstream `setProgressingCondition` / `setStatefulSetCondition`: an
/// identical condition is kept, and `lastTransitionTime` moves only when the
/// condition's status does.
fn set_progressing(
    conditions: &mut Vec<StatefulSetCondition>,
    status: &str,
    reason: &str,
    message: &str,
    now: Time,
) {
    let Some(cur) = conditions.iter_mut().find(|c| c.type_ == PROGRESSING) else {
        conditions.push(StatefulSetCondition {
            type_: PROGRESSING.to_owned(),
            status: status.to_owned(),
            last_transition_time: now,
            reason: reason.to_owned(),
            message: message.to_owned(),
        });
        return;
    };
    if cur.status != status {
        status.clone_into(&mut cur.status);
        cur.last_transition_time = now;
    }
    reason.clone_into(&mut cur.reason);
    message.clone_into(&mut cur.message);
}

/// Informers the StatefulSet controller watches.
#[derive(Clone)]
pub struct StatefulSetInformers {
    /// StatefulSets.
    pub sets: SharedIndexInformer<SetObj>,
    /// Pods.
    pub pods: SharedIndexInformer<PodObj>,
    /// ControllerRevisions.
    pub revisions: SharedIndexInformer<CrObj>,
    /// PersistentVolumeClaims.
    pub pvcs: SharedIndexInformer<PvcObj>,
}

impl core::fmt::Debug for StatefulSetInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StatefulSetInformers")
            .finish_non_exhaustive()
    }
}

/// Outcome of one replica pass.
enum Step {
    /// Keep going (Parallel, or this ordinal is healthy).
    Next,
    /// Monotonic mode: wait for this ordinal (availability wakeups come
    /// from the status pass).
    Wait,
}

/// `StatefulSet` reconciler.
pub struct StatefulSetController<C, S> {
    ctx: ControllerContext<C, S>,
    set_lister: Lister<SetObj>,
    pod_lister: Lister<PodObj>,
    cr_lister: Lister<CrObj>,
    pvc_lister: Lister<PvcObj>,
    timer: DeadlineTimer<ObjectKey>,
}

impl<C, S> core::fmt::Debug for StatefulSetController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StatefulSetController")
            .finish_non_exhaustive()
    }
}

/// Per-sync view of one set.
struct View {
    set: Arc<SetObj>,
    replicas: Vec<Option<Arc<PodObj>>>,
    condemned: Vec<Arc<PodObj>>,
    current: Arc<CrObj>,
    update: Arc<CrObj>,
    current_template: PodTemplateSpec,
    monotonic: bool,
}

impl View {
    fn start(&self) -> i32 {
        start_ordinal(&self.set)
    }

    /// Upstream `newVersionedStatefulSetPod`: the template + revision a
    /// (re)created ordinal gets.
    fn versioned(&self, ordinal: i32) -> (&PodTemplateSpec, &str) {
        let s = &self.set.spec.update_strategy;
        let rolling = s.type_.is_empty() || s.type_ == "RollingUpdate";
        let bound = match s.rolling_update.as_deref() {
            None => self.set.status.current_replicas,
            Some(r) => r.partition.unwrap_or(0),
        };
        if rolling && ordinal < self.start().saturating_add(bound) {
            (&self.current_template, &self.current.metadata.name)
        } else {
            (&self.set.spec.template, &self.update.metadata.name)
        }
    }
}

impl<C, S> StatefulSetController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, inf: &StatefulSetInformers) -> Self {
        crate::util::ensure_owner_uid_index(&inf.pods);
        crate::util::ensure_owner_uid_index(&inf.revisions);
        let timer = DeadlineTimer::new(ctx.clock.clone());
        Self {
            ctx,
            set_lister: inf.sets.lister(),
            pod_lister: inf.pods.lister(),
            cr_lister: inf.revisions.lister(),
            pvc_lister: inf.pvcs.lister(),
            timer,
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &StatefulSetInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let lister = self.set_lister.clone();
        let timer = self.timer.clone();
        let ctrl = Arc::new(Controller::new(self, config)?);
        ctrl.watch_informer_keys(&inf.sets);
        let l = lister.clone();
        ctrl.watch_informer_many(&inf.pods, move |ev| {
            child_event_keys(&l, ev, |s: &StatefulSet| s.spec.selector.as_deref())
        });
        let l = lister.clone();
        ctrl.watch_informer_many(&inf.revisions, move |ev| {
            owner_key(&l, &ev.object().metadata)
                .into_iter()
                .collect::<Vec<_>>()
        });
        let l = lister;
        ctrl.watch_informer_many(&inf.pvcs, move |ev| claim_owner_keys(&l, ev.object()));
        let weak: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        timer.spawn(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        });
        Ok(ctrl)
    }

    /// Creates the ordinal's missing claims (`Err` while one is being
    /// deleted: the pod must not start on a dying volume).
    async fn create_claims(&self, set: &StatefulSet, ordinal: i32) -> Result<(), ControllerError> {
        let ns = &set.metadata.namespace;
        let match_labels = set
            .spec
            .selector
            .as_deref()
            .and_then(|s| s.match_labels.as_ref());
        for t in &set.spec.volume_claim_templates {
            let name = claim_name(&t.metadata.name, &set.metadata.name, ordinal);
            if let Some(existing) = self.pvc_lister.get(ns, &name) {
                if existing.metadata.deletion_timestamp.is_some() {
                    return Err(ControllerError::reconcile(format!(
                        "PersistentVolumeClaim {ns}/{name} is being deleted"
                    )));
                }
                continue;
            }
            let mut claim = t.clone();
            claim.metadata.name = name;
            claim.metadata.namespace.clone_from(ns);
            claim.metadata.resource_version.clear();
            claim.metadata.uid.clear();
            let mut labels = claim.metadata.labels.take().unwrap_or_default();
            if let Some(m) = match_labels {
                labels.extend(m.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
            claim.metadata.labels = Some(labels);
            claim.status = rk_api_core::PersistentVolumeClaimStatus::default();
            let _changed = apply_retention_owner_refs(
                &mut claim.metadata.owner_references,
                set,
                &Pod::default(),
                false,
            );
            match self
                .ctx
                .sink
                .create_typed(
                    &self.ctx.request,
                    &Kube::new(claim),
                    &CreateOptions::default(),
                )
                .await
            {
                Ok(_) => {}
                Err(e) if is_already_exists(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Brings the owner references of `pod`'s claims in line with the
    /// retention policy (RV-checked updates).
    async fn sync_claim_owners(
        &self,
        set: &StatefulSet,
        pod: &Pod,
        scaled_down: bool,
    ) -> Result<(), ControllerError> {
        let ord = ordinal_of(pod);
        for t in &set.spec.volume_claim_templates {
            let name = claim_name(&t.metadata.name, &set.metadata.name, ord);
            let Some(pvc) = self.pvc_lister.get(&set.metadata.namespace, &name) else {
                continue;
            };
            if pvc.metadata.deletion_timestamp.is_some() {
                continue;
            }
            let mut refs = pvc.metadata.owner_references.clone();
            if apply_retention_owner_refs(&mut refs, set, pod, scaled_down) {
                patch_owner_references(&self.ctx.sink, &self.ctx.request, &pvc, &refs).await?;
            }
        }
        Ok(())
    }

    async fn create_pod(&self, v: &View, ordinal: i32) -> Result<(), ControllerError> {
        // A rapid down/up cycle can leave a Ready predecessor in the
        // informer after it has been deleted or replaced. Check at the
        // creation boundary, not on every steady-state reconciliation.
        if v.monotonic && ordinal > v.start() {
            let Some(previous) = self.live_member(&v.set, ordinal - 1).await? else {
                return Ok(());
            };
            if is_terminating(&previous)
                || !is_running_and_ready(&previous)
                || !is_pod_available(&previous, v.set.spec.min_ready_seconds, self.ctx.now())
            {
                return Ok(());
            }
        }
        self.create_claims(&v.set, ordinal).await?;
        let (template, revision) = v.versioned(ordinal);
        let pod = new_set_pod(&v.set, template, ordinal, revision);
        match self
            .ctx
            .sink
            .create_typed(&self.ctx.request, &pod, &CreateOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_already_exists(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `true` when any claim of the (not yet created) ordinal is stale.
    fn claims_stale(&self, set: &StatefulSet, pod: &Pod) -> bool {
        set.spec.volume_claim_templates.iter().any(|t| {
            let name = claim_name(&t.metadata.name, &set.metadata.name, ordinal_of(pod));
            self.pvc_lister
                .get(&set.metadata.namespace, &name)
                .is_some_and(|c| claim_is_stale(&c.metadata.owner_references, set, pod))
        })
    }

    /// One upstream `processReplica` step for ordinal slot `i`.
    async fn process_replica(&self, v: &View, i: usize) -> Result<Step, ControllerError> {
        let ordinal = v
            .start()
            .saturating_add(i32::try_from(i).unwrap_or(i32::MAX));
        let wait = || {
            if v.monotonic { Step::Wait } else { Step::Next }
        };
        let Some(pod) = v.replicas.get(i).cloned().flatten() else {
            let (template, revision) = v.versioned(ordinal);
            let want = new_set_pod(&v.set, template, ordinal, revision);
            if self.claims_stale(&v.set, &want) {
                // A previous incarnation's claim awaits garbage collection
                // (its PVC events re-queue the set).
                return Ok(wait());
            }
            self.create_pod(v, ordinal).await?;
            return Ok(wait());
        };
        if !is_terminating(&pod)
            && (pod.status.phase == phase::FAILED || pod.status.phase == phase::SUCCEEDED)
        {
            delete_with_uid::<C, S, Pod>(&self.ctx, &pod.metadata).await?;
            return Ok(wait());
        }
        // A Pending (adopted / restored) pod gets its missing claims
        // BEFORE the readiness gate, or it (and every later ordinal) would
        // deadlock on a volume that is never created.
        if !is_terminating(&pod)
            && (pod.status.phase == phase::PENDING || pod.status.phase.is_empty())
        {
            self.create_claims(&v.set, ordinal).await?;
        }
        let now = self.ctx.now();
        let min_ready = v.set.spec.min_ready_seconds;
        if v.monotonic
            && (is_terminating(&pod)
                || !is_running_and_ready(&pod)
                || !is_pod_available(&pod, min_ready, now))
        {
            return Ok(Step::Wait);
        }
        if is_terminating(&pod) {
            return Ok(Step::Next);
        }
        if !identity_matches(&v.set, &pod) || !storage_matches(&v.set, &pod) {
            self.create_claims(&v.set, ordinal).await?;
            let mut fixed = (*pod).clone();
            fix_identity(&v.set, &mut fixed);
            fix_storage(&v.set, &mut fixed);
            let mut meta = meta_precondition(&pod.metadata);
            if let Some(labels) =
                string_map_diff(pod.metadata.labels.as_ref(), fixed.metadata.labels.as_ref())
            {
                meta.insert("labels".to_owned(), serde_json::Value::Object(labels));
            }
            let mut root = serde_json::Map::new();
            root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
            if fixed.spec.volumes != pod.spec.volumes {
                let mut spec = serde_json::Map::new();
                spec.insert(
                    "volumes".to_owned(),
                    encode_message_array(&fixed.spec.volumes)?,
                );
                root.insert("spec".to_owned(), serde_json::Value::Object(spec));
            }
            let bytes = encode_root(root)?;
            self.ctx
                .sink
                .patch_typed::<PodObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(pod.metadata.namespace.clone()),
                    &pod.metadata.name,
                    PatchBody::merge_patch(bytes),
                    &PatchOptions::default(),
                )
                .await?;
        }
        self.sync_claim_owners(&v.set, &pod, false).await?;
        Ok(Step::Next)
    }

    /// Upstream `updateStatefulSet` pod passes. `progress` receives the
    /// message of a `Recreate` update still in progress.
    async fn update_pods(
        &self,
        v: &View,
        progress: &mut Option<&'static str>,
    ) -> Result<(), ControllerError> {
        let recreate = v.set.spec.update_strategy.type_ == RECREATE;
        if recreate {
            if self.delete_old_revision(v).await? {
                *progress = Some(DELETING_OLD_PODS);
                return Ok(());
            }
            if v.current.metadata.name != v.update.metadata.name {
                *progress = Some(WAITING_FOR_NEW_PODS);
            }
        }
        // `Parallel` scales down first: the resources condemned pods hold
        // (quota) may be what the missing replicas need (v1.38).
        if !v.monotonic {
            self.process_condemned(v).await?;
        }
        for i in 0..v.replicas.len() {
            if let Step::Wait = self.process_replica(v, i).await? {
                return Ok(());
            }
        }
        if v.monotonic {
            if let Step::Wait = self.process_condemned(v).await? {
                return Ok(());
            }
        }
        if recreate {
            return Ok(());
        }
        self.rolling_update(v).await
    }

    /// Upstream `recreateDeleteAndWait`: deletes every pod of another
    /// revision at once, whatever its ordinal or health. `true` while any such
    /// pod still exists, terminating ones included: no pod of the new
    /// revision may be created before the last old one is gone.
    async fn delete_old_revision(&self, v: &View) -> Result<bool, ControllerError> {
        let mut in_progress = false;
        for pod in v.replicas.iter().flatten().chain(v.condemned.iter()) {
            if revision_of(pod) == v.update.metadata.name {
                continue;
            }
            in_progress = true;
            if !is_terminating(pod) {
                delete_with_uid::<C, S, Pod>(&self.ctx, &pod.metadata).await?;
            }
        }
        Ok(in_progress)
    }

    /// Upstream `processCondemnedPods`: scale-down, highest ordinal first.
    /// [`Step::Wait`] ends an `OrderedReady` sync (one pod at a time).
    async fn process_condemned(&self, v: &View) -> Result<Step, ControllerError> {
        // The first unavailable pod (considering `minReadySeconds`) in
        // ascending ordinal order: in `OrderedReady` mode a condemned pod
        // that is not Ready & Available blocks the scale-down unless it is
        // that pod.
        let now = self.ctx.now();
        let min_ready = v.set.spec.min_ready_seconds;
        let is_unavailable = |p: &Pod| !is_healthy(p) || !is_pod_available(p, min_ready, now);
        let first_unavailable = v
            .replicas
            .iter()
            .flatten()
            .chain(v.condemned.iter())
            .find(|p| is_unavailable(p))
            .map(|p| p.metadata.uid.clone());
        for pod in v.condemned.iter().rev() {
            if is_terminating(pod) {
                if v.monotonic {
                    return Ok(Step::Wait);
                }
                continue;
            }
            if v.monotonic
                && (!is_running_and_ready(pod) || !is_pod_available(pod, min_ready, now))
                && first_unavailable.as_deref() != Some(pod.metadata.uid.as_str())
            {
                return Ok(Step::Wait);
            }
            // Pod and StatefulSet watches progress independently. A scale-up
            // can have created the next ordinal just before the scale-down
            // reached this cache. Fence claim changes as well as deletion.
            if v.monotonic {
                if let Some(next) = ordinal_of(pod).checked_add(1) {
                    if self.live_member(&v.set, next).await?.is_some() {
                        return Ok(Step::Wait);
                    }
                }
            }
            self.sync_claim_owners(&v.set, pod, true).await?;
            delete_with_uid::<C, S, Pod>(&self.ctx, &pod.metadata).await?;
            if v.monotonic {
                return Ok(Step::Wait);
            }
        }
        Ok(Step::Next)
    }

    async fn live_member(
        &self,
        set: &StatefulSet,
        ordinal: i32,
    ) -> Result<Option<PodObj>, ControllerError> {
        match self
            .ctx
            .client
            .get_typed::<PodObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(set.metadata.namespace.clone()),
                &format!("{}-{ordinal}", set.metadata.name),
                &GetOptions::default(),
            )
            .await
            .map_err(client_err)
        {
            Ok(p) => Ok(controller_ref(&p.metadata)
                .is_some_and(|r| r.uid == set.metadata.uid)
                .then_some(p)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Upstream `updateStatefulSetAfterInvariantEstablished`
    /// (`MaxUnavailableStatefulSet`), two passes over the ordinals at or
    /// above `partition`, highest first: (1) outdated pods that are already
    /// unavailable are deleted outright (their replacement costs no
    /// availability — a broken old pod never blocks its own repair); (2)
    /// every unavailable replica in that range (missing, unhealthy, or Ready
    /// but not yet `minReadySeconds`-available) consumes `maxUnavailable`,
    /// and the remaining budget deletes available outdated pods. Pods below
    /// `partition` are no update candidates and cost no budget (v1.38).
    async fn rolling_update(&self, v: &View) -> Result<(), ControllerError> {
        let s = &v.set.spec.update_strategy;
        if s.type_ == ON_DELETE {
            return Ok(());
        }
        let partition = s
            .rolling_update
            .as_deref()
            .and_then(|r| r.partition)
            .unwrap_or(0);
        let min = usize::try_from(partition.max(0)).unwrap_or(0);
        let now = self.ctx.now();
        let min_ready = v.set.spec.min_ready_seconds;
        let is_unavailable = |p: &Pod| !is_healthy(p) || !is_pod_available(p, min_ready, now);
        let unavailable = v
            .replicas
            .iter()
            .skip(min)
            .filter(|p| p.as_deref().is_none_or(|p| is_unavailable(p)))
            .count();
        let outdated = |p: &Pod| revision_of(p) != v.update.metadata.name && !is_terminating(p);
        // Pass 1: outdated AND already unavailable.
        for i in (min..v.replicas.len()).rev() {
            if let Some(pod) = v.replicas.get(i).cloned().flatten() {
                if outdated(&pod) && is_unavailable(&pod) {
                    delete_with_uid::<C, S, Pod>(&self.ctx, &pod.metadata).await?;
                }
            }
        }
        // Pass 2: the remaining budget on available outdated pods.
        let replicas = i32::try_from(v.replicas.len()).unwrap_or(i32::MAX);
        let mut budget = max_unavailable(&v.set, replicas).saturating_sub(unavailable);
        for i in (min..v.replicas.len()).rev() {
            if budget == 0 {
                break;
            }
            let Some(pod) = v.replicas.get(i).cloned().flatten() else {
                continue;
            };
            if outdated(&pod) && !is_unavailable(&pod) {
                delete_with_uid::<C, S, Pod>(&self.ctx, &pod.metadata).await?;
                budget -= 1;
            }
        }
        Ok(())
    }

    fn view(
        &self,
        set: Arc<SetObj>,
        pods: Vec<Arc<PodObj>>,
        current: Arc<CrObj>,
        update: Arc<CrObj>,
    ) -> View {
        let start = start_ordinal(&set);
        let n = usize::try_from(set_replicas(&set)).unwrap_or(0);
        let mut replicas: Vec<Option<Arc<PodObj>>> = vec![None; n];
        let mut condemned = Vec::new();
        for pod in pods {
            let idx = usize::try_from(ordinal_of(&pod).saturating_sub(start)).ok();
            match idx.filter(|i| *i < n).and_then(|i| replicas.get_mut(i)) {
                Some(slot) => *slot = Some(pod),
                None => condemned.push(pod),
            }
        }
        condemned.sort_by_key(|p| ordinal_of(p));
        let current_template =
            template_from_revision(&current).unwrap_or_else(|| set.spec.template.clone());
        View {
            monotonic: set.spec.pod_management_policy != PARALLEL,
            set,
            replicas,
            condemned,
            current,
            update,
            current_template,
        }
    }

    /// Upstream `computeReplicaStatus` + `completeUpdate`, plus the earliest
    /// `minReadySeconds` availability wakeup (any mode). `progress` is the
    /// message of a `Recreate` update still in progress.
    fn status(
        &self,
        v: &View,
        collision_count: i32,
        progress: Option<&str>,
    ) -> (StatefulSetStatus, Option<Duration>) {
        let now = self.ctx.now();
        let set = &v.set;
        let min_ready = set.spec.min_ready_seconds;
        let mut st = set.status.clone();
        let mut wake: Option<Duration> = None;
        let (mut replicas, mut ready, mut available, mut current, mut updated) = (0, 0, 0, 0, 0);
        for pod in v.replicas.iter().flatten().chain(v.condemned.iter()) {
            if is_created(pod) {
                replicas += 1;
            }
            if is_running_and_ready(pod) {
                ready += 1;
                if is_pod_available(pod, min_ready, now) {
                    available += 1;
                } else if let Some(t) = pod_ready_time(pod).filter(|t| !t.is_zero()) {
                    let d = until(now, time_add_secs(t, i64::from(min_ready)))
                        .max(Duration::from_secs(1));
                    wake = Some(wake.map_or(d, |w| w.min(d)));
                }
            }
            if is_created(pod) && !is_terminating(pod) {
                if revision_of(pod) == v.current.metadata.name {
                    current += 1;
                }
                if revision_of(pod) == v.update.metadata.name {
                    updated += 1;
                }
            }
        }
        st.observed_generation = set.metadata.generation;
        st.replicas = replicas;
        st.ready_replicas = ready;
        st.available_replicas = available;
        st.current_replicas = current;
        st.updated_replicas = updated;
        st.current_revision.clone_from(&v.current.metadata.name);
        st.update_revision.clone_from(&v.update.metadata.name);
        st.collision_count = Some(collision_count);
        if let Some(message) = progress {
            set_progressing(
                &mut st.conditions,
                "True",
                RECREATE_IN_PROGRESS,
                message,
                now,
            );
        }
        // Upstream `completeUpdate` (every strategy): complete only against
        // the DESIRED scale — `0 == 0` while the first pods of a
        // `spec.replicas > 0` set are still missing must not promote the
        // update revision.
        let want = set_replicas(set);
        if updated == want && ready == want && replicas == want {
            st.current_replicas = updated;
            st.current_revision.clone_from(&st.update_revision);
            if set.spec.update_strategy.type_ == RECREATE
                && st.conditions.iter().any(|c| c.type_ == PROGRESSING)
            {
                set_progressing(
                    &mut st.conditions,
                    "False",
                    RECREATE_COMPLETED,
                    ALL_PODS_RECREATED,
                    now,
                );
            }
        }
        (st, wake)
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(set) = self.set_lister.get(key.namespace(), key.name()) else {
            self.timer.forget(key);
            return Ok(ReconcileAction::Done);
        };
        if set.metadata.deletion_timestamp.is_some()
            || set
                .spec
                .selector
                .as_deref()
                .is_none_or(rk_api_meta::LabelSelector::is_empty)
        {
            return Ok(ReconcileAction::Done);
        }
        let selector = set.spec.selector.as_deref();
        let pods = crate::util::claim_candidates(
            &self.pod_lister,
            key.namespace(),
            &set.metadata.uid,
            selector,
        );
        let pods =
            claim_children(&self.ctx, &set.0, selector, pods, |p| is_member_of(&set, p)).await?;
        let crs = crate::util::claim_candidates(
            &self.cr_lister,
            key.namespace(),
            &set.metadata.uid,
            selector,
        );
        let crs = claim_children(&self.ctx, &set.0, selector, crs, |_| true).await?;
        let history = sync_update_revision(
            &self.ctx,
            &set.0,
            &set.spec.template,
            crs,
            Some(set.status.collision_count.unwrap_or(0)),
            RevisionNaming::StatefulSet,
        )
        .await?;
        let current = history
            .revisions
            .iter()
            .find(|r| r.metadata.name == set.status.current_revision)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&history.update));
        let view = self.view(Arc::clone(&set), pods, current, Arc::clone(&history.update));
        let mut progress = None;
        let result = self.update_pods(&view, &mut progress).await;
        let (status, wake) = self.status(&view, history.collision_count, progress);
        if status != set.status {
            let bytes = status_diff_patch_bytes(&set.metadata, &set.status, &status, None)?;
            self.ctx
                .sink
                .patch_status::<SetObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(set.metadata.namespace.clone()),
                    &set.metadata.name,
                    PatchBody::merge_patch(bytes),
                    &PatchOptions::default(),
                )
                .await?;
        }
        result?;
        let mut live: BTreeSet<&str> = BTreeSet::new();
        live.insert(&view.current.metadata.name);
        live.insert(&view.update.metadata.name);
        for p in view.replicas.iter().flatten().chain(view.condemned.iter()) {
            live.insert(revision_of(p));
        }
        let is_live = |cr: &ControllerRevision| live.contains(cr.metadata.name.as_str());
        truncate_history(
            &self.ctx,
            &history.revisions,
            is_live,
            set.spec.revision_history_limit,
        )
        .await?;
        if let Some(d) = wake {
            self.timer.schedule_after_ref(key, d);
        }
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<ObjectKey> for StatefulSetController<C, S>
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
    use rk_api_apps::StatefulSetPersistentVolumeClaimRetentionPolicy;

    #[test]
    fn ordinals_parse_strictly() {
        assert_eq!(parent_and_ordinal("web-0"), Some(("web", 0)));
        assert_eq!(parent_and_ordinal("my-web-12"), Some(("my-web", 12)));
        assert_eq!(parent_and_ordinal("web-x"), None);
        assert_eq!(parent_and_ordinal("web-"), None);
        assert_eq!(parent_and_ordinal("web"), None);
        // Upstream `(.*)-([0-9]+)$`: the parent is `web-`, so `web--1` is
        // never a member of `web`.
        assert_eq!(parent_and_ordinal("web--1"), Some(("web-", 1)));
        assert_eq!(parent_and_ordinal("web-+1"), None);
    }

    /// Upstream v1.38 `isMemberOf`: the pod name is exactly
    /// `getPodName(set, ordinal)`.
    #[test]
    fn k138_padded_ordinals_are_no_members() {
        let mut set = StatefulSet::default();
        set.metadata.name = "web".to_owned();
        let member = |name: &str| {
            let mut pod = Pod::default();
            pod.metadata.name = name.to_owned();
            is_member_of(&set, &pod)
        };
        assert!(member("web-0"));
        assert!(member("web-10"));
        assert!(!member("web-01"));
        assert!(!member("web-00"));
        assert!(!member("other-1"));
    }

    /// `setStatefulSetCondition`: the transition time follows the status.
    #[test]
    fn k138_progressing_condition_transition_time() {
        let at = Time::from_unix_seconds;
        let mut conds = Vec::new();
        set_progressing(&mut conds, "True", RECREATE_IN_PROGRESS, "a", at(1));
        let first = conds.clone();
        set_progressing(&mut conds, "True", RECREATE_IN_PROGRESS, "a", at(2));
        assert_eq!(conds, first);
        set_progressing(&mut conds, "True", RECREATE_IN_PROGRESS, "b", at(3));
        assert!(
            matches!(conds.as_slice(), [c] if c.message == "b" && c.last_transition_time == at(1))
        );
        set_progressing(&mut conds, "False", RECREATE_COMPLETED, "c", at(4));
        assert!(
            matches!(conds.as_slice(), [c] if c.status == "False" && c.last_transition_time == at(4))
        );
    }

    fn set_with_policy(deleted: &str, scaled: &str) -> StatefulSet {
        let mut s = StatefulSet::default();
        s.metadata.name = "web".to_owned();
        s.metadata.uid = "set-uid".to_owned();
        s.spec.persistent_volume_claim_retention_policy =
            Some(Box::new(StatefulSetPersistentVolumeClaimRetentionPolicy {
                when_deleted: deleted.to_owned(),
                when_scaled: scaled.to_owned(),
            }));
        s
    }

    #[test]
    fn retention_owner_refs_follow_upstream_matrix() {
        let mut pod = Pod::default();
        pod.metadata.name = "web-3".to_owned();
        pod.metadata.uid = "pod-uid".to_owned();
        let uids = |refs: &[OwnerReference]| {
            let mut v: Vec<String> = refs.iter().map(|r| r.uid.clone()).collect();
            v.sort();
            v
        };
        let cases: [(&str, &str, bool, Vec<&str>); 8] = [
            (RETAIN, RETAIN, false, vec![]),
            (RETAIN, RETAIN, true, vec![]),
            (DELETE, RETAIN, false, vec!["set-uid"]),
            (DELETE, RETAIN, true, vec!["set-uid"]),
            (RETAIN, DELETE, false, vec![]),
            (RETAIN, DELETE, true, vec!["pod-uid"]),
            (DELETE, DELETE, false, vec!["set-uid"]),
            (DELETE, DELETE, true, vec!["pod-uid"]),
        ];
        for (d, s, scaled, want) in cases {
            let set = set_with_policy(d, s);
            let mut refs = Vec::new();
            let _changed = apply_retention_owner_refs(&mut refs, &set, &pod, scaled);
            assert_eq!(uids(&refs), want, "{d}/{s} scaled={scaled}");
            assert!(refs.iter().all(|r| r.controller == Some(true)));
            assert!(!apply_retention_owner_refs(&mut refs, &set, &pod, scaled));
        }
    }

    /// Astra R1 P1-STS-1: stale incarnations block reuse, conflicting
    /// controllers keep no set / pod ref, and refs are never duplicated.
    #[test]
    fn stale_and_conflicting_claim_owners() {
        let set = set_with_policy(DELETE, DELETE);
        let mut fresh = Pod::default();
        fresh.metadata.name = "web-3".to_owned();
        let stale_pod_ref = OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            name: "web-3".to_owned(),
            uid: "old-pod-uid".to_owned(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        };
        assert!(claim_is_stale(
            std::slice::from_ref(&stale_pod_ref),
            &set,
            &fresh
        ));
        assert!(!claim_is_stale(
            std::slice::from_ref(&stale_pod_ref),
            &set_with_policy(DELETE, RETAIN),
            &fresh
        ));
        // Astra R2 P1-S2: only the POD reference makes a claim stale
        // (upstream `PodClaimIsStale`); a stale SET ref does not block.
        let mut stale_set = new_controller_ref(&set);
        stale_set.uid = "old-set".to_owned();
        assert!(!claim_is_stale(
            std::slice::from_ref(&stale_set),
            &set,
            &fresh
        ));
        assert!(!claim_is_stale(&[new_controller_ref(&set)], &set, &fresh));
        // ...but a stale set incarnation is an unexpected controller: the
        // claim is left untouched (the stale ref is never stripped, the
        // current set is never added).
        let mut refs = vec![stale_set.clone()];
        assert!(has_unexpected_controller(&refs, &set, &fresh));
        assert!(!apply_retention_owner_refs(&mut refs, &set, &fresh, false));
        assert_eq!(refs, vec![stale_set.clone()]);
        let mut refs = vec![stale_pod_ref.clone()];
        assert!(!apply_retention_owner_refs(&mut refs, &set, &fresh, true));
        assert_eq!(refs, vec![stale_pod_ref.clone()]);
        // Astra R3 P1-4: under Retain/Retain nothing is unexpected, yet a
        // stale set OR pod ref still leaves the claim untouched (the live
        // set ref is never scrubbed down to a lone dead ref).
        let retain = set_with_policy(RETAIN, RETAIN);
        let before = vec![stale_set, new_controller_ref(&retain)];
        let mut refs = before.clone();
        assert!(!has_unexpected_controller(&refs, &retain, &fresh));
        assert!(!apply_retention_owner_refs(
            &mut refs, &retain, &fresh, false
        ));
        assert_eq!(refs, before);
        let mut live_pod = fresh.clone();
        live_pod.metadata.uid = "new-pod-uid".to_owned();
        let before = vec![new_controller_ref(&retain), stale_pod_ref];
        let mut refs = before.clone();
        assert!(!apply_retention_owner_refs(
            &mut refs, &retain, &live_pod, false
        ));
        assert!(!apply_retention_owner_refs(
            &mut refs, &retain, &live_pod, true
        ));
        assert_eq!(refs, before);
        // Without stale refs Retain/Retain still scrubs the current set.
        let mut refs = vec![new_controller_ref(&retain)];
        assert!(apply_retention_owner_refs(
            &mut refs, &retain, &live_pod, false
        ));
        assert!(refs.is_empty());
        // A third-party controller: the claim is left untouched.
        let other = OwnerReference {
            api_version: "example.com/v1".to_owned(),
            kind: "Thing".to_owned(),
            name: "x".to_owned(),
            uid: "x-uid".to_owned(),
            controller: Some(true),
            block_owner_deletion: None,
        };
        let mut refs = vec![other.clone(), new_controller_ref(&set)];
        assert!(has_unexpected_controller(&refs, &set, &fresh));
        assert!(!apply_retention_owner_refs(&mut refs, &set, &fresh, false));
        assert_eq!(refs, vec![other, new_controller_ref(&set)]);
        // A legacy plain (non-controller) set ref is upgraded, not duplicated.
        let mut legacy = new_controller_ref(&set);
        legacy.controller = None;
        let mut refs = vec![legacy];
        assert!(apply_retention_owner_refs(&mut refs, &set, &fresh, false));
        assert_eq!(refs, vec![new_controller_ref(&set)]);
    }

    #[test]
    fn max_unavailable_rounds_down_with_floor_one() {
        use rk_api_apps::RollingUpdateStatefulSetStrategy;
        use rk_api_meta::IntOrString;
        let mut set = set_with_policy(RETAIN, RETAIN);
        assert_eq!(max_unavailable(&set, 10), 1);
        let mut with = |v: IntOrString| {
            set.spec.update_strategy.rolling_update =
                Some(Box::new(RollingUpdateStatefulSetStrategy {
                    partition: None,
                    max_unavailable: Some(v),
                }));
            max_unavailable(&set, 10)
        };
        assert_eq!(with(IntOrString::from(3)), 3);
        assert_eq!(with(IntOrString::from("25%")), 2);
        assert_eq!(with(IntOrString::from("5%")), 1);
        assert_eq!(with(IntOrString::from(0)), 1);
    }

    #[test]
    fn new_pod_has_identity_and_storage() {
        let mut set = set_with_policy(RETAIN, RETAIN);
        set.spec.service_name = "svc".to_owned();
        let mut t = PersistentVolumeClaim::default();
        t.metadata.name = "data".to_owned();
        set.spec.volume_claim_templates = vec![t];
        let pod = new_set_pod(&set, &PodTemplateSpec::default(), 2, "web-abc");
        assert_eq!(pod.metadata.name, "web-2");
        assert!(identity_matches(&set, &pod));
        assert!(storage_matches(&set, &pod));
        assert_eq!(pod.metadata.label(POD_INDEX_LABEL), Some("2"));
        assert_eq!(pod.spec.subdomain, "svc");
        assert_eq!(claim_volume(&pod, "data").as_deref(), Some("data-web-2"));
        assert_eq!(revision_of(&pod), "web-abc");
    }
}
