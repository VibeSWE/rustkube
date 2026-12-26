//! Node volume expansion: CSI `NodeExpandVolume` (or in-tree `local` PV
//! filesystem expansion via [`crate::local_volume_resize`]) on a published
//! `persistentVolumeClaim` volume, then `pvc/status` capacity
//! reconciliation (upstream kubelet
//! `operationGenerator.expandVolumeDuringMount` / `nodeExpandVolume`,
//! `NodeExpander.expandOnPlugin`, `legacyCallNodeExpandOnPlugin`,
//! `csiPlugin.NodeExpand`, `localVolumePlugin.NodeExpand` and
//! `pkg/volume/util/resize_util.go`).
//!
//! * **When.** The pod worker runs [`expand_claim_volume`] for every
//!   CSI-bound claim a container of the pod mounts (`volumeMounts` /
//!   `volumeDevices`; an unused claim is ignored like upstream) right after
//!   its volumes were published (*offline / on-mount* expansion: a failure
//!   keeps the pod from starting, like upstream's uncertain mount, and is
//!   retried with back-off) and on every periodic volume refresh of a
//!   running pod (*online* expansion: a failure is only reported).
//! * **Node-local size** ([`NodeExpansionMemo`], upstream actual state of
//!   world `persistentVolumeSize`). Each published volume (keyed by
//!   [`ExpansionKey`]: volume name, PV UID, claim UID) remembers the size
//!   this node last expanded it to, initialized from the claim's
//!   `status.capacity.storage` (upstream `InitializeClaimSize`). Node
//!   expansion is due ([`plan_node_expansion`], pure) when the bound PV's
//!   `spec.capacity.storage` exceeds the smaller of that node-local size
//!   and the claim's status. Every size comparison is an exact
//!   [`Quantity`] comparison (a fractional size sharing another's byte
//!   ceiling is still smaller); bytes are only the CSI `required_bytes`.
//!   A `ReadWriteMany` claim another node already expanded (and updated)
//!   is still expanded on this node, while a volume this node expanded is
//!   never expanded again for the same size. `FileSystemResizePending` is
//!   never consulted (neither upstream).
//! * **Resizer generations** follow upstream: *legacy* (no
//!   `allocatedResources` / `allocatedResourceStatuses`; target = PV
//!   capacity; the plugin is always called, and success reconciles the
//!   claim status unless it already records at least the target, so a
//!   newer `Resizing` condition is never stripped by a catch-up) and
//!   *recovery* (`RecoverVolumeExpansionFailure`: target =
//!   `allocatedResources.storage`, which must be a valid positive size;
//!   only while `allocatedResourceStatuses.storage` is `NodeResizePending`
//!   (first marked `NodeResizeInProgress`) or `NodeResizeInProgress`; a
//!   claim already at the target is expanded again only for `ReadWriteMany`
//!   without `volume.kubernetes.io/node-expansion-not-required` while this
//!   node is still below the target, and then without a status write). A
//!   read-only claim source (`persistentVolumeClaim.readOnly`) is never
//!   expanded.
//! * **Identity.** Every attempt re-reads claim and PV and requires a
//!   `Bound` claim, a PV `claimRef` carrying the claim's UID, a PV that
//!   still resolves to the published driver / volume handle (CSI source or
//!   the adopted `local-path` one) and the claim / PV UIDs the volume was
//!   published with (pinned from the first snapshot when unknown), so a
//!   recreated or rebound pair is never touched; anything else is skipped
//!   untouched.
//! * **Raw block** (`volumeMode: Block`) volumes are expanded for native CSI
//!   volumes whose published mode matches (`VolumeCapability::block`), matching
//!   upstream `csiPlugin.NodeExpand`. Adopted `local-path` PVs, in-tree `local`
//!   raw block PVs, and volume-mode mismatches are skipped.
//! * **Capability, then secrets** (upstream `csiPlugin.NodeExpand`): the
//!   published driver's node `EXPAND_VOLUME` capability is checked first;
//!   only a driver that expands gets its PV `spec.csi.nodeExpandSecretRef`
//!   resolved (Secret `data`, UTF-8) and sent as `NodeExpandVolume`
//!   `secrets`. A reference that cannot be resolved fails closed (no RPC,
//!   no write); a driver without the capability never needs one.
//! * **Status writes** go to the `/status` subresource only, as a `PUT`
//!   carrying the `resourceVersion` that was read, so a concurrent writer
//!   is never clobbered: a `409 Conflict` re-reads claim + PV and re-plans
//!   (re-issuing the idempotent `NodeExpandVolume`, which the volume
//!   manager answers without an RPC once the volume reached that size), at
//!   most [`MAX_ATTEMPTS`] times. Success sets `status.capacity.storage` to
//!   the target (never lowering a larger capacity), clears
//!   `allocatedResourceStatuses.storage` and drops every resize condition
//!   (`Resizing`, `FileSystemResizePending`, `ControllerResizeError`,
//!   `NodeResizeError`), upstream `MarkFSResizeFinished` /
//!   `MarkNodeExpansionFinishedWithRecovery`; an unchanged status is not
//!   written.
//! * **Failures.** A retryable error (transport, non-final gRPC code)
//!   leaves everything pending for the next attempt. `FAILED_PRECONDITION`
//!   never blocks the mount. In recovery mode every final error (including
//!   a driver without `EXPAND_VOLUME` while node expansion is pending)
//!   adds a `NodeResizeError` condition; an infeasible one
//!   (`INVALID_ARGUMENT` / `OUT_OF_RANGE` / `NOT_FOUND`), or any final
//!   error after an earlier final failure on this node while the claim's
//!   `spec.resources.requests.storage` differs from the target (evaluated
//!   against every re-read claim), marks the claim `NodeResizeInfeasible`
//!   so the controller can recover. A `409` on that failure write
//!   re-applies it only while the fresh claim is the same claim / PV pair,
//!   still `NodeResizeInProgress` for exactly this target: a claim another
//!   writer finished, reset to `NodeResizePending`, superseded or moved out
//!   of node expansion is never stamped with a stale error.

use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};

use crate::api::{PvObj, PvcObj, SecretObj, Typed, to_time};
use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes::{
    ClaimSource, CsiExpandOutcome, CsiVolume, FinalExpandError, VolumeSources, binding_mismatch,
    claim_source, claim_unbound,
};

/// `v1.ResourceStorage`.
pub const STORAGE: &str = "storage";
/// `PersistentVolumeClaimResizing`.
pub const CONDITION_RESIZING: &str = "Resizing";
/// `PersistentVolumeClaimFileSystemResizePending`.
pub const CONDITION_FS_RESIZE_PENDING: &str = "FileSystemResizePending";
/// `PersistentVolumeClaimControllerResizeError`.
pub const CONDITION_CONTROLLER_RESIZE_ERROR: &str = "ControllerResizeError";
/// `PersistentVolumeClaimNodeResizeError`.
pub const CONDITION_NODE_RESIZE_ERROR: &str = "NodeResizeError";
/// Upstream `knownResizeConditions`: the only conditions this module adds
/// or removes; every other condition is preserved.
pub const RESIZE_CONDITIONS: [&str; 4] = [
    CONDITION_FS_RESIZE_PENDING,
    CONDITION_RESIZING,
    CONDITION_CONTROLLER_RESIZE_ERROR,
    CONDITION_NODE_RESIZE_ERROR,
];
/// `ClaimResourceStatus` `NodeResizePending`.
pub const NODE_RESIZE_PENDING: &str = "NodeResizePending";
/// `ClaimResourceStatus` `NodeResizeInProgress`.
pub const NODE_RESIZE_IN_PROGRESS: &str = "NodeResizeInProgress";
/// `ClaimResourceStatus` `NodeResizeInfeasible`.
pub const NODE_RESIZE_INFEASIBLE: &str = "NodeResizeInfeasible";
/// Upstream `volumetypes.NodeExpansionNotRequired`.
pub const ANNOTATION_NODE_EXPANSION_NOT_REQUIRED: &str =
    "volume.kubernetes.io/node-expansion-not-required";
/// Read → expand → `PUT …/status` rounds before a persistent `409
/// Conflict` is reported (the next sync retries).
pub const MAX_ATTEMPTS: usize = 4;

/// Next step for one claim ([`plan_node_expansion`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpansionPlan {
    /// Nothing to expand on this node (PV size covered, or a size is
    /// missing / unparseable).
    UpToDate,
    /// Recovery-mode claim already at the target and not `ReadWriteMany`
    /// (upstream `pvcAlreadyUpdated`): no RPC, no write; the node-local
    /// size becomes the target.
    Converged {
        /// The claim's target size.
        target: Quantity,
    },
    /// Recovery-mode resizer has not handed the claim to the node yet
    /// (`allocatedResourceStatuses.storage` is not `NodeResizePending` /
    /// `NodeResizeInProgress`): no RPC, no write, mount not blocked.
    Wait,
    /// Due, but the claim source is read-only: upstream skips it with a
    /// `FileSystemResizeFailed` warning and never blocks the mount.
    ReadOnly {
        /// Size the claim waits for.
        target: Quantity,
        /// `target` in bytes.
        target_bytes: i64,
    },
    /// Recovery-mode claim whose `allocatedResources.storage` is missing
    /// or not a positive size: no RPC, no write, reported as an error.
    Invalid(String),
    /// Call `NodeExpandVolume`.
    Expand(Expansion),
}

/// A due node expansion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expansion {
    /// New size (written verbatim into `status.capacity.storage`).
    pub target: Quantity,
    /// `target` in bytes (`> 0`): CSI `capacity_range.required_bytes`.
    pub target_bytes: i64,
    /// Recovery-mode resizer (`allocatedResources` /
    /// `allocatedResourceStatuses` populated).
    pub recovery: bool,
    /// Reconcile `pvc/status` after success (`false`: the claim already
    /// records at least the target, e.g. a `ReadWriteMany` expansion on a
    /// further node or a legacy catch-up).
    pub write_status: bool,
    /// Mark `allocatedResourceStatuses.storage = NodeResizeInProgress`
    /// before the RPC (it was `NodeResizePending`).
    pub mark_in_progress: bool,
}

/// Node-local expansion memory of one published claim volume (upstream
/// actual state of world: `persistentVolumeSize`,
/// `volumesWithFinalExpansionErrors`, `volumeInUseErrorForExpansion`).
/// Kept by the caller for the life of the publication and passed to every
/// [`expand_claim_volume`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeExpansionMemo {
    /// Size this node last expanded the volume to (or found it at), never
    /// lowered: `None` until the first reconciliation initializes it from
    /// the claim's `status.capacity.storage` (upstream
    /// `InitializeClaimSize`).
    pub applied: Option<Quantity>,
    /// Target of a terminal outcome (read-only, unsupported,
    /// `FAILED_PRECONDITION`) not retried while the target is unchanged.
    pub settled: Option<Quantity>,
    /// The last `NodeExpandVolume` failed with a final error (upstream
    /// `MarkVolumeExpansionFailedWithFinalError`).
    pub final_error: bool,
}

fn storage_of(list: Option<&BTreeMap<String, Quantity>>) -> Option<&Quantity> {
    list.and_then(|l| l.get(STORAGE))
}

/// Bytes of a non-negative quantity that fits `i64`.
fn bytes_of(q: &Quantity) -> Option<i64> {
    q.as_bytes_i64().filter(|&b| b >= 0)
}

/// Bytes of a positive quantity that fits `i64`.
fn positive_bytes(q: &Quantity) -> Option<i64> {
    bytes_of(q).filter(|&b| b > 0)
}

/// Raises the node-local size to `to` (never lowers it).
fn raise(applied: &mut Option<Quantity>, to: &Quantity) {
    if applied.as_ref().is_none_or(|a| a < to) {
        *applied = Some(to.clone());
    }
}

fn storage_resize_status(pvc: &v1::PersistentVolumeClaim) -> Option<&str> {
    pvc.status
        .allocated_resource_statuses
        .as_ref()
        .and_then(|m| m.get(STORAGE))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

/// Upstream `expandVolumeDuringMount` / `nodeExpandVolume` +
/// `NodeExpander.runPreCheck`: what node expansion `pvc` (bound to `pv`,
/// claim source `read_only` or not) needs on a node whose volume is at
/// `applied` (see the module docs). Exact [`Quantity`] comparisons. Pure.
#[must_use]
pub fn plan_node_expansion(
    pvc: &v1::PersistentVolumeClaim,
    pv: &v1::PersistentVolume,
    read_only: bool,
    applied: Option<&Quantity>,
) -> ExpansionPlan {
    let pv_cap = storage_of(pv.spec.capacity.as_ref());
    let pvc_cap = storage_of(pvc.status.capacity.as_ref());
    let (Some(pv_cap), Some(pvc_cap)) = (pv_cap, pvc_cap) else {
        return ExpansionPlan::UpToDate;
    };
    let Some(pv_bytes) = positive_bytes(pv_cap) else {
        return ExpansionPlan::UpToDate;
    };
    let current = applied.map_or(pvc_cap, |a| a.min(pvc_cap));
    if current >= pv_cap {
        return ExpansionPlan::UpToDate;
    }
    if read_only {
        return ExpansionPlan::ReadOnly {
            target: pv_cap.clone(),
            target_bytes: pv_bytes,
        };
    }
    let status = storage_resize_status(pvc);
    let allocated = pvc.status.allocated_resources.as_ref();
    if status.is_none() && allocated.is_none() {
        // Legacy resizer (`legacyCallNodeExpandOnPlugin`): the plugin is
        // always called; a claim that already records the size is left
        // alone (a catch-up never strips a newer `Resizing` condition).
        return ExpansionPlan::Expand(Expansion {
            target: pv_cap.clone(),
            target_bytes: pv_bytes,
            recovery: false,
            write_status: pvc_cap < pv_cap,
            mark_in_progress: false,
        });
    }
    // Recovery resizer: the allocated size is the target.
    let allocated_storage = storage_of(allocated);
    let valid = allocated_storage.and_then(|q| Some((q, positive_bytes(q)?)));
    let Some((target, target_bytes)) = valid else {
        return ExpansionPlan::Invalid(format!(
            "persistentvolumeclaim {}/{}: status.allocatedResources.storage {:?} is not a \
             positive size",
            pvc.metadata.namespace,
            pvc.metadata.name,
            allocated_storage.map(Quantity::as_str)
        ));
    };
    let expansion = |write_status, mark_in_progress| {
        ExpansionPlan::Expand(Expansion {
            target: target.clone(),
            target_bytes,
            recovery: true,
            write_status,
            mark_in_progress,
        })
    };
    if status.is_none() && pvc_cap >= target {
        // Upstream `pvcAlreadyUpdated`.
        let rwx = pvc.spec.access_modes.iter().any(|m| m == "ReadWriteMany");
        let not_required = pvc
            .metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(ANNOTATION_NODE_EXPANSION_NOT_REQUIRED));
        // This node's volume may already be at the target while the PV
        // grew past it: never repeat the expansion then.
        let behind = applied.is_none_or(|a| a < target);
        return if rwx && !not_required && behind {
            expansion(false, false)
        } else {
            ExpansionPlan::Converged {
                target: target.clone(),
            }
        };
    }
    match status {
        Some(NODE_RESIZE_PENDING) => expansion(true, true),
        Some(NODE_RESIZE_IN_PROGRESS) => expansion(true, false),
        _ => ExpansionPlan::Wait,
    }
}

/// Upstream `MergeResizeConditionOnPVC`: non-resize conditions are kept;
/// a resize condition named in `new` keeps its old entry (and transition
/// time) unless its status changes; other resize conditions survive only
/// with `keep_old`; new ones are appended.
#[must_use]
pub fn merge_resize_conditions(
    old: &[v1::PersistentVolumeClaimCondition],
    new: &[v1::PersistentVolumeClaimCondition],
    keep_old: bool,
) -> Vec<v1::PersistentVolumeClaimCondition> {
    let mut out = Vec::with_capacity(old.len() + new.len());
    let mut used = vec![false; new.len()];
    for c in old {
        if !RESIZE_CONDITIONS.contains(&c.type_.as_str()) {
            out.push(c.clone());
            continue;
        }
        let replacement = new
            .iter()
            .zip(used.iter_mut())
            .find(|(n, _)| n.type_ == c.type_);
        match replacement {
            Some((n, slot)) => {
                *slot = true;
                out.push(if n.status == c.status {
                    c.clone()
                } else {
                    n.clone()
                });
            }
            None if keep_old => out.push(c.clone()),
            None => {}
        }
    }
    out.extend(
        new.iter()
            .zip(used)
            .filter(|(_, used)| !used)
            .map(|(n, _)| n.clone()),
    );
    out
}

fn set_storage_resize_status(pvc: &mut v1::PersistentVolumeClaim, status: &str) {
    pvc.status
        .allocated_resource_statuses
        .get_or_insert_with(BTreeMap::new)
        .insert(STORAGE.to_owned(), status.to_owned());
}

/// Upstream `MarkNodeExpansionInProgress`.
#[must_use]
pub fn mark_node_expansion_in_progress(
    pvc: &v1::PersistentVolumeClaim,
) -> v1::PersistentVolumeClaim {
    let mut next = pvc.clone();
    set_storage_resize_status(&mut next, NODE_RESIZE_IN_PROGRESS);
    next
}

/// Upstream `MarkFSResizeFinished` / `MarkNodeExpansionFinishedWithRecovery`:
/// `status.capacity.storage = size` unless the recorded capacity is
/// already numerically at least `size` (exact quantity comparison, so a
/// fractional capacity sharing `size`'s byte ceiling is never lowered),
/// `allocatedResourceStatuses.storage` cleared (the map dropped when it
/// empties) and every resize condition removed.
#[must_use]
pub fn mark_node_expansion_finished(
    pvc: &v1::PersistentVolumeClaim,
    size: &Quantity,
) -> v1::PersistentVolumeClaim {
    let mut next = pvc.clone();
    let have = storage_of(next.status.capacity.as_ref());
    let covered = have.is_some_and(|h| h >= size);
    if !covered {
        next.status
            .capacity
            .get_or_insert_with(BTreeMap::new)
            .insert(STORAGE.to_owned(), size.clone());
    }
    if let Some(m) = next.status.allocated_resource_statuses.as_mut() {
        m.remove(STORAGE);
        if m.is_empty() {
            next.status.allocated_resource_statuses = None;
        }
    }
    next.status.conditions = merge_resize_conditions(&next.status.conditions, &[], false);
    next
}

/// Upstream `MarkNodeExpansionFailedCondition` or, when `infeasible`,
/// `MarkNodeExpansionInfeasible` (+ `NodeResizeInfeasible`): a
/// `NodeResizeError` condition, other resize conditions kept.
#[must_use]
pub fn mark_node_expansion_failed(
    pvc: &v1::PersistentVolumeClaim,
    message: &str,
    infeasible: bool,
    now: SystemTime,
) -> v1::PersistentVolumeClaim {
    let mut next = pvc.clone();
    if infeasible {
        set_storage_resize_status(&mut next, NODE_RESIZE_INFEASIBLE);
    }
    let cond = v1::PersistentVolumeClaimCondition {
        type_: CONDITION_NODE_RESIZE_ERROR.to_owned(),
        status: "True".to_owned(),
        last_transition_time: to_time(now),
        message: format!("failed to expand pvc with {message}"),
        ..v1::PersistentVolumeClaimCondition::default()
    };
    next.status.conditions = merge_resize_conditions(&next.status.conditions, &[cond], true);
    next
}

/// Where a published claim volume's node filesystem resize runs.
#[allow(clippy::large_enum_variant)] // Keep `Csi(CsiVolume)` unboxed (task/API contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpansionSource {
    /// CSI PV (including an adopted `rancher.io/local-path` volume).
    Csi(CsiVolume),
    /// In-tree `local` PV (`pv.spec.local.path`, filesystem mode).
    Local {
        /// `pv.spec.local.path` captured when the claim was resolved.
        path: String,
    },
}

const _: () = assert!(core::mem::size_of::<ExpansionSource>() <= 1024);

/// One `persistentVolumeClaim` volume of a pod bound to a CSI or in-tree
/// `local` PV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimVolume {
    /// Claim (= pod) namespace.
    pub namespace: String,
    /// `pod.spec.volumes[].name`.
    pub volume: String,
    /// `persistentVolumeClaim.claimName`.
    pub claim: String,
    /// `persistentVolumeClaim.readOnly` (upstream `volumeSpec.ReadOnly`):
    /// suppresses expansion. Neither a container's `volumeMounts[].readOnly`
    /// nor the PV's `spec.csi.readOnly` does.
    pub read_only: bool,
    /// The published PV's expansion source.
    pub source: ExpansionSource,
}

/// Key of a published claim volume's [`NodeExpansionMemo`]:
/// `(pod volume name, PV UID, claim UID)`, so a recreated claim or PV
/// behind the same volume name starts from a fresh memo. In-tree local
/// publications use `(pod volume name, "local:<path>", "")`.
pub type ExpansionKey = (String, String, String);

impl ClaimVolume {
    /// This publication's [`ExpansionKey`].
    #[must_use]
    pub fn expansion_key(&self) -> ExpansionKey {
        match &self.source {
            ExpansionSource::Csi(csi) => {
                (self.volume.clone(), csi.pv_uid.clone(), csi.pvc_uid.clone())
            }
            ExpansionSource::Local { path } => {
                (self.volume.clone(), format!("local:{path}"), String::new())
            }
        }
    }

    /// The published PV name, when known from the claim source (CSI); local
    /// publications resolve it from the live claim in `load_bound`.
    #[must_use]
    pub fn pv_name(&self) -> Option<&str> {
        match &self.source {
            ExpansionSource::Csi(csi) => Some(csi.pv_name.as_str()),
            ExpansionSource::Local { .. } => None,
        }
    }

    /// Volume target for events: the PV name for CSI, the path for local.
    #[must_use]
    pub fn target_label(&self) -> &str {
        match &self.source {
            ExpansionSource::Csi(csi) => csi.pv_name.as_str(),
            ExpansionSource::Local { path } => path.as_str(),
        }
    }
}

fn add_used<'a>(
    names: &mut BTreeSet<&'a str>,
    mounts: &'a [v1::VolumeMount],
    devices: &'a [v1::VolumeDevice],
) {
    names.extend(mounts.iter().map(|m| m.name.as_str()));
    names.extend(devices.iter().map(|d| d.name.as_str()));
}

/// Names of the volumes some (init, regular or ephemeral) container mounts
/// or attaches as a device (upstream `GetPodVolumeNames`).
fn used_volume_names(pod: &v1::Pod) -> BTreeSet<&str> {
    let spec = &pod.spec;
    let mut names = BTreeSet::new();
    for c in spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
    {
        add_used(&mut names, &c.volume_mounts, &c.volume_devices);
    }
    for e in &spec.ephemeral_containers {
        let c = &e.ephemeral_container_common;
        add_used(&mut names, &c.volume_mounts, &c.volume_devices);
    }
    names
}

/// The pod's `persistentVolumeClaim` and generic `ephemeral` volumes that
/// `sources` resolved to a CSI PV or a hostPath/local PV and some container
/// uses (expansion candidates). A plain `hostPath` candidate is rejected in
/// `load_bound` once the bound PV is read live and is found not to be an
/// in-tree `local` PV.
#[must_use]
pub fn claim_volumes(pod: &v1::Pod, sources: &VolumeSources) -> Vec<ClaimVolume> {
    let used = used_volume_names(pod);
    pod.spec
        .volumes
        .iter()
        .filter(|v| used.contains(v.name.as_str()))
        .filter_map(|v| {
            let (claim, read_only) = crate::volumes::volume_claim(pod, v)?;
            let source = match sources.claims.get(&claim)? {
                ClaimSource::Csi(csi) => ExpansionSource::Csi((**csi).clone()),
                ClaimSource::Local {
                    path, block: false, ..
                }
                | ClaimSource::HostPath { path, .. } => {
                    ExpansionSource::Local { path: path.clone() }
                }
                ClaimSource::Local { block: true, .. }
                | ClaimSource::Nfs(_)
                | ClaimSource::Iscsi(_)
                | ClaimSource::Flex(_)
                | ClaimSource::Pending(_)
                | ClaimSource::Unsupported(_)
                | ClaimSource::AttachLimitExceeded(_) => return None,
            };
            Some(ClaimVolume {
                namespace: pod.metadata.namespace.clone(),
                volume: v.name.clone(),
                claim,
                read_only,
                source,
            })
        })
        .collect()
}

/// What [`expand_claim_volume`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpansionReport {
    /// Nothing due on this node.
    UpToDate,
    /// Recovery-mode resizer not ready for node expansion yet.
    Wait,
    /// Claim / PV no longer bound to the published volume: left alone.
    Skipped(String),
    /// Same target as an earlier terminal outcome: no RPC.
    Settled {
        /// Target size.
        target_bytes: i64,
    },
    /// Read-only claim source: not expanded (upstream warning, mount OK).
    ReadOnly {
        /// Target size.
        target_bytes: i64,
    },
    /// The driver lacks node `EXPAND_VOLUME`: claim left as is.
    NotSupported {
        /// Target size.
        target_bytes: i64,
    },
    /// `FAILED_PRECONDITION` (in use): claim left pending, mount OK.
    FailedPrecondition {
        /// Target size.
        target_bytes: i64,
        /// Driver message.
        message: String,
    },
    /// `NodeExpandVolume` succeeded.
    Expanded {
        /// New size.
        target_bytes: i64,
        /// `pvc/status` was updated (false: nothing to change).
        status_updated: bool,
    },
}

type Bound = (v1::PersistentVolumeClaim, v1::PersistentVolume);

/// Whether a re-planned `plan` is still exactly the in-progress
/// expansion `x`: same exact target, resizer generation and status mode,
/// and the claim already `NodeResizeInProgress` (a claim reset to
/// `NodeResizePending` is a new round, never stamped with this failure).
fn same_expansion(plan: &ExpansionPlan, x: &Expansion) -> bool {
    matches!(
        plan,
        ExpansionPlan::Expand(y)
            if y.target == x.target
                && y.target_bytes == x.target_bytes
                && y.recovery == x.recovery
                && y.write_status == x.write_status
                && !y.mark_in_progress
    )
}

/// `memo.settled` bookkeeping of a terminal outcome for `target`.
fn terminal(
    memo: &mut NodeExpansionMemo,
    target: &Quantity,
    target_bytes: i64,
    report: ExpansionReport,
) -> ExpansionReport {
    if memo.settled.as_ref() == Some(target) {
        return ExpansionReport::Settled { target_bytes };
    }
    memo.settled = Some(target.clone());
    report
}

/// A final `NodeExpandVolume` failure to record on a recovery-mode claim.
struct Failure<'m> {
    message: &'m str,
    /// The driver classified it infeasible (`INVALID_ARGUMENT` / …).
    infeasible: bool,
    /// This node already failed finally before this attempt (upstream
    /// `CheckVolumeInFailedExpansionWithFinalErrors`).
    prior_final_error: bool,
}

impl Failure<'_> {
    /// Upstream `IsInfeasibleError || markExpansionInfeasibleOnFailure`,
    /// the latter re-evaluated against `pvc`'s current request.
    fn infeasible_on(&self, pvc: &v1::PersistentVolumeClaim, x: &Expansion) -> bool {
        let requested = storage_of(pvc.spec.resources.requests.as_ref());
        self.infeasible || (self.prior_final_error && requested != Some(&x.target))
    }
}

/// One [`expand_claim_volume`] run.
struct Job<'a, C> {
    client: &'a C,
    ctx: &'a RequestContext,
    vol: &'a ClaimVolume,
    now: SystemTime,
    /// Claim UID the volume was published with (empty: pin the first
    /// fresh snapshot).
    pvc_uid: String,
    /// PV UID the volume was published with (empty: likewise).
    pv_uid: String,
}

impl<C: RkClient> Job<'_, C> {
    /// Pins the claim / PV UIDs not known from the publication.
    fn pin(&mut self, pvc: &v1::PersistentVolumeClaim, pv: &v1::PersistentVolume) {
        if self.pvc_uid.is_empty() {
            self.pvc_uid.clone_from(&pvc.metadata.uid);
        }
        if self.pv_uid.is_empty() {
            self.pv_uid.clone_from(&pv.metadata.uid);
        }
    }

    /// Fresh claim + PV, `Err(why)` when they are no longer the published,
    /// mutually bound pair (claim `Bound`, PV `claimRef` naming the claim
    /// and its UID, both UIDs as pinned, PV resolving to the published
    /// driver / handle as a filesystem volume).
    async fn load_bound(&self) -> Result<core::result::Result<Bound, String>> {
        let vol = self.vol;
        let (ns, claim) = (vol.namespace.as_str(), vol.claim.as_str());
        let pvc = match self
            .client
            .get_typed::<PvcObj>(
                self.ctx,
                NamespaceScope::namespaced(ns),
                claim,
                &GetOptions::default(),
            )
            .await
        {
            Ok(p) => p.0,
            Err(e) if e.is_not_found() => {
                return Ok(Err(format!("persistentvolumeclaim {ns}/{claim} not found")));
            }
            Err(e) => return Err(Error::api("get persistentvolumeclaim", e)),
        };
        if let Some(why) = claim_unbound(ns, claim, &pvc) {
            return Ok(Err(why));
        }
        if !self.pvc_uid.is_empty() && pvc.metadata.uid != self.pvc_uid {
            return Ok(Err(format!(
                "persistentvolumeclaim {ns}/{claim} is uid {:?}, not the published {:?}",
                pvc.metadata.uid, self.pvc_uid
            )));
        }
        let pv_name = match &vol.source {
            ExpansionSource::Csi(csi) => {
                if pvc.spec.volume_name != csi.pv_name {
                    return Ok(Err(format!(
                        "persistentvolumeclaim {ns}/{claim} is bound to {:?}, not the published {}",
                        pvc.spec.volume_name, csi.pv_name
                    )));
                }
                csi.pv_name.clone()
            }
            ExpansionSource::Local { .. } => {
                if pvc.spec.volume_name.is_empty() {
                    return Ok(Err(format!(
                        "persistentvolumeclaim {ns}/{claim} is bound to no volume"
                    )));
                }
                pvc.spec.volume_name.clone()
            }
        };
        let pv_name = pv_name.as_str();
        let pv = match self
            .client
            .get_typed::<PvObj>(
                self.ctx,
                NamespaceScope::Cluster,
                pv_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(p) => p.0,
            Err(e) if e.is_not_found() => {
                return Ok(Err(format!("persistentvolume {pv_name} not found")));
            }
            Err(e) => return Err(Error::api("get persistentvolume", e)),
        };
        if let Some(why) = binding_mismatch(&pvc, pv_name, &pv) {
            return Ok(Err(why));
        }
        if !self.pv_uid.is_empty() && pv.metadata.uid != self.pv_uid {
            return Ok(Err(format!(
                "persistentvolume {pv_name} is uid {:?}, not the published {:?}",
                pv.metadata.uid, self.pv_uid
            )));
        }
        match self.check_source(pv_name, &pv) {
            Ok(()) => Ok(Ok((pvc, pv))),
            Err(why) => Ok(Err(why)),
        }
    }

    /// Verifies the live PV still resolves to the published expansion source
    /// (CSI driver / volume handle, or in-tree `local` path).
    fn check_source(
        &self,
        pv_name: &str,
        pv: &v1::PersistentVolume,
    ) -> core::result::Result<(), String> {
        match &self.vol.source {
            ExpansionSource::Csi(csi) => {
                if pv.spec.persistent_volume_source.csi.is_none()
                    && pv.spec.volume_mode.as_deref() == Some("Block")
                {
                    return Err(format!(
                        "persistentvolume {pv_name} is a raw block volume: only native CSI \
                         raw block volumes are expanded on this node"
                    ));
                }
                match claim_source(pv_name, pv) {
                    ClaimSource::Csi(c) if c.block != csi.block => Err(format!(
                        "persistentvolume {pv_name} volumeMode block={} does not match \
                         published block={}",
                        c.block, csi.block
                    )),
                    ClaimSource::Csi(c)
                        if c.driver == csi.driver && c.volume_handle == csi.volume_handle =>
                    {
                        Ok(())
                    }
                    ClaimSource::Csi(c) => Err(format!(
                        "persistentvolume {pv_name} is {}^{}, not the published {}^{}",
                        c.driver, c.volume_handle, csi.driver, csi.volume_handle
                    )),
                    ClaimSource::Pending(why)
                    | ClaimSource::Unsupported(why)
                    | ClaimSource::AttachLimitExceeded(why) => Err(why),
                    ClaimSource::HostPath { .. } | ClaimSource::Local { .. } => Err(format!(
                        "persistentvolume {pv_name} is a hostPath / local volume: not expanded on the node"
                    )),
                    ClaimSource::Nfs(_) => Err(format!(
                        "persistentvolume {pv_name} is an NFS volume: not expanded on the node"
                    )),
                    ClaimSource::Iscsi(_) => Err(format!(
                        "persistentvolume {pv_name} is an iSCSI volume: not expanded on the node"
                    )),
                    ClaimSource::Flex(_) => Err(format!(
                        "persistentvolume {pv_name} is a FlexVolume: not expanded on the node"
                    )),
                }
            }
            ExpansionSource::Local { path } => {
                if pv.spec.volume_mode.as_deref() == Some("Block") {
                    return Err(format!(
                        "persistentvolume {pv_name} is a raw block volume: only filesystem \
                         local volumes are expanded on this node"
                    ));
                }
                let Some(local) = pv.spec.persistent_volume_source.local.as_deref() else {
                    return Err(format!(
                        "persistentvolume {pv_name} is not an in-tree local volume: not expanded on the node"
                    ));
                };
                if local.path.is_empty() || local.path != *path {
                    return Err(format!(
                        "persistentvolume {pv_name} local path {:?} does not match the published path {:?}",
                        local.path, path
                    ));
                }
                match claim_source(pv_name, pv) {
                    ClaimSource::Local { block: true, .. } => Err(format!(
                        "persistentvolume {pv_name} is a raw block volume: only filesystem \
                         volumes are expanded on this node"
                    )),
                    ClaimSource::Local { path: cur, .. }
                    | ClaimSource::HostPath { path: cur, .. }
                        if cur == *path =>
                    {
                        Ok(())
                    }
                    ClaimSource::Local { path: cur, .. }
                    | ClaimSource::HostPath { path: cur, .. } => Err(format!(
                        "persistentvolume {pv_name} local path changed from {path:?} to {cur:?}"
                    )),
                    ClaimSource::Pending(why)
                    | ClaimSource::Unsupported(why)
                    | ClaimSource::AttachLimitExceeded(why) => Err(why),
                    ClaimSource::Csi(_)
                    | ClaimSource::Nfs(_)
                    | ClaimSource::Iscsi(_)
                    | ClaimSource::Flex(_) => Err(format!(
                        "persistentvolume {pv_name} is no longer an in-tree local volume"
                    )),
                }
            }
        }
    }

    /// Upstream `csiPlugin.NodeExpand` + `getCredentialsFromSecret`: the
    /// PV's `nodeExpandSecretRef` Secret `data` (empty without a
    /// reference).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] / API errors when a configured reference
    /// cannot be resolved (fail closed: no RPC without its secrets).
    async fn expand_secrets(&self, pv: &v1::PersistentVolume) -> Result<BTreeMap<String, String>> {
        let csi = pv.spec.persistent_volume_source.csi.as_deref();
        let Some(r) = csi.and_then(|c| c.node_expand_secret_ref.as_deref()) else {
            return Ok(BTreeMap::new());
        };
        let what = format!(
            "nodeExpandSecretRef {}/{} of persistentvolume {}",
            r.namespace, r.name, pv.metadata.name
        );
        if r.name.is_empty() || r.namespace.is_empty() {
            return Err(err(
                ErrorKind::Volume,
                format!("{what}: name and namespace are required"),
            ));
        }
        let secret = self
            .client
            .get_typed::<SecretObj>(
                self.ctx,
                NamespaceScope::namespaced(&r.namespace),
                &r.name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| Error::api(&format!("get {what}"), e))?;
        let decode = |(k, v): (String, Option<Vec<u8>>)| {
            let bytes = v.unwrap_or_default();
            match String::from_utf8(bytes) {
                Ok(s) => Ok((k, s)),
                Err(_) => Err(err(
                    ErrorKind::Volume,
                    format!("{what}: {k:?} is not UTF-8"),
                )),
            }
        };
        let data = secret.0.data.unwrap_or_default();
        data.into_iter().map(decode).collect()
    }

    /// `PUT …/persistentvolumeclaims/<name>/status` carrying the read
    /// `resourceVersion` (`409 Conflict` on any concurrent write).
    async fn put_status(
        &self,
        pvc: v1::PersistentVolumeClaim,
    ) -> Result<v1::PersistentVolumeClaim> {
        self.client
            .update_status(self.ctx, &Typed(pvc), &UpdateOptions::default())
            .await
            .map(|p: PvcObj| p.0)
            .map_err(|e| Error::api("update persistentvolumeclaim status", e))
    }

    /// Best-effort failure marking (upstream logs and continues when its
    /// own patch fails). On `409 Conflict` the claim and PV are re-read
    /// (UID-pinned) and the failure is re-applied only while the fresh pair
    /// is still exactly the in-progress expansion `x` (re-planned with the
    /// node-local `applied` size, see [`same_expansion`]); the infeasible
    /// mark is re-evaluated against each fresh claim's request.
    async fn mark_failed(
        &self,
        applied: Option<&Quantity>,
        mut pvc: v1::PersistentVolumeClaim,
        x: &Expansion,
        failure: &Failure<'_>,
    ) {
        if !x.write_status || storage_resize_status(&pvc) != Some(NODE_RESIZE_IN_PROGRESS) {
            return;
        }
        for _ in 0..MAX_ATTEMPTS {
            let infeasible = failure.infeasible_on(&pvc, x);
            let next = mark_node_expansion_failed(&pvc, failure.message, infeasible, self.now);
            match self.put_status(next).await {
                Err(e) if e.is_conflict() => {}
                _ => return,
            }
            let Ok(Ok((fresh, pv))) = self.load_bound().await else {
                return;
            };
            let plan = plan_node_expansion(&fresh, &pv, self.vol.read_only, applied);
            if !same_expansion(&plan, x)
                || storage_resize_status(&fresh) != Some(NODE_RESIZE_IN_PROGRESS)
            {
                return;
            }
            pvc = fresh;
        }
    }

    /// Final `NodeExpandVolume` failure (upstream `NodeExpander.expandOnPlugin`
    /// / `legacyCallNodeExpandOnPlugin`).
    async fn on_final_error(
        &self,
        memo: &mut NodeExpansionMemo,
        pvc: v1::PersistentVolumeClaim,
        x: &Expansion,
        class: FinalExpandError,
        message: String,
        prior_final_error: bool,
    ) -> Result<ExpansionReport> {
        if x.recovery {
            memo.final_error = true;
            let failure = Failure {
                message: &message,
                infeasible: class == FinalExpandError::Infeasible,
                prior_final_error,
            };
            self.mark_failed(memo.applied.as_ref(), pvc, x, &failure)
                .await;
        }
        if class == FinalExpandError::FailedPrecondition {
            let report = ExpansionReport::FailedPrecondition {
                target_bytes: x.target_bytes,
                message,
            };
            return Ok(terminal(memo, &x.target, x.target_bytes, report));
        }
        Err(err(
            ErrorKind::Volume,
            format!(
                "NodeExpandVolume to {} bytes failed: {message}",
                x.target_bytes
            ),
        ))
    }

    /// Applies a `NodeExpandVolume` outcome to the claim and `memo`;
    /// `Ok(None)` when the final status write hit a `409 Conflict` (re-read
    /// and re-plan).
    async fn settle(
        &self,
        memo: &mut NodeExpansionMemo,
        pvc: v1::PersistentVolumeClaim,
        x: &Expansion,
        outcome: CsiExpandOutcome,
        prior_final_error: bool,
    ) -> Result<Option<ExpansionReport>> {
        let target_bytes = x.target_bytes;
        match outcome {
            CsiExpandOutcome::Expanded => {
                raise(&mut memo.applied, &x.target);
                memo.final_error = false;
                memo.settled = None;
                let next = mark_node_expansion_finished(&pvc, &x.target);
                if !x.write_status || next == pvc {
                    return Ok(Some(ExpansionReport::Expanded {
                        target_bytes,
                        status_updated: false,
                    }));
                }
                match self.put_status(next).await {
                    Ok(_) => Ok(Some(ExpansionReport::Expanded {
                        target_bytes,
                        status_updated: true,
                    })),
                    Err(e) if e.is_conflict() => Ok(None),
                    Err(e) => Err(e),
                }
            }
            CsiExpandOutcome::NotSupported if !x.recovery => {
                let report = ExpansionReport::NotSupported { target_bytes };
                Ok(Some(terminal(memo, &x.target, target_bytes, report)))
            }
            CsiExpandOutcome::NotSupported if !x.write_status => {
                // Upstream: unsupported on an already updated claim is done.
                raise(&mut memo.applied, &x.target);
                Ok(Some(ExpansionReport::NotSupported { target_bytes }))
            }
            CsiExpandOutcome::NotSupported => {
                let message = match &self.vol.source {
                    ExpansionSource::Csi(csi) => format!(
                        "NodeExpand is not supported by the CSI driver {}",
                        csi.driver
                    ),
                    ExpansionSource::Local { path } => {
                        format!("NodeExpand is not supported for local volume path {path}")
                    }
                };
                let class = FinalExpandError::Other;
                self.on_final_error(memo, pvc, x, class, message, prior_final_error)
                    .await
                    .map(Some)
            }
            CsiExpandOutcome::Failed { class, message } => self
                .on_final_error(memo, pvc, x, class, message, prior_final_error)
                .await
                .map(Some),
        }
    }
}

/// Expands one CSI-bound claim volume on this node if due
/// ([`plan_node_expansion`] against the node-local `memo`): `supported`
/// answers whether the published driver has node `EXPAND_VOLUME` (asked
/// once, before any `nodeExpandSecretRef` is resolved), `expand`
/// (`(required_bytes, nodeExpandSecretRef secrets)` →
/// [`CsiExpandOutcome`]) runs `NodeExpandVolume`; then `pvc/status` and
/// `memo` are reconciled (see the module docs).
///
/// # Errors
/// Retryable: API failures, a failed capability query, an unresolvable
/// `nodeExpandSecretRef`, an invalid recovery-mode
/// `allocatedResources.storage`, a persistent `409 Conflict`, retryable or
/// (non-`FAILED_PRECONDITION`) final `NodeExpandVolume` failures, or a
/// recovery-mode claim waiting for node expansion on a driver without
/// `EXPAND_VOLUME`. `status.capacity` was not changed.
pub async fn expand_claim_volume<C, S, SFut, F, Fut>(
    client: &C,
    ctx: &RequestContext,
    vol: &ClaimVolume,
    memo: &mut NodeExpansionMemo,
    now: SystemTime,
    mut supported: S,
    mut expand: F,
) -> Result<ExpansionReport>
where
    C: RkClient,
    S: FnMut() -> SFut,
    SFut: Future<Output = Result<bool>>,
    F: FnMut(i64, BTreeMap<String, String>) -> Fut,
    Fut: Future<Output = Result<CsiExpandOutcome>>,
{
    let (pvc_uid, pv_uid) = match &vol.source {
        ExpansionSource::Csi(csi) => (csi.pvc_uid.clone(), csi.pv_uid.clone()),
        ExpansionSource::Local { .. } => (String::new(), String::new()),
    };
    let mut job = Job {
        client,
        ctx,
        vol,
        now,
        pvc_uid,
        pv_uid,
    };
    let mut can_expand = None;
    for _ in 0..MAX_ATTEMPTS {
        let (mut pvc, pv) = match job.load_bound().await? {
            Ok(bound) => bound,
            Err(why) => return Ok(ExpansionReport::Skipped(why)),
        };
        job.pin(&pvc, &pv);
        if memo.applied.is_none() {
            memo.applied = storage_of(pvc.status.capacity.as_ref()).cloned();
        }
        let x = match plan_node_expansion(&pvc, &pv, vol.read_only, memo.applied.as_ref()) {
            ExpansionPlan::UpToDate => return Ok(ExpansionReport::UpToDate),
            ExpansionPlan::Converged { target } => {
                raise(&mut memo.applied, &target);
                return Ok(ExpansionReport::UpToDate);
            }
            ExpansionPlan::Wait => return Ok(ExpansionReport::Wait),
            ExpansionPlan::Invalid(why) => return Err(err(ErrorKind::Volume, why)),
            ExpansionPlan::ReadOnly {
                target,
                target_bytes,
            } => {
                let report = ExpansionReport::ReadOnly { target_bytes };
                return Ok(terminal(memo, &target, target_bytes, report));
            }
            ExpansionPlan::Expand(x) => x,
        };
        if memo.settled.as_ref() == Some(&x.target) {
            return Ok(ExpansionReport::Settled {
                target_bytes: x.target_bytes,
            });
        }
        let prior_final_error = memo.final_error;
        // Upstream `csiPlugin.NodeExpand`: capability first, so a missing
        // `nodeExpandSecretRef` never blocks a driver that cannot expand.
        let can = match can_expand {
            Some(can) => can,
            None => *can_expand.insert(supported().await?),
        };
        let secrets = if can {
            job.expand_secrets(&pv).await?
        } else {
            BTreeMap::new()
        };
        if x.mark_in_progress {
            match job.put_status(mark_node_expansion_in_progress(&pvc)).await {
                Ok(p) => pvc = p,
                Err(e) if e.is_conflict() => continue,
                Err(e) => return Err(e),
            }
        }
        let outcome = if can {
            expand(x.target_bytes, secrets).await?
        } else {
            CsiExpandOutcome::NotSupported
        };
        let settled = job
            .settle(memo, pvc, &x, outcome, prior_final_error)
            .await?;
        if let Some(report) = settled {
            return Ok(report);
        }
    }
    Err(err(
        ErrorKind::Api,
        format!(
            "persistentvolumeclaim {}/{} status kept conflicting after {MAX_ATTEMPTS} attempts",
            vol.namespace, vol.claim
        ),
    ))
}
