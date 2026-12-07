//! CSI node volume expansion: `NodeExpandVolume` on a published
//! `persistentVolumeClaim` volume, then `pvc/status` capacity
//! reconciliation (upstream kubelet
//! `operationGenerator.expandVolumeDuringMount` / `nodeExpandVolume`,
//! `NodeExpander.expandOnPlugin`, `legacyCallNodeExpandOnPlugin`,
//! `csiPlugin.NodeExpand` and `pkg/volume/util/resize_util.go`).
//!
//! * **When.** The pod worker runs [`expand_claim_volume`] for every
//!   CSI-bound claim a container of the pod mounts (`volumeMounts` /
//!   `volumeDevices`; an unused claim is ignored like upstream) right after
//!   its volumes were published (*offline / on-mount* expansion: a failure
//!   keeps the pod from starting, like upstream's uncertain mount, and is
//!   retried with back-off) and on every periodic volume refresh of a
//!   running pod (*online* expansion: a failure is only reported).
//! * **Node-local size** ([`NodeExpansionMemo`], upstream actual state of
//!   world `persistentVolumeSize`). Each published volume remembers the
//!   size this node last expanded it to, initialized from the claim's
//!   `status.capacity.storage` (upstream `InitializeClaimSize`). Node
//!   expansion is due ([`plan_node_expansion`], pure) when the bound PV's
//!   `spec.capacity.storage` exceeds the smaller of that node-local size
//!   and the claim's status: a `ReadWriteMany` claim another node already
//!   expanded (and updated) is still expanded on this node, while a
//!   volume this node expanded is never expanded again for the same size.
//!   `FileSystemResizePending` is never consulted (neither upstream).
//! * **Resizer generations** follow upstream exactly: *legacy* (no
//!   `allocatedResources` / `allocatedResourceStatuses`; target = PV
//!   capacity; success always reconciles the claim status) and *recovery*
//!   (`RecoverVolumeExpansionFailure`: target =
//!   `allocatedResources.storage`, which must be a valid positive size;
//!   only while `allocatedResourceStatuses.storage` is `NodeResizePending`
//!   (first marked `NodeResizeInProgress`) or `NodeResizeInProgress`; a
//!   claim already at the target is expanded again only for `ReadWriteMany`
//!   without `volume.kubernetes.io/node-expansion-not-required`, and then
//!   without a status write). A read-only claim source
//!   (`persistentVolumeClaim.readOnly`) is never expanded.
//! * **Identity.** Every attempt re-reads claim and PV and requires a
//!   `Bound` claim, a PV `claimRef` carrying the claim's UID, and a PV that
//!   still resolves to the published driver / volume handle (CSI source or
//!   the adopted `local-path` one); anything else is skipped untouched.
//! * **Secrets.** A PV `spec.csi.nodeExpandSecretRef` is resolved (Secret
//!   `data`, UTF-8) and sent as `NodeExpandVolume` `secrets`; when it
//!   cannot be resolved the expansion fails closed (no RPC, no write).
//! * **Status writes** go to the `/status` subresource only, as a `PUT`
//!   carrying the `resourceVersion` that was read, so a concurrent writer
//!   is never clobbered: a `409 Conflict` re-reads claim + PV and re-plans
//!   (re-issuing the idempotent `NodeExpandVolume`), at most
//!   [`MAX_ATTEMPTS`] times. Success sets `status.capacity.storage` to the
//!   target (never lowering a larger capacity), clears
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
//!   error after an earlier final failure once the user changed the
//!   request, marks the claim `NodeResizeInfeasible` so the controller can
//!   recover. A `409` on that failure write re-applies it only while the
//!   fresh claim still waits for exactly this node expansion.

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
        target_bytes: i64,
    },
    /// Recovery-mode resizer has not handed the claim to the node yet
    /// (`allocatedResourceStatuses.storage` is not `NodeResizePending` /
    /// `NodeResizeInProgress`): no RPC, no write, mount not blocked.
    Wait,
    /// Due, but the claim source is read-only: upstream skips it with a
    /// `FileSystemResizeFailed` warning and never blocks the mount.
    ReadOnly {
        /// Size the claim waits for.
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
    /// Reconcile `pvc/status` after success (`false`: recovery-mode claim
    /// already at the target, `ReadWriteMany` expansion on a further node).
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
    /// Size this node last expanded the volume to (or found it at):
    /// `None` until the first reconciliation initializes it from the
    /// claim's `status.capacity.storage` (upstream `InitializeClaimSize`).
    pub applied_bytes: Option<i64>,
    /// Target of a terminal outcome (read-only, unsupported,
    /// `FAILED_PRECONDITION`) not retried while the target is unchanged.
    pub settled: Option<i64>,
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

/// `status.capacity.storage` in bytes.
fn claim_bytes(pvc: &v1::PersistentVolumeClaim) -> Option<i64> {
    storage_of(pvc.status.capacity.as_ref()).and_then(bytes_of)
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
/// claim source `read_only` or not) needs on a node that last applied
/// `applied` bytes (see the module docs). Pure.
#[must_use]
pub fn plan_node_expansion(
    pvc: &v1::PersistentVolumeClaim,
    pv: &v1::PersistentVolume,
    read_only: bool,
    applied: Option<i64>,
) -> ExpansionPlan {
    let Some(pv_cap) = storage_of(pv.spec.capacity.as_ref()) else {
        return ExpansionPlan::UpToDate;
    };
    let (Some(pv_bytes), Some(pvc_bytes)) = (bytes_of(pv_cap), claim_bytes(pvc)) else {
        return ExpansionPlan::UpToDate;
    };
    let current = applied.map_or(pvc_bytes, |a| a.min(pvc_bytes));
    if current >= pv_bytes {
        return ExpansionPlan::UpToDate;
    }
    if read_only {
        return ExpansionPlan::ReadOnly {
            target_bytes: pv_bytes,
        };
    }
    let status = storage_resize_status(pvc);
    let allocated = pvc.status.allocated_resources.as_ref();
    if status.is_none() && allocated.is_none() {
        // Legacy resizer (`legacyCallNodeExpandOnPlugin`).
        return ExpansionPlan::Expand(Expansion {
            target: pv_cap.clone(),
            target_bytes: pv_bytes,
            recovery: false,
            write_status: true,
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
    if status.is_none() && pvc_bytes >= target_bytes {
        let rwx = pvc.spec.access_modes.iter().any(|m| m == "ReadWriteMany");
        let not_required = pvc
            .metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(ANNOTATION_NODE_EXPANSION_NOT_REQUIRED));
        return if rwx && !not_required {
            expansion(false, false)
        } else {
            ExpansionPlan::Converged { target_bytes }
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

/// One `persistentVolumeClaim` volume of a pod bound to a CSI PV.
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
    /// The published PV.
    pub csi: CsiVolume,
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
    for c in spec.init_containers.iter().chain(spec.containers.iter().flatten()) {
        add_used(&mut names, &c.volume_mounts, &c.volume_devices);
    }
    for e in &spec.ephemeral_containers {
        let c = &e.ephemeral_container_common;
        add_used(&mut names, &c.volume_mounts, &c.volume_devices);
    }
    names
}

/// The pod's `persistentVolumeClaim` volumes that `sources` resolved to a
/// CSI PV and some container uses (expansion candidates).
#[must_use]
pub fn claim_volumes(pod: &v1::Pod, sources: &VolumeSources) -> Vec<ClaimVolume> {
    let used = used_volume_names(pod);
    pod.spec
        .volumes
        .iter()
        .filter(|v| used.contains(v.name.as_str()))
        .filter_map(|v| {
            let c = v.volume_source.persistent_volume_claim.as_ref()?;
            let ClaimSource::Csi(csi) = sources.claims.get(&c.claim_name)? else {
                return None;
            };
            Some(ClaimVolume {
                namespace: pod.metadata.namespace.clone(),
                volume: v.name.clone(),
                claim: c.claim_name.clone(),
                read_only: c.read_only,
                csi: csi.clone(),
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

/// Whether a re-planned `plan` is still exactly the expansion `x` (same
/// target, resizer generation and status mode).
fn same_expansion(plan: &ExpansionPlan, x: &Expansion) -> bool {
    matches!(
        plan,
        ExpansionPlan::Expand(y)
            if y.target_bytes == x.target_bytes
                && y.recovery == x.recovery
                && y.write_status == x.write_status
    )
}

/// `memo.settled` bookkeeping of a terminal outcome for `target_bytes`.
fn terminal(
    memo: &mut NodeExpansionMemo,
    target_bytes: i64,
    report: ExpansionReport,
) -> ExpansionReport {
    if memo.settled == Some(target_bytes) {
        return ExpansionReport::Settled { target_bytes };
    }
    memo.settled = Some(target_bytes);
    report
}

/// One [`expand_claim_volume`] run.
struct Job<'a, C> {
    client: &'a C,
    ctx: &'a RequestContext,
    vol: &'a ClaimVolume,
    now: SystemTime,
}

impl<C: RkClient> Job<'_, C> {
    /// Fresh claim + PV, `Err(why)` when they are no longer the published,
    /// mutually bound pair (claim `Bound`, PV `claimRef` naming the claim
    /// and its UID, PV resolving to the published driver / handle).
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
        let pv_name = vol.csi.pv_name.as_str();
        if pvc.spec.volume_name != pv_name {
            return Ok(Err(format!(
                "persistentvolumeclaim {ns}/{claim} is bound to {:?}, not the published {pv_name}",
                pvc.spec.volume_name
            )));
        }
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
        match claim_source(pv_name, &pv) {
            ClaimSource::Csi(c)
                if c.driver == vol.csi.driver && c.volume_handle == vol.csi.volume_handle =>
            {
                Ok(Ok((pvc, pv)))
            }
            ClaimSource::Csi(c) => Ok(Err(format!(
                "persistentvolume {pv_name} is {}^{}, not the published {}^{}",
                c.driver, c.volume_handle, vol.csi.driver, vol.csi.volume_handle
            ))),
            ClaimSource::Pending(why) | ClaimSource::Unsupported(why) => Ok(Err(why)),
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
            r.namespace, r.name, self.vol.csi.pv_name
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
                Err(_) => Err(err(ErrorKind::Volume, format!("{what}: {k:?} is not UTF-8"))),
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
    /// own patch fails). On `409 Conflict` the claim and PV are re-read and
    /// the failure is re-applied only while the fresh pair still waits for
    /// exactly the expansion `x` (re-planned with the node-local `applied`
    /// size): a claim another writer finished, superseded with a new target
    /// or moved out of node expansion is never stamped with a stale error.
    async fn mark_failed(
        &self,
        applied: Option<i64>,
        mut pvc: v1::PersistentVolumeClaim,
        x: &Expansion,
        message: &str,
        infeasible: bool,
    ) {
        for _ in 0..MAX_ATTEMPTS {
            let next = mark_node_expansion_failed(&pvc, message, infeasible, self.now);
            match self.put_status(next).await {
                Err(e) if e.is_conflict() => {}
                _ => return,
            }
            let Ok(Ok((fresh, pv))) = self.load_bound().await else {
                return;
            };
            let plan = plan_node_expansion(&fresh, &pv, self.vol.read_only, applied);
            if !same_expansion(&plan, x) {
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
        infeasible_on_failure: bool,
    ) -> Result<ExpansionReport> {
        if x.recovery {
            memo.final_error = true;
            let infeasible = class == FinalExpandError::Infeasible || infeasible_on_failure;
            self.mark_failed(memo.applied_bytes, pvc, x, &message, infeasible)
                .await;
        }
        if class == FinalExpandError::FailedPrecondition {
            let report = ExpansionReport::FailedPrecondition {
                target_bytes: x.target_bytes,
                message,
            };
            return Ok(terminal(memo, x.target_bytes, report));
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
        infeasible_on_failure: bool,
    ) -> Result<Option<ExpansionReport>> {
        let target_bytes = x.target_bytes;
        match outcome {
            CsiExpandOutcome::Expanded => {
                memo.applied_bytes = Some(target_bytes);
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
                Ok(Some(terminal(memo, target_bytes, report)))
            }
            CsiExpandOutcome::NotSupported if !x.write_status => {
                // Upstream: unsupported on an already updated claim is done.
                memo.applied_bytes = Some(target_bytes);
                Ok(Some(ExpansionReport::NotSupported { target_bytes }))
            }
            CsiExpandOutcome::NotSupported => {
                let message = format!(
                    "NodeExpand is not supported by the CSI driver {}",
                    self.vol.csi.driver
                );
                let class = FinalExpandError::Other;
                self.on_final_error(memo, pvc, x, class, message, infeasible_on_failure)
                    .await
                    .map(Some)
            }
            CsiExpandOutcome::Failed { class, message } => self
                .on_final_error(memo, pvc, x, class, message, infeasible_on_failure)
                .await
                .map(Some),
        }
    }
}

/// Expands one CSI-bound claim volume on this node if due
/// ([`plan_node_expansion`] against the node-local `memo`) through `expand`
/// (`(required_bytes, nodeExpandSecretRef secrets)` →
/// [`CsiExpandOutcome`]) and reconciles `pvc/status` and `memo` (see the
/// module docs).
///
/// # Errors
/// Retryable: API failures, an unresolvable `nodeExpandSecretRef`, an
/// invalid recovery-mode `allocatedResources.storage`, a persistent `409
/// Conflict`, retryable or (non-`FAILED_PRECONDITION`) final
/// `NodeExpandVolume` failures, or a recovery-mode claim waiting for node
/// expansion on a driver without `EXPAND_VOLUME`. `status.capacity` was
/// not changed.
pub async fn expand_claim_volume<C, F, Fut>(
    client: &C,
    ctx: &RequestContext,
    vol: &ClaimVolume,
    memo: &mut NodeExpansionMemo,
    now: SystemTime,
    mut expand: F,
) -> Result<ExpansionReport>
where
    C: RkClient,
    F: FnMut(i64, BTreeMap<String, String>) -> Fut,
    Fut: Future<Output = Result<CsiExpandOutcome>>,
{
    let job = Job {
        client,
        ctx,
        vol,
        now,
    };
    for _ in 0..MAX_ATTEMPTS {
        let (mut pvc, pv) = match job.load_bound().await? {
            Ok(bound) => bound,
            Err(why) => return Ok(ExpansionReport::Skipped(why)),
        };
        if memo.applied_bytes.is_none() {
            memo.applied_bytes = claim_bytes(&pvc);
        }
        let x = match plan_node_expansion(&pvc, &pv, vol.read_only, memo.applied_bytes) {
            ExpansionPlan::UpToDate => return Ok(ExpansionReport::UpToDate),
            ExpansionPlan::Converged { target_bytes } => {
                memo.applied_bytes = Some(target_bytes);
                return Ok(ExpansionReport::UpToDate);
            }
            ExpansionPlan::Wait => return Ok(ExpansionReport::Wait),
            ExpansionPlan::Invalid(why) => return Err(err(ErrorKind::Volume, why)),
            ExpansionPlan::ReadOnly { target_bytes } => {
                let report = ExpansionReport::ReadOnly { target_bytes };
                return Ok(terminal(memo, target_bytes, report));
            }
            ExpansionPlan::Expand(x) => x,
        };
        if memo.settled == Some(x.target_bytes) {
            return Ok(ExpansionReport::Settled {
                target_bytes: x.target_bytes,
            });
        }
        // Upstream `markExpansionInfeasibleOnFailure`: the user changed the
        // request after an earlier final failure on this node.
        let requested = storage_of(pvc.spec.resources.requests.as_ref());
        let infeasible_on_failure = x.recovery && memo.final_error && requested != Some(&x.target);
        let secrets = job.expand_secrets(&pv).await?;
        if x.mark_in_progress {
            match job.put_status(mark_node_expansion_in_progress(&pvc)).await {
                Ok(p) => pvc = p,
                Err(e) if e.is_conflict() => continue,
                Err(e) => return Err(e),
            }
        }
        let outcome = expand(x.target_bytes, secrets).await?;
        let settled = job
            .settle(memo, pvc, &x, outcome, infeasible_on_failure)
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
