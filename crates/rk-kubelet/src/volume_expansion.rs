//! CSI node volume expansion: `NodeExpandVolume` on a published
//! `persistentVolumeClaim` volume, then `pvc/status` capacity
//! reconciliation (upstream kubelet
//! `operationGenerator.expandVolumeDuringMount` / `nodeExpandVolume`,
//! `NodeExpander.expandOnPlugin`, `legacyCallNodeExpandOnPlugin` and
//! `pkg/volume/util/resize_util.go`).
//!
//! * **When.** The pod worker runs [`expand_claim_volume`] for every
//!   CSI-bound claim of a pod right after its volumes were published
//!   (*offline / on-mount* expansion: a failure keeps the pod from starting,
//!   like upstream's uncertain mount, and is retried with back-off) and on
//!   every periodic volume refresh of a running pod (*online* expansion: a
//!   failure is only reported).
//! * **Decision** ([`plan_node_expansion`], pure). Node expansion is due
//!   when the bound PV's `spec.capacity.storage` exceeds the claim's
//!   `status.capacity.storage` (the external resizer grew the PV after
//!   `ControllerExpandVolume`; it also sets `FileSystemResizePending`, which
//!   upstream never consults). Two resizer generations are handled exactly
//!   like upstream: *legacy* (no `allocatedResources` /
//!   `allocatedResourceStatuses`; target = PV capacity) and *recovery*
//!   (`RecoverVolumeExpansionFailure`: target = `allocatedResources.storage`,
//!   only while `allocatedResourceStatuses.storage` is `NodeResizePending` /
//!   `NodeResizeInProgress`, the former first marked `NodeResizeInProgress`;
//!   RWX claims already updated elsewhere are expanded on this node too
//!   unless annotated `volume.kubernetes.io/node-expansion-not-required`).
//!   A read-only publication is never expanded.
//! * **Status writes** go to the `/status` subresource only, as a `PUT`
//!   carrying the `resourceVersion` that was read, so a concurrent writer
//!   is never clobbered: a `409 Conflict` re-reads claim + PV and re-plans
//!   (re-issuing the idempotent `NodeExpandVolume`), at most
//!   [`MAX_ATTEMPTS`] times. Success sets `status.capacity.storage` to the
//!   target (never lowering a larger capacity), clears
//!   `allocatedResourceStatuses.storage` and drops every resize condition
//!   (`Resizing`, `FileSystemResizePending`, `ControllerResizeError`,
//!   `NodeResizeError`), upstream `MarkFSResizeFinished` /
//!   `MarkNodeExpansionFinishedWithRecovery`.
//! * **Failures** never touch `status.capacity` or the resize conditions
//!   on their own: a retryable error (transport, non-final gRPC code) leaves
//!   everything pending for the next attempt. Final gRPC codes follow
//!   upstream: `FAILED_PRECONDITION` never blocks the mount; in recovery
//!   mode every final error adds a `NodeResizeError` condition and an
//!   infeasible one (`INVALID_ARGUMENT` / `OUT_OF_RANGE` / `NOT_FOUND`)
//!   marks the claim `NodeResizeInfeasible` so the controller can recover.

use core::future::Future;
use std::collections::BTreeMap;
use std::time::SystemTime;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};

use crate::api::{PvObj, PvcObj, Typed, to_time};
use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes::{
    ClaimSource, CsiExpandOutcome, CsiVolume, FinalExpandError, VolumeSources, binding_mismatch,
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
    /// Nothing to expand (claim status already covers the PV, or a size is
    /// missing / unparseable).
    UpToDate,
    /// Recovery-mode resizer has not handed the claim to the node yet
    /// (`allocatedResourceStatuses.storage` is not `NodeResizePending` /
    /// `NodeResizeInProgress`): no RPC, no write, mount not blocked.
    Wait,
    /// Due, but published read-only: upstream skips it with a
    /// `FileSystemResizeFailed` warning and never blocks the mount.
    ReadOnly {
        /// Size the claim waits for.
        target_bytes: i64,
    },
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
    /// Recovery mode, claim status already at the target (RWX expansion on
    /// a further node): the claim status is not written again.
    pub status_already_updated: bool,
    /// Mark `allocatedResourceStatuses.storage = NodeResizeInProgress`
    /// before the RPC (it was `NodeResizePending`).
    pub mark_in_progress: bool,
}

fn storage_of(list: Option<&BTreeMap<String, Quantity>>) -> Option<&Quantity> {
    list.and_then(|l| l.get(STORAGE))
}

/// Bytes of a non-negative quantity that fits `i64`.
fn bytes_of(q: &Quantity) -> Option<i64> {
    q.as_bytes_i64().filter(|&b| b >= 0)
}

fn storage_resize_status(pvc: &v1::PersistentVolumeClaim) -> Option<&str> {
    pvc.status
        .allocated_resource_statuses
        .as_ref()
        .and_then(|m| m.get(STORAGE))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

/// Upstream `expandVolumeDuringMount` + `NodeExpander.runPreCheck`: what
/// node expansion `pvc` (bound to `pv`, published `read_only` or not)
/// needs. Pure.
#[must_use]
pub fn plan_node_expansion(
    pvc: &v1::PersistentVolumeClaim,
    pv: &v1::PersistentVolume,
    read_only: bool,
) -> ExpansionPlan {
    let caps = (
        storage_of(pv.spec.capacity.as_ref()),
        storage_of(pvc.status.capacity.as_ref()),
    );
    let (Some(pv_cap), Some(pvc_cap)) = caps else {
        return ExpansionPlan::UpToDate;
    };
    let (Some(pv_bytes), Some(pvc_bytes)) = (bytes_of(pv_cap), bytes_of(pvc_cap)) else {
        return ExpansionPlan::UpToDate;
    };
    if pvc_bytes >= pv_bytes {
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
            status_already_updated: false,
            mark_in_progress: false,
        });
    }
    // Recovery resizer: the allocated size is the target (the PV size if
    // the resizer did not record one).
    let (target, target_bytes) = storage_of(allocated)
        .and_then(|q| bytes_of(q).filter(|&b| b > 0).map(|b| (q, b)))
        .unwrap_or((pv_cap, pv_bytes));
    let expansion = |status_already_updated, mark_in_progress| {
        ExpansionPlan::Expand(Expansion {
            target: target.clone(),
            target_bytes,
            recovery: true,
            status_already_updated,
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
            expansion(true, false)
        } else {
            ExpansionPlan::UpToDate
        };
    }
    match status {
        Some(NODE_RESIZE_PENDING) => expansion(false, true),
        Some(NODE_RESIZE_IN_PROGRESS) => expansion(false, false),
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
/// `status.capacity.storage = size` (a larger recorded capacity is never
/// lowered), `allocatedResourceStatuses.storage` cleared (the map dropped
/// when it empties) and every resize condition removed.
#[must_use]
pub fn mark_node_expansion_finished(
    pvc: &v1::PersistentVolumeClaim,
    size: &Quantity,
) -> v1::PersistentVolumeClaim {
    let mut next = pvc.clone();
    let current = storage_of(next.status.capacity.as_ref()).and_then(bytes_of);
    let larger_recorded = current
        .zip(bytes_of(size))
        .is_some_and(|(have, want)| have > want);
    if !larger_recorded {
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

/// Upstream `MarkNodeExpansionFailedCondition` (+ `NodeResizeInfeasible`,
/// `MarkNodeExpansionInfeasible`, when `infeasible`): a `NodeResizeError`
/// condition, other resize conditions kept.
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
    /// The published PV (`read_only` includes the pod's
    /// `persistentVolumeClaim.readOnly`).
    pub csi: CsiVolume,
}

/// The pod's `persistentVolumeClaim` volumes that `sources` resolved to a
/// CSI PV (expansion candidates).
#[must_use]
pub fn claim_volumes(pod: &v1::Pod, sources: &VolumeSources) -> Vec<ClaimVolume> {
    pod.spec
        .volumes
        .iter()
        .filter_map(|v| {
            let c = v.volume_source.persistent_volume_claim.as_ref()?;
            let ClaimSource::Csi(csi) = sources.claims.get(&c.claim_name)? else {
                return None;
            };
            let mut csi = csi.clone();
            csi.read_only |= c.read_only;
            Some(ClaimVolume {
                namespace: pod.metadata.namespace.clone(),
                volume: v.name.clone(),
                claim: c.claim_name.clone(),
                csi,
            })
        })
        .collect()
}

/// What [`expand_claim_volume`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpansionReport {
    /// Nothing due.
    UpToDate,
    /// Recovery-mode resizer not ready for node expansion yet.
    Wait,
    /// Claim / PV no longer bound to the published volume: left alone.
    Skipped(String),
    /// Same target as an earlier terminal outcome (`settled`): no RPC.
    Settled {
        /// Target size.
        target_bytes: i64,
    },
    /// Read-only publication: not expanded (upstream warning, mount OK).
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
        /// `pvc/status` was updated (false: already at the target).
        status_updated: bool,
    },
}

impl ExpansionReport {
    /// Target of a terminal outcome that must not be retried for the same
    /// target (pass it back as `settled`).
    #[must_use]
    pub fn settled_target(&self) -> Option<i64> {
        match self {
            Self::ReadOnly { target_bytes }
            | Self::NotSupported { target_bytes }
            | Self::Settled { target_bytes }
            | Self::FailedPrecondition { target_bytes, .. } => Some(*target_bytes),
            _ => None,
        }
    }
}

type Bound = (v1::PersistentVolumeClaim, v1::PersistentVolume);

/// Fresh claim + PV, `Err(why)` when they are no longer the published,
/// mutually bound pair.
async fn load_bound<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    vol: &ClaimVolume,
) -> Result<core::result::Result<Bound, String>> {
    let (ns, claim) = (vol.namespace.as_str(), vol.claim.as_str());
    let pvc = match client
        .get_typed::<PvcObj>(
            ctx,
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
    let pv_name = vol.csi.pv_name.as_str();
    if pvc.spec.volume_name != pv_name {
        return Ok(Err(format!(
            "persistentvolumeclaim {ns}/{claim} is bound to {:?}, not the published {pv_name}",
            pvc.spec.volume_name
        )));
    }
    let pv = match client
        .get_typed::<PvObj>(
            ctx,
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
    if let Some(src) = &pv.spec.persistent_volume_source.csi {
        if src.driver != vol.csi.driver || src.volume_handle != vol.csi.volume_handle {
            return Ok(Err(format!(
                "persistentvolume {pv_name} is {}^{}, not the published {}^{}",
                src.driver, src.volume_handle, vol.csi.driver, vol.csi.volume_handle
            )));
        }
    }
    Ok(Ok((pvc, pv)))
}

/// `PUT …/persistentvolumeclaims/<name>/status` carrying the read
/// `resourceVersion` (`409 Conflict` on any concurrent write).
async fn put_status<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pvc: v1::PersistentVolumeClaim,
) -> Result<v1::PersistentVolumeClaim> {
    client
        .update_status(ctx, &Typed(pvc), &UpdateOptions::default())
        .await
        .map(|p: PvcObj| p.0)
        .map_err(|e| Error::api("update persistentvolumeclaim status", e))
}

/// Best-effort failure marking (upstream logs and continues when its own
/// patch fails): re-read and re-applied on conflict.
async fn mark_failed<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    mut pvc: v1::PersistentVolumeClaim,
    message: &str,
    infeasible: bool,
    now: SystemTime,
) {
    for _ in 0..MAX_ATTEMPTS {
        let next = mark_node_expansion_failed(&pvc, message, infeasible, now);
        let res = put_status(client, ctx, next).await;
        if !res.as_ref().is_err_and(Error::is_conflict) {
            return;
        }
        let fresh = client
            .get_typed::<PvcObj>(
                ctx,
                NamespaceScope::namespaced(&pvc.metadata.namespace),
                &pvc.metadata.name,
                &GetOptions::default(),
            )
            .await;
        match fresh {
            Ok(p) if p.0.metadata.uid == pvc.metadata.uid => pvc = p.0,
            _ => return,
        }
    }
}

/// Final `NodeExpandVolume` failure (upstream `NodeExpander.expandOnPlugin`
/// / `legacyCallNodeExpandOnPlugin`).
async fn on_final_error<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pvc: v1::PersistentVolumeClaim,
    x: &Expansion,
    class: FinalExpandError,
    message: String,
    now: SystemTime,
) -> Result<ExpansionReport> {
    if x.recovery {
        let infeasible = class == FinalExpandError::Infeasible;
        mark_failed(client, ctx, pvc, &message, infeasible, now).await;
    }
    if class == FinalExpandError::FailedPrecondition {
        return Ok(ExpansionReport::FailedPrecondition {
            target_bytes: x.target_bytes,
            message,
        });
    }
    Err(err(
        ErrorKind::Volume,
        format!("NodeExpandVolume to {} bytes failed: {message}", x.target_bytes),
    ))
}

/// Applies a `NodeExpandVolume` outcome to the claim; `Ok(None)` when the
/// final status write hit a `409 Conflict` (re-read and re-plan).
async fn settle<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    vol: &ClaimVolume,
    pvc: v1::PersistentVolumeClaim,
    x: &Expansion,
    outcome: CsiExpandOutcome,
    now: SystemTime,
) -> Result<Option<ExpansionReport>> {
    let target_bytes = x.target_bytes;
    match outcome {
        CsiExpandOutcome::Expanded if x.status_already_updated => {
            Ok(Some(ExpansionReport::Expanded {
                target_bytes,
                status_updated: false,
            }))
        }
        CsiExpandOutcome::Expanded => {
            let next = mark_node_expansion_finished(&pvc, &x.target);
            match put_status(client, ctx, next).await {
                Ok(_) => Ok(Some(ExpansionReport::Expanded {
                    target_bytes,
                    status_updated: true,
                })),
                Err(e) if e.is_conflict() => Ok(None),
                Err(e) => Err(e),
            }
        }
        CsiExpandOutcome::NotSupported if !x.recovery || x.status_already_updated => {
            Ok(Some(ExpansionReport::NotSupported { target_bytes }))
        }
        CsiExpandOutcome::NotSupported => Err(err(
            ErrorKind::Volume,
            format!(
                "persistentvolumeclaim {}/{} waits for node expansion but driver {} does not \
                 support NodeExpandVolume",
                vol.namespace, vol.claim, vol.csi.driver
            ),
        )),
        CsiExpandOutcome::Failed { class, message } => {
            on_final_error(client, ctx, pvc, x, class, message, now)
                .await
                .map(Some)
        }
    }
}

/// Expands one CSI-bound claim volume on this node if due
/// ([`plan_node_expansion`]) through `expand` (`required_bytes` →
/// [`CsiExpandOutcome`]) and reconciles `pvc/status` (see the module docs).
/// `settled`: target of an earlier terminal outcome for this volume
/// ([`ExpansionReport::settled_target`]), not retried while unchanged.
///
/// # Errors
/// Retryable: API failures, a persistent `409 Conflict`, retryable or
/// (non-`FAILED_PRECONDITION`) final `NodeExpandVolume` failures, or a
/// recovery-mode claim waiting for node expansion on a driver without
/// `EXPAND_VOLUME`. No `status.capacity` / condition change was made.
pub async fn expand_claim_volume<C, F, Fut>(
    client: &C,
    ctx: &RequestContext,
    vol: &ClaimVolume,
    settled: Option<i64>,
    now: SystemTime,
    mut expand: F,
) -> Result<ExpansionReport>
where
    C: RkClient,
    F: FnMut(i64) -> Fut,
    Fut: Future<Output = Result<CsiExpandOutcome>>,
{
    for _ in 0..MAX_ATTEMPTS {
        let (mut pvc, pv) = match load_bound(client, ctx, vol).await? {
            Ok(bound) => bound,
            Err(why) => return Ok(ExpansionReport::Skipped(why)),
        };
        let x = match plan_node_expansion(&pvc, &pv, vol.csi.read_only) {
            ExpansionPlan::UpToDate => return Ok(ExpansionReport::UpToDate),
            ExpansionPlan::Wait => return Ok(ExpansionReport::Wait),
            ExpansionPlan::ReadOnly { target_bytes } if settled == Some(target_bytes) => {
                return Ok(ExpansionReport::Settled { target_bytes });
            }
            ExpansionPlan::ReadOnly { target_bytes } => {
                return Ok(ExpansionReport::ReadOnly { target_bytes });
            }
            ExpansionPlan::Expand(x) => x,
        };
        if settled == Some(x.target_bytes) {
            return Ok(ExpansionReport::Settled {
                target_bytes: x.target_bytes,
            });
        }
        if x.mark_in_progress {
            match put_status(client, ctx, mark_node_expansion_in_progress(&pvc)).await {
                Ok(p) => pvc = p,
                Err(e) if e.is_conflict() => continue,
                Err(e) => return Err(e),
            }
        }
        let outcome = expand(x.target_bytes).await?;
        if let Some(report) = settle(client, ctx, vol, pvc, &x, outcome, now).await? {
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
