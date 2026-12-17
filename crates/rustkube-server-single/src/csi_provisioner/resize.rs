//! In-process resizer of the built-in driver: what the `external-resizer`
//! side-car does for a CSI driver elsewhere (kubernetes-csi
//! `external-resizer` `expandAndRecover`, with upstream v1.37's
//! `RecoverVolumeExpansionFailure` claim-status protocol).
//!
//! A `Bound` claim whose PV is this driver's, pinned to this node, bound to
//! the claim's UID, with `volumeHandle` = PV name (the reclaim guard), not
//! annotated [`ANN_STORAGE_RESIZER`] for another resizer, is resized when
//! [`decide_resize`] finds a target:
//!
//! 1. claim and PV are re-read live and re-planned; the driver's record
//!    must carry the PV and claim UIDs (the reclaim ownership proof), so a
//!    recreated or forged pair is never expanded;
//! 2. the claim `/status` is marked: `Resizing` condition,
//!    `allocatedResources.storage` = target,
//!    `allocatedResourceStatuses.storage` = `ControllerResizeInProgress`;
//! 3. `ControllerExpandVolume` raises the volume's quota (never shrinks);
//! 4. the PV's `spec.capacity.storage` is raised to the new size;
//! 5. the claim `/status` is finished: when the driver needs no node step,
//!    `status.capacity.storage` = new size and the resize status / conditions
//!    are cleared; otherwise `NodeResizePending` + `FileSystemResizePending`
//!    and the kubelet (`rk_kubelet::volume_expansion`) completes it. The
//!    success Event says whether the new size is an enforced qgroup limit
//!    or nominal (a plain directory: the capacity was nominal from
//!    provisioning on, see [`super::CLASS_DESCRIPTION`]).
//!
//! Every write carries the `resourceVersion` it read; a conflict or failure
//! is retried with backoff and resumes from the recorded
//! `ControllerResizeInProgress` target. A final driver error is recorded as
//! a `ControllerResizeError` condition; an infeasible one (`INVALID_ARGUMENT`,
//! `OUT_OF_RANGE`, `NOT_FOUND`) as `ControllerResizeInfeasible`, retried only
//! once the request changes. Admission (`PersistentVolumeClaimResize`)
//! already requires the class's `allowVolumeExpansion`, like upstream the
//! resizer does not re-check it.

use std::cmp::Ordering;

use rk_api_core::PersistentVolumeClaimCondition;
use rk_csi_local::proto::{ControllerExpandVolumeRequest, ControllerExpandVolumeResponse};
use rk_csi_node::Code;
pub use rk_volume_binding::ANN_PRE_RESIZE_CAPACITY;
use rk_volume_binding::{remove_annotation, set_annotation};

use super::{
    BTreeMap, CapacityRange, ClientError, DRIVER_NAME, Format, GetOptions, Kube, NamespaceScope,
    NodeOwnership, PersistentVolume, PersistentVolumeClaim, Provisioner, Quantity, RkClient, Time,
    UpdateOptions, annotation, claim_ref, client_msg, now, pv_node_ownership,
};

/// Claim annotation naming the resizer that must expand it (upstream
/// `volume.kubernetes.io/storage-resizer`).
pub const ANN_STORAGE_RESIZER: &str = "volume.kubernetes.io/storage-resizer";
const STORAGE: &str = "storage";
const COND_RESIZING: &str = "Resizing";
const COND_FS_RESIZE_PENDING: &str = "FileSystemResizePending";
const COND_CONTROLLER_RESIZE_ERROR: &str = "ControllerResizeError";
const COND_NODE_RESIZE_ERROR: &str = "NodeResizeError";
/// `allocatedResourceStatuses` values (upstream `ClaimResourceStatus`).
pub const CONTROLLER_RESIZE_IN_PROGRESS: &str = "ControllerResizeInProgress";
/// See [`CONTROLLER_RESIZE_IN_PROGRESS`].
pub const CONTROLLER_RESIZE_INFEASIBLE: &str = "ControllerResizeInfeasible";
/// See [`CONTROLLER_RESIZE_IN_PROGRESS`].
pub const NODE_RESIZE_PENDING: &str = "NodeResizePending";
const RESIZE_CONDITIONS: [&str; 4] = [
    COND_RESIZING,
    COND_FS_RESIZE_PENDING,
    COND_CONTROLLER_RESIZE_ERROR,
    COND_NODE_RESIZE_ERROR,
];

/// A resize the built-in driver owes a claim.
#[derive(Debug, Clone)]
pub struct ResizePlan {
    /// Requested size, as recorded in `allocatedResources`.
    pub target: Quantity,
    /// `target` in bytes (CSI `required_bytes`).
    pub bytes: i64,
}

fn storage_of(m: Option<&BTreeMap<String, Quantity>>) -> Option<&Quantity> {
    m.and_then(|m| m.get(STORAGE))
}

fn resize_status(pvc: &PersistentVolumeClaim) -> Option<&str> {
    pvc.status
        .allocated_resource_statuses
        .as_ref()
        .and_then(|s| s.get(STORAGE))
        .map(String::as_str)
}

/// Decides whether `pvc`, bound to `pv`, needs `ControllerExpandVolume` from
/// this node's driver (`None` = not ours, or nothing to do).
#[must_use]
pub fn decide_resize(
    pvc: &PersistentVolumeClaim,
    pv: &PersistentVolume,
    node: &str,
) -> Option<ResizePlan> {
    if pvc.status.phase != "Bound" || pvc.spec.volume_name != pv.metadata.name {
        return None;
    }
    let csi = pv.spec.persistent_volume_source.csi.as_deref()?;
    if csi.driver != DRIVER_NAME || csi.volume_handle != pv.metadata.name {
        return None;
    }
    if annotation(&pvc.metadata, ANN_STORAGE_RESIZER).is_some_and(|r| r != DRIVER_NAME) {
        return None;
    }
    let bound = pv.spec.claim_ref.as_deref().is_some_and(|r| {
        r.uid == pvc.metadata.uid
            && r.namespace == pvc.metadata.namespace
            && r.name == pvc.metadata.name
    });
    if !bound || pv_node_ownership(pv, node) != NodeOwnership::ExclusiveLocal {
        return None;
    }
    let spec = storage_of(pvc.spec.resources.requests.as_ref())?;
    let allocated = storage_of(pvc.status.allocated_resources.as_ref());
    let above_status = |q: &Quantity| {
        storage_of(pvc.status.capacity.as_ref()).is_none_or(|c| q.cmp(c) == Ordering::Greater)
    };
    let target = match resize_status(pvc) {
        // Resume the recorded attempt (upstream: `allocatedResources` wins).
        Some(CONTROLLER_RESIZE_IN_PROGRESS) => allocated.unwrap_or(spec),
        // Retried only for a changed request (upstream recovery).
        Some(CONTROLLER_RESIZE_INFEASIBLE) => {
            if allocated.is_some_and(|a| a.cmp(spec) == Ordering::Equal) || !above_status(spec) {
                return None;
            }
            spec
        }
        // Node-side states: the kubelet's turn.
        Some(_) => return None,
        None => {
            if !above_status(spec) {
                return None;
            }
            spec
        }
    };
    let bytes = target.as_bytes_i64().filter(|b| *b > 0)?;
    Some(ResizePlan {
        target: target.clone(),
        bytes,
    })
}

/// Upstream `MergeResizeConditionsOfPVC`: non-resize conditions are always
/// kept; a resize condition named in `conds` replaces the old one (keeping
/// its transition time when the status is unchanged); other resize
/// conditions survive only with `keep_old`.
fn set_resize_conditions(
    pvc: &mut PersistentVolumeClaim,
    conds: &[PersistentVolumeClaimCondition],
    keep_old: bool,
) {
    let old = std::mem::take(&mut pvc.status.conditions);
    let mut used = vec![false; conds.len()];
    let mut out = Vec::with_capacity(old.len() + conds.len());
    for c in old {
        if !RESIZE_CONDITIONS.contains(&c.type_.as_str()) {
            out.push(c);
            continue;
        }
        if let Some((new, slot)) = conds
            .iter()
            .zip(used.iter_mut())
            .find(|(n, _)| n.type_ == c.type_)
        {
            *slot = true;
            let mut merged = new.clone();
            if merged.status == c.status {
                merged.last_transition_time = c.last_transition_time;
            }
            out.push(merged);
        } else if keep_old {
            out.push(c);
        }
    }
    for (new, used) in conds.iter().zip(used) {
        if !used {
            out.push(new.clone());
        }
    }
    pvc.status.conditions = out;
}

fn condition(type_: &str, message: String, t: &Time) -> PersistentVolumeClaimCondition {
    PersistentVolumeClaimCondition {
        type_: type_.to_owned(),
        status: "True".to_owned(),
        last_probe_time: *t,
        last_transition_time: *t,
        message,
        ..PersistentVolumeClaimCondition::default()
    }
}

fn set_resize_status(pvc: &mut PersistentVolumeClaim, state: Option<&str>) {
    let statuses = pvc
        .status
        .allocated_resource_statuses
        .get_or_insert_with(BTreeMap::new);
    match state {
        Some(s) => {
            statuses.insert(STORAGE.to_owned(), s.to_owned());
        }
        None => {
            statuses.remove(STORAGE);
        }
    }
    if statuses.is_empty() {
        pvc.status.allocated_resource_statuses = None;
    }
}

/// Step 2: upstream `markControllerResizeInProgress`.
#[must_use]
pub fn mark_in_progress(
    pvc: &PersistentVolumeClaim,
    plan: &ResizePlan,
    t: &Time,
) -> PersistentVolumeClaim {
    let mut next = pvc.clone();
    next.status
        .allocated_resources
        .get_or_insert_with(BTreeMap::new)
        .insert(STORAGE.to_owned(), plan.target.clone());
    set_resize_status(&mut next, Some(CONTROLLER_RESIZE_IN_PROGRESS));
    set_resize_conditions(
        &mut next,
        &[condition(COND_RESIZING, String::new(), t)],
        false,
    );
    next
}

/// Step 5: upstream `markControllerExpansionFinished` /
/// `markForPendingNodeExpansion`.
#[must_use]
pub fn mark_finished(
    pvc: &PersistentVolumeClaim,
    size: &Quantity,
    node_expansion_required: bool,
    t: &Time,
) -> PersistentVolumeClaim {
    let mut next = pvc.clone();
    if node_expansion_required {
        set_resize_status(&mut next, Some(NODE_RESIZE_PENDING));
        set_resize_conditions(
            &mut next,
            &[condition(
                COND_FS_RESIZE_PENDING,
                "Waiting for user to (re-)start a pod to finish file system resize of volume on node."
                    .to_owned(),
                t,
            )],
            true,
        );
    } else {
        next.status
            .capacity
            .get_or_insert_with(BTreeMap::new)
            .insert(STORAGE.to_owned(), size.clone());
        set_resize_status(&mut next, None);
        set_resize_conditions(&mut next, &[], false);
    }
    next
}

/// A failed `ControllerExpandVolume`: upstream `markControllerExpansionFailed`.
#[must_use]
pub fn mark_failed(
    pvc: &PersistentVolumeClaim,
    code: Code,
    message: &str,
    t: &Time,
) -> PersistentVolumeClaim {
    let mut next = pvc.clone();
    if matches!(
        code,
        Code::InvalidArgument | Code::OutOfRange | Code::NotFound
    ) {
        set_resize_status(&mut next, Some(CONTROLLER_RESIZE_INFEASIBLE));
    }
    set_resize_conditions(
        &mut next,
        &[condition(
            COND_CONTROLLER_RESIZE_ERROR,
            format!(
                "resize volume {:?} by resizer {DRIVER_NAME:?} failed: {message}",
                pvc.spec.volume_name
            ),
            t,
        )],
        false,
    );
    next
}

/// Whether no node filesystem resize remains due: the claim records at
/// least both its request and the PV capacity.
#[must_use]
pub fn is_node_expand_complete(pvc: &PersistentVolumeClaim, pv: &PersistentVolume) -> bool {
    let (Some(cap), Some(req), Some(pv_cap)) = (
        storage_of(pvc.status.capacity.as_ref()),
        storage_of(pvc.spec.resources.requests.as_ref()),
        storage_of(pv.spec.capacity.as_ref()),
    ) else {
        return false;
    };
    cap.cmp(req) != Ordering::Less && cap.cmp(pv_cap) != Ordering::Less
}

/// The PV update for a resize: raises `spec.capacity.storage` to `size` as
/// needed and, when `node_expansion_required`, records `old_size` in
/// [`ANN_PRE_RESIZE_CAPACITY`] if the PV does not carry it yet (upstream
/// external-resizer `updatePVCapacity`). `None` when nothing changes.
#[must_use]
pub fn pv_growth_update(
    pv: &PersistentVolume,
    size: &Quantity,
    old_size: &Quantity,
    node_expansion_required: bool,
) -> Option<PersistentVolume> {
    let pv_size = storage_of(pv.spec.capacity.as_ref());
    let needs_grow = pv_size.is_none_or(|c| c.cmp(size) == Ordering::Less);
    let needs_annotation =
        node_expansion_required && annotation(&pv.metadata, ANN_PRE_RESIZE_CAPACITY).is_none();
    if !needs_grow && !needs_annotation {
        return None;
    }
    let mut next = pv.clone();
    if needs_grow {
        next.spec
            .capacity
            .get_or_insert_with(BTreeMap::new)
            .insert(STORAGE.to_owned(), size.clone());
    }
    if needs_annotation {
        set_annotation(
            &mut next.metadata,
            ANN_PRE_RESIZE_CAPACITY,
            old_size.as_str(),
        );
    }
    Some(next)
}

/// `pv` with [`ANN_PRE_RESIZE_CAPACITY`] removed (`None` when absent).
#[must_use]
pub fn without_pre_resize_capacity(pv: &PersistentVolume) -> Option<PersistentVolume> {
    annotation(&pv.metadata, ANN_PRE_RESIZE_CAPACITY)?;
    let mut next = pv.clone();
    remove_annotation(&mut next.metadata, ANN_PRE_RESIZE_CAPACITY);
    Some(next)
}

/// Whether the resizer must remove [`ANN_PRE_RESIZE_CAPACITY`] from the PV:
/// this node's bound volume, the claim's node expansion complete, and the
/// annotation still present (upstream csi-resizer `syncHandler`).
#[must_use]
pub fn pre_resize_cleanup_needed(
    pvc: &PersistentVolumeClaim,
    pv: &PersistentVolume,
    node: &str,
) -> bool {
    if pvc.status.phase != "Bound" || pvc.spec.volume_name != pv.metadata.name {
        return false;
    }
    let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() else {
        return false;
    };
    if csi.driver != DRIVER_NAME || csi.volume_handle != pv.metadata.name {
        return false;
    }
    let bound = pv.spec.claim_ref.as_deref().is_some_and(|r| {
        r.uid == pvc.metadata.uid
            && r.namespace == pvc.metadata.namespace
            && r.name == pvc.metadata.name
    });
    if !bound || pv_node_ownership(pv, node) != NodeOwnership::ExclusiveLocal {
        return false;
    }
    annotation(&pv.metadata, ANN_PRE_RESIZE_CAPACITY).is_some() && is_node_expand_complete(pvc, pv)
}

/// The `VolumeResizeSuccessful` message: says whether the new size is an
/// enforced quota or only nominal (a directory without a qgroup limit).
#[must_use]
pub fn success_message(size: &Quantity, quota_enforced: bool) -> String {
    if quota_enforced {
        format!("Resize volume succeeded: quota limit raised to {size}")
    } else {
        format!(
            "Resize volume succeeded: capacity {size} is nominal, the volume's backing \
             directory has no enforced quota"
        )
    }
}

impl<C: RkClient + Clone + Send + Sync + 'static> Provisioner<C> {
    async fn write_claim_status(
        &self,
        pvc: PersistentVolumeClaim,
    ) -> Result<PersistentVolumeClaim, ClientError> {
        self.client
            .update_status(&self.ctx, &Kube::new(pvc), &UpdateOptions::default())
            .await
            .map(|k| k.0)
    }

    /// Runs one resize attempt for the cached claim `pvc` (see the module
    /// docs); failures are reported on the claim and retried with backoff.
    pub(super) async fn resize(&mut self, pvc: &PersistentVolumeClaim, key: &str) {
        match self.try_resize(pvc).await {
            Ok(()) => self.retries.succeeded(key),
            Err(msg) => {
                self.warn(key, claim_ref(pvc), "VolumeResizeFailed", msg)
                    .await;
            }
        }
    }

    /// One attempt: `Ok` when the claim is expanded or needs nothing from us,
    /// `Err(message)` for a failure to report on the claim and retry.
    async fn try_resize(&self, pvc: &PersistentVolumeClaim) -> Result<(), String> {
        let Some((live, pv)) = self.load(pvc).await? else {
            return Ok(());
        };
        let Some(plan) = decide_resize(&live, &pv, &self.node) else {
            return Ok(());
        };
        self.reconcile_rebound_pv_owner(&pv).await?;
        let owned = self.driver.volume(&pv.metadata.name).is_some_and(|rec| {
            rec.pv_uid.as_deref() == Some(pv.metadata.uid.as_str())
                && rec.claim_uid.as_deref() == Some(live.metadata.uid.as_str())
        });
        if !owned {
            let msg = format!(
                "refusing to expand volume {:?}: driver record lacks matching committed \
                 PV/claim ownership proof",
                pv.metadata.name
            );
            return Err(msg);
        }
        let (ns, name) = (&pvc.metadata.namespace, &pvc.metadata.name);
        let marked = mark_in_progress(&live, &plan, &now());
        let live = if marked.status == live.status {
            live
        } else {
            self.write_claim_status(marked).await.map_err(|e| {
                let what = format!("mark PersistentVolumeClaim {ns}/{name} resizing");
                client_msg(&what, &e)
            })?
        };
        self.event(
            claim_ref(&live),
            "Normal",
            "Resizing",
            format!("External resizer is resizing volume {}", pv.metadata.name),
        )
        .await;
        let old_size = storage_of(live.status.capacity.as_ref())
            .cloned()
            .unwrap_or_default();
        let resp = self.expand_on_driver(&live, &pv, &plan).await?;
        let size = Quantity::new(resp.capacity_bytes.max(plan.bytes), Format::BinarySI);
        self.grow_pv(&pv, &size, &old_size, resp.node_expansion_required)
            .await?;
        let finished = mark_finished(&live, &size, resp.node_expansion_required, &now());
        self.write_claim_status(finished).await.map_err(|e| {
            let what = format!("finish resize of PersistentVolumeClaim {ns}/{name}");
            client_msg(&what, &e)
        })?;
        let enforced = self
            .driver
            .volume(&pv.metadata.name)
            .is_some_and(|r| r.quota_enforced);
        self.event(
            claim_ref(&live),
            "Normal",
            "VolumeResizeSuccessful",
            success_message(&size, enforced),
        )
        .await;
        Ok(())
    }

    /// Live claim (same UID as the cached one) and its bound PV; `None` when
    /// either is gone or the claim was recreated.
    async fn load(
        &self,
        pvc: &PersistentVolumeClaim,
    ) -> Result<Option<(PersistentVolumeClaim, PersistentVolume)>, String> {
        let (ns, name) = (&pvc.metadata.namespace, &pvc.metadata.name);
        let live = match self.get_claim(ns, name).await {
            Ok(c) if c.metadata.uid == pvc.metadata.uid => c,
            Ok(_) => return Ok(None),
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => {
                return Err(client_msg(
                    &format!("get PersistentVolumeClaim {ns}/{name}"),
                    &e,
                ));
            }
        };
        match self
            .client
            .get_typed::<Kube<PersistentVolume>>(
                &self.ctx,
                NamespaceScope::Cluster,
                &live.spec.volume_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(pv) => Ok(Some((live, pv.0))),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(client_msg(
                &format!("get PersistentVolume {}", live.spec.volume_name),
                &e,
            )),
        }
    }

    /// `ControllerExpandVolume` on the built-in driver (off the async
    /// runtime); a driver error is also recorded on the claim's status.
    async fn expand_on_driver(
        &self,
        live: &PersistentVolumeClaim,
        pv: &PersistentVolume,
        plan: &ResizePlan,
    ) -> Result<ControllerExpandVolumeResponse, String> {
        let req = ControllerExpandVolumeRequest {
            volume_id: pv.metadata.name.clone(),
            capacity_range: Some(CapacityRange {
                required_bytes: plan.bytes,
                limit_bytes: 0,
            }),
            ..ControllerExpandVolumeRequest::default()
        };
        let driver = self.driver.clone();
        match tokio::task::spawn_blocking(move || driver.controller_expand_volume(&req)).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(status)) => {
                let failed = mark_failed(live, status.code(), status.message(), &now());
                // Best effort: the next attempt rewrites it.
                drop(self.write_claim_status(failed).await);
                Err(format!(
                    "resize volume {:?} failed: {}",
                    pv.metadata.name,
                    status.message()
                ))
            }
            Err(e) => Err(format!(
                "resize volume {:?}: worker failed: {e}",
                pv.metadata.name
            )),
        }
    }

    /// Raises the PV's `spec.capacity` to `size` unless it already holds at
    /// least that much, and records `old_size` in
    /// [`ANN_PRE_RESIZE_CAPACITY`] when `node_expansion_required`.
    async fn grow_pv(
        &self,
        pv: &PersistentVolume,
        size: &Quantity,
        old_size: &Quantity,
        node_expansion_required: bool,
    ) -> Result<(), String> {
        let Some(grown) = pv_growth_update(pv, size, old_size, node_expansion_required) else {
            return Ok(());
        };
        self.client
            .update_typed(&self.ctx, &Kube::new(grown), &UpdateOptions::default())
            .await
            .map(drop)
            .map_err(|e| {
                client_msg(
                    &format!("update PersistentVolume {} capacity", pv.metadata.name),
                    &e,
                )
            })
    }

    /// Removes [`ANN_PRE_RESIZE_CAPACITY`] from a bound PV once node
    /// expansion is complete (upstream csi-resizer `syncHandler`).
    pub(super) async fn cleanup_pre_resize(&mut self, pvc: &PersistentVolumeClaim, key: &str) {
        match self.try_cleanup_pre_resize(pvc).await {
            Ok(()) => self.retries.succeeded(key),
            Err(msg) => {
                self.warn(key, claim_ref(pvc), "VolumeResizeFailed", msg)
                    .await;
            }
        }
    }

    async fn try_cleanup_pre_resize(&self, pvc: &PersistentVolumeClaim) -> Result<(), String> {
        let Some((live, pv)) = self.load(pvc).await? else {
            return Ok(());
        };
        if !pre_resize_cleanup_needed(&live, &pv, &self.node) {
            return Ok(());
        }
        let Some(next) = without_pre_resize_capacity(&pv) else {
            return Ok(());
        };
        self.client
            .update_typed(&self.ctx, &Kube::new(next), &UpdateOptions::default())
            .await
            .map(drop)
            .map_err(|e| {
                client_msg(
                    &format!(
                        "remove {ANN_PRE_RESIZE_CAPACITY} from PersistentVolume {}",
                        pv.metadata.name
                    ),
                    &e,
                )
            })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rk_api_core::{
        CSIPersistentVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
        ObjectReference, PersistentVolumeSource, VolumeNodeAffinity,
    };

    const NODE: &str = "n1";

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).unwrap()
    }

    fn sized(s: &str) -> Option<BTreeMap<String, Quantity>> {
        Some(BTreeMap::from([(STORAGE.to_owned(), q(s))]))
    }

    fn pair(req: &str, cap: &str) -> (PersistentVolumeClaim, PersistentVolume) {
        let mut c = PersistentVolumeClaim::default();
        c.metadata.namespace = "ns".to_owned();
        c.metadata.name = "data".to_owned();
        c.metadata.uid = "claim-uid".to_owned();
        c.spec.volume_name = "pvc-claim-uid".to_owned();
        c.spec.resources.requests = sized(req);
        c.status.phase = "Bound".to_owned();
        c.status.capacity = sized(cap);
        let mut pv = PersistentVolume::default();
        pv.metadata.name = "pvc-claim-uid".to_owned();
        pv.spec.capacity = sized(cap);
        pv.spec.persistent_volume_source = PersistentVolumeSource {
            csi: Some(Box::new(CSIPersistentVolumeSource {
                driver: DRIVER_NAME.to_owned(),
                volume_handle: "pvc-claim-uid".to_owned(),
                ..CSIPersistentVolumeSource::default()
            })),
            ..PersistentVolumeSource::default()
        };
        pv.spec.claim_ref = Some(Box::new(ObjectReference {
            namespace: "ns".to_owned(),
            name: "data".to_owned(),
            uid: "claim-uid".to_owned(),
            ..ObjectReference::default()
        }));
        pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: "kubernetes.io/hostname".to_owned(),
                        operator: "In".to_owned(),
                        values: vec![NODE.to_owned()],
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
        }));
        (c, pv)
    }

    fn target(c: &PersistentVolumeClaim, pv: &PersistentVolume) -> Option<i64> {
        decide_resize(c, pv, NODE).map(|p| p.bytes)
    }

    #[test]
    fn only_a_grown_claim_of_our_local_volume_is_resized() {
        let (c, pv) = pair("2Gi", "1Gi");
        assert_eq!(target(&c, &pv), Some(2 << 30));
        let (same, pv1) = pair("1Gi", "1Gi");
        assert_eq!(target(&same, &pv1), None, "not grown");
        assert_eq!(
            decide_resize(&c, &pv, "n2").map(|p| p.bytes),
            None,
            "other node"
        );
        let mut other = pv.clone();
        if let Some(csi) = other.spec.persistent_volume_source.csi.as_mut() {
            csi.driver = "ebs.csi.aws.com".to_owned();
        }
        assert_eq!(target(&c, &other), None, "other driver");
        let mut forged = pv.clone();
        if let Some(csi) = forged.spec.persistent_volume_source.csi.as_mut() {
            csi.volume_handle = "pvc-someone-else".to_owned();
        }
        assert_eq!(target(&c, &forged), None, "handle != PV name");
        let mut rebound = pv.clone();
        if let Some(r) = rebound.spec.claim_ref.as_mut() {
            r.uid = "old-claim".to_owned();
        }
        assert_eq!(target(&c, &rebound), None, "claimRef UID");
        let mut pending = c.clone();
        pending.status.phase = "Pending".to_owned();
        assert_eq!(target(&pending, &pv), None, "not bound");
        let mut foreign = c;
        foreign.metadata.annotations = Some(BTreeMap::from([(
            ANN_STORAGE_RESIZER.to_owned(),
            "other.csi".to_owned(),
        )]));
        assert_eq!(target(&foreign, &pv), None, "another resizer");
    }

    #[test]
    fn resize_status_protocol_table() {
        let (base, pv) = pair("3Gi", "1Gi");
        let with = |state: &str, alloc: &str| {
            let mut c = base.clone();
            c.status.allocated_resources = sized(alloc);
            c.status.allocated_resource_statuses =
                Some(BTreeMap::from([(STORAGE.to_owned(), state.to_owned())]));
            c
        };
        // Resume at the recorded target, even when the request moved on.
        assert_eq!(
            target(&with(CONTROLLER_RESIZE_IN_PROGRESS, "2Gi"), &pv),
            Some(2 << 30)
        );
        // Infeasible: only a changed request is retried.
        assert_eq!(
            target(&with(CONTROLLER_RESIZE_INFEASIBLE, "3Gi"), &pv),
            None
        );
        assert_eq!(
            target(&with(CONTROLLER_RESIZE_INFEASIBLE, "9Gi"), &pv),
            Some(3 << 30)
        );
        // Node-side states are the kubelet's.
        for s in [
            NODE_RESIZE_PENDING,
            "NodeResizeInProgress",
            "NodeResizeInfeasible",
        ] {
            assert_eq!(target(&with(s, "3Gi"), &pv), None, "{s}");
        }
    }

    #[test]
    fn status_transitions_follow_upstream() {
        let (c, _) = pair("2Gi", "1Gi");
        let t = Time::from_unix_seconds(100);
        let plan = ResizePlan {
            target: q("2Gi"),
            bytes: 2 << 30,
        };
        let marked = mark_in_progress(&c, &plan, &t);
        assert_eq!(resize_status(&marked), Some(CONTROLLER_RESIZE_IN_PROGRESS));
        assert_eq!(
            storage_of(marked.status.allocated_resources.as_ref()),
            Some(&q("2Gi"))
        );
        assert_eq!(marked.status.conditions.len(), 1);
        assert_eq!(marked.status.conditions[0].type_, COND_RESIZING);
        let done = mark_finished(&marked, &q("2Gi"), false, &t);
        assert_eq!(storage_of(done.status.capacity.as_ref()), Some(&q("2Gi")));
        assert_eq!(done.status.allocated_resource_statuses, None);
        assert!(done.status.conditions.is_empty());
        assert_eq!(
            storage_of(done.status.allocated_resources.as_ref()),
            Some(&q("2Gi"))
        );
        let node = mark_finished(&marked, &q("2Gi"), true, &t);
        assert_eq!(resize_status(&node), Some(NODE_RESIZE_PENDING));
        assert_eq!(storage_of(node.status.capacity.as_ref()), Some(&q("1Gi")));
        assert!(
            node.status
                .conditions
                .iter()
                .any(|c| c.type_ == COND_FS_RESIZE_PENDING)
        );
        assert!(
            node.status
                .conditions
                .iter()
                .any(|c| c.type_ == COND_RESIZING),
            "upstream keeps existing resize conditions when marking node expansion pending"
        );
        let failed = mark_failed(&marked, Code::OutOfRange, "pool full", &t);
        assert_eq!(resize_status(&failed), Some(CONTROLLER_RESIZE_INFEASIBLE));
        assert_eq!(
            failed.status.conditions[0].type_,
            COND_CONTROLLER_RESIZE_ERROR
        );
        let retry = mark_failed(&marked, Code::Unavailable, "busy", &t);
        assert_eq!(resize_status(&retry), Some(CONTROLLER_RESIZE_IN_PROGRESS));

        // Non-target conditions survive both completion branches.
        let mut with_custom = c;
        with_custom.status.conditions = vec![
            condition(COND_RESIZING, String::new(), &t),
            condition("Custom", "keep".to_owned(), &t),
        ];
        let finished = mark_finished(&with_custom, &q("2Gi"), false, &t);
        assert_eq!(finished.status.conditions.len(), 1);
        assert_eq!(finished.status.conditions[0].type_, "Custom");
        let pending = mark_finished(&with_custom, &q("2Gi"), true, &t);
        assert!(
            pending
                .status
                .conditions
                .iter()
                .any(|c| c.type_ == "Custom")
        );
    }

    #[test]
    fn pre_resize_capacity_is_recorded_and_cleaned_up() {
        let (c, pv) = pair("2Gi", "1Gi");
        let grown = pv_growth_update(&pv, &q("2Gi"), &q("1Gi"), true).expect("grow");
        assert_eq!(storage_of(grown.spec.capacity.as_ref()), Some(&q("2Gi")));
        assert_eq!(
            annotation(&grown.metadata, ANN_PRE_RESIZE_CAPACITY),
            Some("1Gi")
        );
        // Existing pre-resize capacity is never overwritten.
        let kept = pv_growth_update(&grown, &q("3Gi"), &q("2Gi"), true).expect("grow again");
        assert_eq!(storage_of(kept.spec.capacity.as_ref()), Some(&q("3Gi")));
        assert_eq!(
            annotation(&kept.metadata, ANN_PRE_RESIZE_CAPACITY),
            Some("1Gi")
        );
        // No annotation without a node step.
        let inline = pv_growth_update(&pv, &q("2Gi"), &q("1Gi"), false).expect("grow");
        assert_eq!(annotation(&inline.metadata, ANN_PRE_RESIZE_CAPACITY), None);
        assert!(pv_growth_update(&pv, &q("1Gi"), &q("1Gi"), false).is_none());

        let cleaned = without_pre_resize_capacity(&grown).expect("removed");
        assert_eq!(annotation(&cleaned.metadata, ANN_PRE_RESIZE_CAPACITY), None);
        assert!(without_pre_resize_capacity(&pv).is_none());

        let mut complete = c;
        complete.status.capacity = sized("2Gi");
        complete.spec.resources.requests = sized("2Gi");
        let mut complete_pv = grown;
        complete_pv.spec.capacity = sized("2Gi");
        assert!(is_node_expand_complete(&complete, &complete_pv));
        assert!(pre_resize_cleanup_needed(&complete, &complete_pv, NODE));
        assert!(!pre_resize_cleanup_needed(&complete, &complete_pv, "n2"));
        let mut short = complete.clone();
        short.status.capacity = sized("1Gi");
        assert!(!is_node_expand_complete(&short, &complete_pv));
        assert!(!pre_resize_cleanup_needed(&short, &complete_pv, NODE));
        let mut no_ann = complete_pv.clone();
        no_ann.metadata.annotations = None;
        assert!(!pre_resize_cleanup_needed(&complete, &no_ann, NODE));
        let mut wrong_uid = complete_pv;
        if let Some(r) = wrong_uid.spec.claim_ref.as_mut() {
            r.uid = "other-uid".to_owned();
        }
        assert!(!pre_resize_cleanup_needed(&complete, &wrong_uid, NODE));
    }

    #[test]
    fn success_event_never_claims_an_unenforced_quota() {
        assert_eq!(
            success_message(&q("2Gi"), true),
            "Resize volume succeeded: quota limit raised to 2Gi"
        );
        let nominal = success_message(&q("2Gi"), false);
        assert!(nominal.contains("2Gi is nominal"), "{nominal}");
        assert!(!nominal.contains("quota limit raised"), "{nominal}");
    }
}
