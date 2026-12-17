//! `VolumeBinding` + `NodeVolumeLimits` scheduler plugins (Track 05 ×
//! Track 09) over the shared [`rk_volume_binding`] library.
//!
//! * [`VolumeState`]: the informer-fed [`VolumeBinder`] (PVC / PV assume
//!   caches, StorageClasses, CSINodes, CSIDrivers, CSIStorageCapacities,
//!   per-node pod volume usage) plus node labels.
//! * [`VolumeFilter`]: the statically dispatched kernel
//!   [`NodeExtension`] — `NodeVolumeLimits` then `VolumeBinding` Filter for
//!   every node that passed `NodeResourcesFit`, memoizing each node's
//!   [`PodVolumes`] for Reserve, plus the weighted `VolumeBinding` Score.
//! * [`bind_pod_volumes`]: the async PreBind — persists the reserved
//!   [`BindPlan`] entries it owns (PV `claimRef` + `bound-by-controller`,
//!   PVC `volume.kubernetes.io/selected-node`) with `resourceVersion`
//!   preconditions, then polls until the PV controller / provisioner
//!   completed every binding (`checkBindings` against the node's
//!   **current** labels, re-read on every pass), failing (→ Unreserve +
//!   retry) when a binding can no longer complete, a provisioned claim's
//!   latched PV `(name, uid)` changed, a claim already `Bound` at Reserve
//!   no longer is (or its PV no longer admits the node), the node
//!   vanished, or `bind_timeout` expires — the whole write-and-poll
//!   operation (every API call included) runs under one
//!   `timeout_at(deadline)`, with an absurd `bind_timeout` clamped to
//!   [`MAX_BIND_TIMEOUT`] (never "no deadline").
//!
//! Storage informer events pass a per-kind `(uid, resourceVersion)` tracker
//! whose floor is sealed at each kind's seed list `resourceVersion`, so a
//! startup replay never regresses the seeded snapshot.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_meta::ObjectMeta;
use rk_client_api::{
    GetOptions, NamespaceScope, PatchBody, PatchOptions, RequestContext, RkClient,
};
use rk_informer::InformerEvent;
use rk_scheduler_core::{ExtVerdict, FailReason, NodeExtension, NodeId};
use rk_volume_binding::{
    ANN_BOUND_BY_CONTROLLER, ANN_SELECTED_NODE, BindPlan, BindingCheck, ConflictReasons, NodeView,
    PodClaims, PodVolumes, ProvisionLatch, VolumeBinder, VolumeLimitViolation, annotation,
    check_bound_claim, check_provisioned_claim, check_static_binding, claim_class,
    claim_wants_default_class, pv_class,
};

use crate::objects::{
    CsiDriverObject, CsiNodeObject, CsiStorageCapacityObject, NodeObject, PvObject, PvcObject,
    StorageClassObject, VolumeAttachmentObject,
};
use crate::queue::ClusterEvent;
use crate::rv::{LOW_CARDINALITY_TOMBSTONES, RvTracker};

/// `VolumeBindingArgs` (+ the score weight of the default profile entry).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VolumeBindingOptions {
    /// `bindTimeoutSeconds` (default 600 s): how long PreBind waits for the
    /// PV controller / provisioner to complete the bindings.
    pub bind_timeout: Duration,
    /// PreBind completion poll period (upstream: 1 s).
    pub poll_interval: Duration,
    /// `VolumeBinding` Score weight (default `0`: upstream only scores with
    /// the `StorageCapacityScoring` gate, which is off by default).
    pub score_weight: i64,
}

impl Default for VolumeBindingOptions {
    fn default() -> Self {
        Self {
            bind_timeout: Duration::from_secs(600),
            poll_interval: Duration::from_secs(1),
            score_weight: 0,
        }
    }
}

/// A storage informer event (one variant per watched kind).
#[derive(Clone, Debug)]
pub enum VolumeEvent {
    /// `PersistentVolumeClaim`.
    Pvc(InformerEvent<PvcObject>),
    /// `PersistentVolume`.
    Pv(InformerEvent<PvObject>),
    /// `StorageClass`.
    StorageClass(InformerEvent<StorageClassObject>),
    /// `CSINode`.
    CsiNode(InformerEvent<CsiNodeObject>),
    /// `CSIDriver`.
    CsiDriver(InformerEvent<CsiDriverObject>),
    /// `CSIStorageCapacity`.
    Capacity(InformerEvent<CsiStorageCapacityObject>),
    /// `VolumeAttachment`.
    Attachment(InformerEvent<VolumeAttachmentObject>),
}

/// The storage kind of a [`VolumeEvent`] (one `resourceVersion` floor each).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum VolumeKind {
    /// `PersistentVolumeClaim`.
    Pvc,
    /// `PersistentVolume`.
    Pv,
    /// `StorageClass`.
    StorageClass,
    /// `CSINode`.
    CsiNode,
    /// `CSIDriver`.
    CsiDriver,
    /// `CSIStorageCapacity`.
    Capacity,
    /// `VolumeAttachment`.
    Attachment,
}

fn split<T>(ev: &InformerEvent<T>) -> (&Arc<T>, bool) {
    match ev {
        InformerEvent::Deleted(o) => (o, true),
        InformerEvent::Added(o)
        | InformerEvent::Resync(o)
        | InformerEvent::Modified { new: o, .. } => (o, false),
    }
}

fn split_owned<T>(ev: InformerEvent<T>) -> (Arc<T>, bool) {
    match ev {
        InformerEvent::Deleted(o) => (o, true),
        InformerEvent::Added(o)
        | InformerEvent::Resync(o)
        | InformerEvent::Modified { new: o, .. } => (o, false),
    }
}

impl VolumeEvent {
    /// `(kind, metadata, is_delete)`.
    fn parts(&self) -> (VolumeKind, &ObjectMeta, bool) {
        fn p<T>(e: &InformerEvent<T>, m: fn(&T) -> &ObjectMeta) -> (&ObjectMeta, bool) {
            let (o, del) = split(e);
            (m(o), del)
        }
        let (kind, (meta, del)) = match self {
            Self::Pvc(e) => (VolumeKind::Pvc, p(e, |o| &o.0.metadata)),
            Self::Pv(e) => (VolumeKind::Pv, p(e, |o| &o.0.metadata)),
            Self::StorageClass(e) => (VolumeKind::StorageClass, p(e, |o| &o.0.metadata)),
            Self::CsiNode(e) => (VolumeKind::CsiNode, p(e, |o| &o.0.metadata)),
            Self::CsiDriver(e) => (VolumeKind::CsiDriver, p(e, |o| &o.0.metadata)),
            Self::Capacity(e) => (VolumeKind::Capacity, p(e, |o| &o.0.metadata)),
            Self::Attachment(e) => (VolumeKind::Attachment, p(e, |o| &o.0.metadata)),
        };
        (kind, meta, del)
    }
}

/// Per-kind `(uid, resourceVersion)` admission of storage events.
#[derive(Debug)]
struct VolumeRv {
    pvc: RvTracker,
    pv: RvTracker,
    class: RvTracker,
    csi_node: RvTracker,
    csi_driver: RvTracker,
    capacity: RvTracker,
    attachment: RvTracker,
}

impl Default for VolumeRv {
    fn default() -> Self {
        Self {
            pvc: RvTracker::default(),
            pv: RvTracker::default(),
            class: RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES),
            csi_node: RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES),
            csi_driver: RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES),
            capacity: RvTracker::with_max_tombstones(LOW_CARDINALITY_TOMBSTONES),
            attachment: RvTracker::default(),
        }
    }
}

impl VolumeRv {
    fn get(&mut self, kind: VolumeKind) -> &mut RvTracker {
        match kind {
            VolumeKind::Pvc => &mut self.pvc,
            VolumeKind::Pv => &mut self.pv,
            VolumeKind::StorageClass => &mut self.class,
            VolumeKind::CsiNode => &mut self.csi_node,
            VolumeKind::CsiDriver => &mut self.csi_driver,
            VolumeKind::Capacity => &mut self.capacity,
            VolumeKind::Attachment => &mut self.attachment,
        }
    }
}

/// Scheduler-side volume state.
#[derive(Debug, Default)]
pub struct VolumeState {
    binder: VolumeBinder,
    node_labels: HashMap<String, Arc<BTreeMap<String, String>>>,
    options: VolumeBindingOptions,
    rv: VolumeRv,
}

impl VolumeState {
    /// Empty state.
    #[must_use]
    pub fn new(options: VolumeBindingOptions) -> Self {
        Self {
            binder: VolumeBinder::new(),
            node_labels: HashMap::new(),
            options,
            rv: VolumeRv::default(),
        }
    }

    /// Raises `kind`'s `resourceVersion` floor to its seed list's
    /// `resourceVersion` (after the lister snapshot was applied).
    pub fn seal(&mut self, kind: VolumeKind, list_rv: &str) {
        self.rv.get(kind).seal(list_rv);
    }

    /// Options.
    #[must_use]
    pub fn options(&self) -> VolumeBindingOptions {
        self.options
    }

    /// The binder.
    #[must_use]
    pub fn binder(&self) -> &VolumeBinder {
        &self.binder
    }

    /// Mutable binder.
    pub fn binder_mut(&mut self) -> &mut VolumeBinder {
        &mut self.binder
    }

    /// Records / forgets a node's labels.
    pub fn set_node_labels(&mut self, name: &str, labels: Option<BTreeMap<String, String>>) {
        match labels {
            Some(l) => {
                self.node_labels.insert(name.to_owned(), Arc::new(l));
            }
            None => {
                self.node_labels.remove(name);
            }
        }
    }

    /// Labels of `name` (empty when unknown).
    #[must_use]
    pub fn node_labels(&self, name: &str) -> Arc<BTreeMap<String, String>> {
        self.node_labels.get(name).cloned().unwrap_or_default()
    }

    fn admit(&mut self, ev: &VolumeEvent) -> bool {
        let (kind, meta, del) = ev.parts();
        let key = if meta.namespace.is_empty() {
            meta.name.clone()
        } else {
            rk_volume_binding::pvc_key(&meta.namespace, &meta.name)
        };
        let tracker = self.rv.get(kind);
        if del {
            tracker.admit_delete(&key, &meta.uid, &meta.resource_version)
        } else {
            tracker.admit_upsert(&key, &meta.uid, &meta.resource_version)
        }
    }

    /// Applies a storage informer event; returns the cluster event that may
    /// make unschedulable pods schedulable, or `None` when the event was
    /// dropped as stale (not newer than the last applied / seeded version
    /// of its key, or a delete of another incarnation).
    pub fn apply(&mut self, ev: &VolumeEvent) -> Option<ClusterEvent> {
        self.admit(ev).then(|| self.apply_admitted(ev.clone()))
    }

    /// Owned counterpart of [`Self::apply`] that moves inner objects out of
    /// uniquely owned storeless informer `Arc`s without deep-cloning them.
    pub fn apply_owned(&mut self, ev: VolumeEvent) -> Option<ClusterEvent> {
        self.admit(&ev).then(|| self.apply_admitted(ev))
    }

    fn apply_admitted(&mut self, ev: VolumeEvent) -> ClusterEvent {
        let b = &mut self.binder;
        match ev {
            VolumeEvent::Pvc(e) => {
                let (o, del) = split_owned(e);
                if del {
                    b.remove_pvc(&o.0.metadata.namespace, &o.0.metadata.name);
                    return ClusterEvent::NONE;
                }
                b.upsert_pvc(Arc::new(Arc::unwrap_or_clone(o).0));
                ClusterEvent::PVC_CHANGE
            }
            VolumeEvent::Pv(e) => {
                let (o, del) = split_owned(e);
                if del {
                    b.remove_pv(&o.0.metadata.name);
                } else {
                    b.upsert_pv(Arc::new(Arc::unwrap_or_clone(o).0));
                }
                ClusterEvent::PV_CHANGE
            }
            VolumeEvent::StorageClass(e) => {
                let (o, del) = split_owned(e);
                if del {
                    b.set_class(&o.0.metadata.name, None);
                } else {
                    let sc = Arc::new(Arc::unwrap_or_clone(o).0);
                    b.set_class(&sc.metadata.name, Some(Arc::clone(&sc)));
                }
                ClusterEvent::STORAGE_CLASS_CHANGE
            }
            VolumeEvent::CsiNode(e) => {
                let (o, del) = split_owned(e);
                if del {
                    b.set_csi_node(&o.0.metadata.name, None);
                } else {
                    let node = Arc::new(Arc::unwrap_or_clone(o).0);
                    b.set_csi_node(&node.metadata.name, Some(Arc::clone(&node)));
                }
                ClusterEvent::CSI_NODE_CHANGE
            }
            VolumeEvent::CsiDriver(e) => {
                let (o, del) = split_owned(e);
                if del {
                    b.set_csi_driver(&o.0.metadata.name, None);
                } else {
                    let driver = Arc::new(Arc::unwrap_or_clone(o).0);
                    b.set_csi_driver(&driver.metadata.name, Some(Arc::clone(&driver)));
                }
                ClusterEvent::CSI_DRIVER_CHANGE
            }
            VolumeEvent::Capacity(e) => {
                let (o, del) = split_owned(e);
                if del {
                    let key =
                        rk_volume_binding::pvc_key(&o.0.metadata.namespace, &o.0.metadata.name);
                    b.set_capacity(&key, None);
                } else {
                    let cap = Arc::new(Arc::unwrap_or_clone(o).0);
                    let key =
                        rk_volume_binding::pvc_key(&cap.metadata.namespace, &cap.metadata.name);
                    b.set_capacity(&key, Some(cap));
                }
                ClusterEvent::CSI_CAPACITY_CHANGE
            }
            VolumeEvent::Attachment(e) => {
                let (o, del) = split_owned(e);
                b.set_attachment(&o.0.metadata.name, (!del).then_some(&o.0));
                if del {
                    ClusterEvent::VOLUME_ATTACHMENT_DELETE
                } else {
                    ClusterEvent::NONE
                }
            }
        }
    }
}

/// Maps binder reasons onto kernel [`FailReason`]s.
#[must_use]
pub fn verdict_of(reasons: ConflictReasons) -> ExtVerdict {
    const MAP: [(ConflictReasons, FailReason); 7] = [
        (
            ConflictReasons::NODE_CONFLICT,
            FailReason::VolumeNodeConflict,
        ),
        (
            ConflictReasons::BIND_CONFLICT,
            FailReason::VolumeBindConflict,
        ),
        (
            ConflictReasons::NOT_ENOUGH_SPACE,
            FailReason::VolumeNotEnoughSpace,
        ),
        (ConflictReasons::PV_NOT_EXIST, FailReason::VolumePvNotExist),
        (
            ConflictReasons::MAX_VOLUME_COUNT,
            FailReason::MaxVolumeCountExceeded,
        ),
        (ConflictReasons::VOLUME_CONFLICT, FailReason::VolumeConflict),
        (
            ConflictReasons::CSI_DRIVER_NOT_INSTALLED,
            FailReason::CsiDriverNotInstalled,
        ),
    ];
    MAP.iter()
        .filter(|(c, _)| reasons.contains(*c))
        .fold(ExtVerdict::PASS, |v, (_, r)| v.with(*r))
}

/// Memoized per-node Filter result.
#[derive(Debug)]
struct NodeEval {
    reasons: ConflictReasons,
    vols: PodVolumes,
    /// Failure-only dynamic status message (`<driver> CSI driver is not
    /// installed on the node`); never set on a feasible node.
    detail: Option<String>,
}

/// The per-cycle kernel extension for one pod with PVCs.
#[derive(Debug)]
pub struct VolumeFilter<'a> {
    state: &'a VolumeState,
    pod: &'a Pod,
    claims: &'a PodClaims,
    /// slot -> evaluation memo (also feeds Reserve).
    memo: BTreeMap<u32, NodeEval>,
    /// Detail of the last failed Filter verdict, taken by the kernel right
    /// after the rejecting call (failure path only).
    last_detail: Option<String>,
}

impl<'a> VolumeFilter<'a> {
    /// Filter for `pod` whose PreFilter produced `claims`.
    #[must_use]
    pub fn new(state: &'a VolumeState, pod: &'a Pod, claims: &'a PodClaims) -> Self {
        Self {
            state,
            pod,
            claims,
            memo: BTreeMap::new(),
            last_detail: None,
        }
    }

    fn evaluate(&mut self, node: NodeId, name: &str) -> &NodeEval {
        let state = self.state;
        let (pod, claims) = (self.pod, self.claims);
        self.memo.entry(node.index()).or_insert_with(|| {
            let labels = state.node_labels(name);
            let view = NodeView {
                name,
                labels: &labels,
            };
            if state.binder.has_rwop_conflict(pod, claims, &[]) {
                return NodeEval {
                    reasons: ConflictReasons::VOLUME_CONFLICT,
                    vols: PodVolumes::default(),
                    detail: None,
                };
            }
            // The node's static / dynamic plan first, so `NodeVolumeLimits`
            // charges a statically matched PV's own CSI driver.
            let (reasons, vols) = state.binder.find_pod_volumes(claims, view);
            match state.binder.volume_limits_check(pod, view, &vols) {
                Ok(()) => NodeEval {
                    reasons,
                    vols,
                    detail: None,
                },
                Err(VolumeLimitViolation::DriverNotInstalled(driver)) => NodeEval {
                    // Driver presence outranks a generic bind conflict, as
                    // upstream `NodeVolumeLimits` reports its own message.
                    reasons: ConflictReasons::CSI_DRIVER_NOT_INSTALLED,
                    vols: PodVolumes::default(),
                    detail: Some(format!(
                        "{driver} {}",
                        rk_volume_binding::ERR_REASON_CSI_DRIVER_NOT_INSTALLED
                    )),
                },
                Err(VolumeLimitViolation::MaxVolumeCount) => NodeEval {
                    reasons: ConflictReasons::MAX_VOLUME_COUNT,
                    vols: PodVolumes::default(),
                    detail: None,
                },
            }
        })
    }

    /// Volumes found for the selected node (Reserve input).
    #[must_use]
    pub fn take_volumes(mut self, node: NodeId) -> PodVolumes {
        self.memo
            .remove(&node.index())
            .map(|e| e.vols)
            .unwrap_or_default()
    }
}

impl NodeExtension for VolumeFilter<'_> {
    fn active(&self) -> bool {
        true
    }

    fn filter(&mut self, node: NodeId, name: &str) -> ExtVerdict {
        let (verdict, detail) = {
            let eval = self.evaluate(node, name);
            (verdict_of(eval.reasons), eval.detail.clone())
        };
        self.last_detail = if verdict.is_pass() { None } else { detail };
        verdict
    }

    /// Preemption simulation: `NodeVolumeLimits` stops charging the volumes
    /// of the hypothetically removed victims (their live `VolumeAttachment`s
    /// still count until detached); `VolumeBinding` itself does not depend on
    /// other pods.
    fn filter_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        if removed_pod_uids.is_empty() {
            return self.filter(node, name);
        }
        let state = self.state;
        if state
            .binder
            .has_rwop_conflict(self.pod, self.claims, removed_pod_uids)
        {
            self.last_detail = None;
            return verdict_of(ConflictReasons::VOLUME_CONFLICT);
        }
        let labels = state.node_labels(name);
        let view = NodeView {
            name,
            labels: &labels,
        };
        let (reasons, vols) = state.binder.find_pod_volumes(self.claims, view);
        let (verdict, detail) =
            match state
                .binder
                .volume_limits_check_without(self.pod, view, &vols, removed_pod_uids)
            {
                Ok(()) => (verdict_of(reasons), None),
                Err(VolumeLimitViolation::DriverNotInstalled(driver)) => (
                    ExtVerdict::fail(FailReason::CsiDriverNotInstalled),
                    Some(format!(
                        "{driver} {}",
                        rk_volume_binding::ERR_REASON_CSI_DRIVER_NOT_INSTALLED
                    )),
                ),
                Err(VolumeLimitViolation::MaxVolumeCount) => {
                    (verdict_of(ConflictReasons::MAX_VOLUME_COUNT), None)
                }
            };
        self.last_detail = if verdict.is_pass() { None } else { detail };
        verdict
    }

    fn take_failure_detail(&mut self, _node: NodeId, _name: &str) -> Option<String> {
        self.last_detail.take()
    }

    fn score(&mut self, node: NodeId, name: &str) -> i64 {
        let weight = self.state.options.score_weight;
        if weight == 0 {
            return 0;
        }
        let state = self.state;
        let vols = &self.evaluate(node, name).vols;
        state.binder.score(vols).saturating_mul(weight)
    }
}

#[cold]
#[inline(never)]
fn prebind_err(what: &str, err: &rk_client_api::ClientError) -> String {
    format!("binding volumes: {what}: {}", err.message())
}

/// Persists the plan's owned API updates (upstream `bindAPIUpdate`),
/// returning the expected objects per entry: the written object (its
/// `resourceVersion` is the floor for completion) or, for an entry another
/// reservation already wrote / owns, the planned object (PreBind only
/// waits for it).
///
/// Safety guarantee against stale-claim binding: before every owned PV
/// `claimRef` write (`static_bindings`) or owned dynamic-provision PVC write
/// (`provisions`), we perform a live quorum `GET` of the target PVC and verify
/// that it still exists, carries the exact planned `metadata.uid`, and has no
/// `metadata.deletionTimestamp`. If the PVC was deleted, started terminating,
/// or was recreated under a new UID after matching/Reserve, PreBind aborts
/// without modifying the PV so an `Available` `Delete`-policy PV can never
/// acquire a stale `claimRef` and be reclaimed. Because Kubernetes
/// single-object `PUT` updates cannot span both the PV and PVC keys
/// atomically, this quorum re-check closes the Reserve-to-PreBind window down
/// to the single PV `PUT` round-trip while keeping the PV write
/// `resourceVersion`-preconditioned.
/// Writes a JSON string literal (RFC 8259) into `out`.
fn write_json_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in s.bytes() {
        match b {
            b'"' => out.extend_from_slice(br#"\""#),
            b'\\' => out.extend_from_slice(br"\\"),
            b'\n' => out.extend_from_slice(br"\n"),
            b'\r' => out.extend_from_slice(br"\r"),
            b'\t' => out.extend_from_slice(br"\t"),
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(br"\u00");
                out.push(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'));
                out.push(HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'));
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// Appends `"resourceVersion"` and `"uid"` preconditions (each when non-empty)
/// into an open JSON `metadata` object, returning whether any field was written.
fn write_meta_preconditions(meta: &ObjectMeta, out: &mut Vec<u8>) -> bool {
    let mut any = false;
    if !meta.resource_version.is_empty() {
        out.extend_from_slice(br#""resourceVersion":"#);
        write_json_str(&meta.resource_version, out);
        any = true;
    }
    if !meta.uid.is_empty() {
        if any {
            out.push(b',');
        }
        out.extend_from_slice(br#""uid":"#);
        write_json_str(&meta.uid, out);
        any = true;
    }
    any
}

/// Targeted RFC 7386 Merge Patch persisting `spec.claimRef` and the optional
/// `pv.kubernetes.io/bound-by-controller` annotation on a `PersistentVolume`,
/// guarded by `metadata.resourceVersion` + `metadata.uid`.
fn pv_bind_patch(pv: &PersistentVolume) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(br#"{"metadata":{"#);
    let mut any_meta = write_meta_preconditions(&pv.metadata, &mut out);
    if let Some(val) = annotation(&pv.metadata, ANN_BOUND_BY_CONTROLLER) {
        if any_meta {
            out.push(b',');
        }
        out.extend_from_slice(br#""annotations":{"#);
        write_json_str(ANN_BOUND_BY_CONTROLLER, &mut out);
        out.push(b':');
        write_json_str(val, &mut out);
        out.push(b'}');
        any_meta = true;
    }
    let _ = any_meta;
    out.push(b'}');
    if let Some(cref) = pv.spec.claim_ref.as_deref() {
        let mut cref_json = Vec::new();
        rk_wire::encode_json(cref, &mut cref_json)
            .map_err(|e| format!("encode claimRef patch: {e}"))?;
        out.extend_from_slice(br#","spec":{"claimRef":"#);
        out.extend_from_slice(&cref_json);
        out.push(b'}');
    }
    out.push(b'}');
    Ok(out)
}

/// Targeted RFC 7386 Merge Patch persisting `volume.kubernetes.io/selected-node`
/// on a `PersistentVolumeClaim`, guarded by `metadata.resourceVersion` +
/// `metadata.uid`.
fn pvc_selected_node_patch(pvc: &PersistentVolumeClaim) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(br#"{"metadata":{"#);
    let any_meta = write_meta_preconditions(&pvc.metadata, &mut out);
    if let Some(node) = annotation(&pvc.metadata, ANN_SELECTED_NODE) {
        if any_meta {
            out.push(b',');
        }
        out.extend_from_slice(br#""annotations":{"#);
        write_json_str(ANN_SELECTED_NODE, &mut out);
        out.push(b':');
        write_json_str(node, &mut out);
        out.push(b'}');
    }
    out.extend_from_slice(br"}}");
    out
}

async fn write_plan<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &BindPlan,
) -> Result<(Vec<PvObject>, Vec<PvcObject>), String> {
    let opts = PatchOptions::default();
    let mut pvs = Vec::with_capacity(plan.static_bindings.len());
    for b in &plan.static_bindings {
        if !b.owned {
            pvs.push(PvObject(b.pv.clone()));
            continue;
        }
        let m = &b.pvc.metadata;
        let Some(live_pvc) = get_pvc(client, ctx, &m.namespace, &m.name).await? else {
            return Err(format!(
                "binding volumes: claim {}/{} was deleted before binding pv {:?}",
                m.namespace, m.name, b.pv.metadata.name
            ));
        };
        if live_pvc.0.metadata.uid != m.uid {
            return Err(format!(
                "binding volumes: claim {}/{} UID changed before binding pv {:?}",
                m.namespace, m.name, b.pv.metadata.name
            ));
        }
        if live_pvc.0.metadata.deletion_timestamp.is_some() {
            return Err(format!(
                "binding volumes: claim {}/{} is being deleted before binding pv {:?}",
                m.namespace, m.name, b.pv.metadata.name
            ));
        }
        // Never write `claimRef` for a claim whose live persisted class is
        // omitted (`None`) or differs from the PV's class (upstream
        // `pv_helpers.go:96` & `volumebinding/binder.go:808-827` never bind
        // omitted-class WFFC claims before the immutable `spec.storageClassName`
        // is persisted).
        let live_class = claim_class(&live_pvc.0);
        let pv_sc = pv_class(&b.pv);
        if claim_wants_default_class(&live_pvc.0) || live_class != pv_sc {
            return Err(format!(
                "binding volumes: claim {}/{} storageClassName {:?} does not match pv {:?} class {:?}",
                m.namespace, m.name, live_pvc.0.spec.storage_class_name, b.pv.metadata.name, pv_sc
            ));
        }
        let patch = pv_bind_patch(&b.pv)?;
        let out = client
            .patch_typed::<PvObject>(
                ctx,
                NamespaceScope::cluster(),
                &b.pv.metadata.name,
                PatchBody::merge_patch(patch),
                &opts,
            )
            .await
            .map_err(|e| prebind_err(&format!("update pv {:?}", b.pv.metadata.name), &e))?;
        pvs.push(out);
    }
    let mut pvcs = Vec::with_capacity(plan.provisions.len());
    for p in &plan.provisions {
        if !p.owned {
            pvcs.push(PvcObject(p.pvc.clone()));
            continue;
        }
        let m = &p.pvc.metadata;
        let Some(live_pvc) = get_pvc(client, ctx, &m.namespace, &m.name).await? else {
            return Err(format!(
                "binding volumes: claim {}/{} was deleted before provisioning",
                m.namespace, m.name
            ));
        };
        if live_pvc.0.metadata.uid != m.uid || live_pvc.0.metadata.deletion_timestamp.is_some() {
            return Err(format!(
                "binding volumes: claim {}/{} is terminating or recreated before provisioning",
                m.namespace, m.name
            ));
        }
        if claim_wants_default_class(&live_pvc.0)
            || live_pvc.0.spec.storage_class_name != p.pvc.spec.storage_class_name
        {
            return Err(format!(
                "binding volumes: claim {}/{} has omitted or changed storageClassName before provisioning",
                m.namespace, m.name
            ));
        }
        let patch = pvc_selected_node_patch(&p.pvc);
        let out = client
            .patch_typed::<PvcObject>(
                ctx,
                NamespaceScope::namespaced(m.namespace.clone()),
                &m.name,
                PatchBody::merge_patch(patch),
                &opts,
            )
            .await
            .map_err(|e| prebind_err(&format!("update pvc {:?}", p.pvc.metadata.name), &e))?;
        pvcs.push(out);
    }
    Ok((pvs, pvcs))
}

async fn get_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
) -> Result<Option<NodeObject>, String> {
    match client
        .get_typed::<NodeObject>(ctx, NamespaceScope::cluster(), name, &GetOptions::default())
        .await
    {
        Ok(o) => Ok(Some(o)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(prebind_err("get node", &e)),
    }
}

async fn get_pv<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
) -> Result<Option<PvObject>, String> {
    match client
        .get_typed::<PvObject>(ctx, NamespaceScope::cluster(), name, &GetOptions::default())
        .await
    {
        Ok(o) => Ok(Some(o)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(prebind_err("get pv", &e)),
    }
}

async fn get_pvc<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ns: &str,
    name: &str,
) -> Result<Option<PvcObject>, String> {
    match client
        .get_typed::<PvcObject>(
            ctx,
            NamespaceScope::namespaced(ns),
            name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(o) => Ok(Some(o)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(prebind_err("get pvc", &e)),
    }
}

/// Folds one binding's state into the pass result (`Some`: stop, failed).
fn fold_check(all: &mut BindingCheck, c: BindingCheck) -> Option<BindingCheck> {
    match c {
        BindingCheck::Failed(m) => Some(BindingCheck::Failed(m)),
        BindingCheck::Pending => {
            *all = BindingCheck::Pending;
            None
        }
        BindingCheck::Complete => None,
    }
}

/// One `checkBindings` pass over live API objects: the node is re-read
/// first, so node affinity is always checked against its current labels
/// (a vanished node fails the PreBind). `latches` (one per provisioned
/// claim, kept across passes) pin each provisioned claim's first observed
/// PV `(name, uid)`; every already-`Bound` claim of the plan is re-verified.
async fn check_once<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &BindPlan,
    written: &(Vec<PvObject>, Vec<PvcObject>),
    latches: &mut [ProvisionLatch],
) -> Result<BindingCheck, String> {
    let Some(node_obj) = get_node(client, ctx, &plan.node).await? else {
        return Ok(BindingCheck::Failed(format!(
            "node {:?} not found",
            plan.node
        )));
    };
    let empty = BTreeMap::new();
    let node = NodeView {
        name: &plan.node,
        labels: node_obj.0.metadata.labels.as_ref().unwrap_or(&empty),
    };
    let mut all = BindingCheck::Complete;
    for (expected, b) in written.0.iter().zip(plan.static_bindings.iter()) {
        let api_pv = get_pv(client, ctx, &expected.0.metadata.name).await?;
        let m = &b.pvc.metadata;
        let api_pvc = get_pvc(client, ctx, &m.namespace, &m.name).await?;
        let c = check_static_binding(
            &expected.0,
            &b.pvc,
            api_pv.as_ref().map(|o| &o.0),
            api_pvc.as_ref().map(|o| &o.0),
            node,
        );
        if let Some(failed) = fold_check(&mut all, c) {
            return Ok(failed);
        }
    }
    for (expected, latch) in written.1.iter().zip(latches.iter_mut()) {
        let m = &expected.0.metadata;
        let api_pvc = get_pvc(client, ctx, &m.namespace, &m.name).await?;
        let vol = api_pvc
            .as_ref()
            .map_or("", |p| p.0.spec.volume_name.as_str());
        let api_pv = if vol.is_empty() {
            None
        } else {
            get_pv(client, ctx, vol).await?
        };
        if let Some(failed) = latch.observe(
            api_pvc.as_ref().map(|o| &o.0),
            api_pv.as_ref().map(|o| &o.0),
        ) {
            return Ok(failed);
        }
        let c = check_provisioned_claim(
            &expected.0,
            api_pvc.as_ref().map(|o| &o.0),
            api_pv.as_ref().map(|o| &o.0),
            node,
        );
        if let Some(failed) = fold_check(&mut all, c) {
            return Ok(failed);
        }
    }
    for expected in &plan.bound_claims {
        let api_pvc = get_pvc(client, ctx, &expected.namespace, &expected.name).await?;
        let api_pv = get_pv(client, ctx, &expected.pv_name).await?;
        let c = check_bound_claim(
            expected,
            api_pvc.as_ref().map(|o| &o.0),
            api_pv.as_ref().map(|o| &o.0),
            node,
        );
        if let Some(failed) = fold_check(&mut all, c) {
            return Ok(failed);
        }
    }
    Ok(all)
}

/// Writes the plan, then polls every `poll_interval` until complete.
async fn write_and_wait<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &BindPlan,
    poll_interval: Duration,
) -> Result<(), String> {
    let written = Box::pin(write_plan(client, ctx, plan)).await?;
    let mut latches = vec![ProvisionLatch::default(); written.1.len()];
    loop {
        match Box::pin(check_once(client, ctx, plan, &written, &mut latches)).await? {
            BindingCheck::Complete => return Ok(()),
            BindingCheck::Failed(m) => return Err(format!("binding volumes: {m}")),
            BindingCheck::Pending => {}
        }
        tokio::time::sleep(poll_interval).await;
    }
}

/// Message of an expired PreBind.
pub const PREBIND_TIMEOUT: &str = "binding volumes: timed out waiting for the condition";

/// Largest effective `bind_timeout` (~136 years): a larger one (e.g.
/// `Duration::MAX`) is clamped to it, never treated as "no deadline".
pub const MAX_BIND_TIMEOUT: Duration = Duration::from_secs(4_294_967_295);

/// PreBind deadline `now + min(bind_timeout, MAX_BIND_TIMEOUT)`. Never
/// unbounded: should even the clamped deadline be unrepresentable, the
/// PreBind expires at once (`now`) rather than running forever.
#[must_use]
pub fn prebind_deadline(now: tokio::time::Instant, bind_timeout: Duration) -> tokio::time::Instant {
    now.checked_add(bind_timeout.min(MAX_BIND_TIMEOUT))
        .unwrap_or(now)
}

/// PreBind (`BindPodVolumes`): writes `plan`, then waits (polling every
/// `poll_interval`) until every binding is complete. The **entire**
/// write-and-poll operation — every PV / PVC update and every Node / PV /
/// PVC `GET` — runs under `timeout_at(`[`prebind_deadline`]`)`, so a
/// stalled API call can never hang the bind task. Any error means the pod
/// must be unreserved and retried.
///
/// # Errors
///
/// A write / read failed, a binding can no longer complete (PV `claimRef`
/// reset, a UID changed, provisioning failed and `selected-node` was
/// cleared, the node vanished or no longer satisfies node affinity) or the
/// timeout ([`PREBIND_TIMEOUT`]) expired.
pub async fn bind_pod_volumes<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &BindPlan,
    options: VolumeBindingOptions,
) -> Result<(), String> {
    let deadline = prebind_deadline(tokio::time::Instant::now(), options.bind_timeout);
    let work = Box::pin(write_and_wait(client, ctx, plan, options.poll_interval));
    match tokio::time::timeout_at(deadline, work).await {
        Ok(r) => r,
        Err(_) => Err(PREBIND_TIMEOUT.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R2 P1-8: a huge / unrepresentable `bind_timeout` (`Duration::MAX`)
    /// is clamped to [`MAX_BIND_TIMEOUT`], never turned into "no deadline".
    #[test]
    fn huge_bind_timeout_is_clamped_never_unbounded() {
        let now = tokio::time::Instant::now();
        let d = prebind_deadline(now, Duration::MAX);
        assert_eq!(d, now + MAX_BIND_TIMEOUT);
        assert!(d > now, "the clamped deadline is still in the future");
        assert_eq!(
            prebind_deadline(now, Duration::from_secs(5)),
            now + Duration::from_secs(5)
        );
        assert_eq!(
            prebind_deadline(now, MAX_BIND_TIMEOUT + Duration::from_secs(1)),
            now + MAX_BIND_TIMEOUT
        );
    }

    /// R2 Blocker 2 (data loss, scheduler PreBind path): after matching +
    /// Reserve produces a static `BindPlan`, if the PVC starts terminating, is
    /// deleted, or is recreated under a new UID before PreBind writes the PV,
    /// PreBind must abort BEFORE writing `pv.spec.claimRef` so the Available
    /// `Delete`-policy PV stays unclaimed.
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
    #[tokio::test(start_paused = true)]
    async fn prebind_aborts_pv_write_when_pvc_deleted_after_matching() {
        use rk_api_core::{
            Node, PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimVolumeSource, Pod,
            Volume,
        };
        use rk_api_meta::{ObjectMeta, Quantity, Time};
        use rk_api_storage::StorageClass;
        use rk_client_api::mock::MockClient;
        use rk_client_api::{ContentFormat, Identity, ObjectRef, RawObject, ResourceObject};
        use rk_volume_binding::{
            AssumeOwner, BINDING_WAIT_FOR_FIRST_CONSUMER, NOT_SUPPORTED_PROVISIONER,
            PVC_PROTECTION_FINALIZER,
        };

        fn raw<T: ResourceObject>(obj: &T) -> RawObject {
            RawObject::from_body(obj.encode(ContentFormat::Protobuf).unwrap())
                .with_resource_version(obj.metadata().resource_version.clone())
        }

        for case in ["terminating", "deleted", "recreated"] {
            let mut binder = VolumeBinder::new();
            let mut sc = StorageClass::default();
            sc.metadata.name = "wffc".to_owned();
            sc.provisioner = NOT_SUPPORTED_PROVISIONER.to_owned();
            sc.volume_binding_mode = Some(BINDING_WAIT_FOR_FIRST_CONSUMER.to_owned());
            binder.set_class("wffc", Some(Arc::new(sc)));

            let mut pv = PersistentVolume {
                metadata: ObjectMeta {
                    name: "pv-a".to_owned(),
                    uid: "uid-pv-a".to_owned(),
                    resource_version: "1".to_owned(),
                    ..ObjectMeta::default()
                },
                ..PersistentVolume::default()
            };
            pv.spec.capacity = Some(BTreeMap::from([(
                "storage".to_owned(),
                "1Gi".parse::<Quantity>().unwrap(),
            )]));
            pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            pv.spec.storage_class_name = "wffc".to_owned();
            "Delete".clone_into(&mut pv.spec.persistent_volume_reclaim_policy);
            "Available".clone_into(&mut pv.status.phase);
            binder.upsert_pv(Arc::new(pv.clone()));

            let mut claim = PersistentVolumeClaim {
                metadata: ObjectMeta {
                    namespace: "ns".to_owned(),
                    name: "c".to_owned(),
                    uid: "uid-pvc-c".to_owned(),
                    resource_version: "2".to_owned(),
                    ..ObjectMeta::default()
                },
                ..PersistentVolumeClaim::default()
            };
            claim.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            claim.spec.resources.requests = Some(BTreeMap::from([(
                "storage".to_owned(),
                "1Gi".parse::<Quantity>().unwrap(),
            )]));
            claim.spec.storage_class_name = Some("wffc".to_owned());
            binder.upsert_pvc(Arc::new(claim.clone()));

            let mut pod = Pod {
                metadata: ObjectMeta {
                    namespace: "ns".to_owned(),
                    name: "p".to_owned(),
                    uid: "uid-p".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Pod::default()
            };
            let mut vol = Volume {
                name: "data".to_owned(),
                ..Volume::default()
            };
            vol.volume_source.persistent_volume_claim =
                Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: "c".to_owned(),
                    read_only: false,
                }));
            pod.spec.volumes = vec![vol];

            let claims = binder.pod_claims(&pod).unwrap().unwrap();
            let labels = BTreeMap::new();
            let view = NodeView {
                name: "n1",
                labels: &labels,
            };
            let (reasons, vols) = binder.find_pod_volumes(&claims, view);
            assert!(reasons.is_empty(), "{case}: {reasons:?}");
            let plan = binder
                .assume_pod_volumes(&pod, view, &vols, &AssumeOwner::new("uid-p", 1))
                .unwrap()
                .expect("static match assumes PV");
            assert_eq!(plan.static_bindings.len(), 1, "{case}");
            assert!(plan.static_bindings[0].owned, "{case}");

            // Barrier between matching/Reserve and PreBind PV write: mutate
            // the live PVC before releasing PreBind.
            let client = MockClient::new();
            client
                .seed_object(
                    &ObjectRef::cluster(PvObject::gvr(), "pv-a"),
                    raw(&PvObject(pv.clone())),
                )
                .unwrap();
            let node = Node {
                metadata: ObjectMeta {
                    name: "n1".to_owned(),
                    resource_version: "3".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Node::default()
            };
            client
                .seed_object(
                    &ObjectRef::cluster(NodeObject::gvr(), "n1"),
                    raw(&NodeObject(node)),
                )
                .unwrap();
            match case {
                "terminating" => {
                    let mut term = claim.clone();
                    term.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
                    term.metadata.finalizers = vec![PVC_PROTECTION_FINALIZER.to_owned()];
                    client
                        .seed_object(
                            &ObjectRef::namespaced(PvcObject::gvr(), "ns", "c"),
                            raw(&PvcObject(term)),
                        )
                        .unwrap();
                }
                "recreated" => {
                    let mut rec = claim.clone();
                    rec.metadata.uid = "uid-pvc-c-recreated".to_owned();
                    client
                        .seed_object(
                            &ObjectRef::namespaced(PvcObject::gvr(), "ns", "c"),
                            raw(&PvcObject(rec)),
                        )
                        .unwrap();
                }
                _ => {
                    // "deleted": leave PVC absent (404 NotFound).
                }
            }

            let gate = Arc::new(tokio::sync::Notify::new());
            let gate_task = Arc::clone(&gate);
            let c_task = client.clone();
            let opts = VolumeBindingOptions {
                bind_timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(100),
                score_weight: 0,
            };
            let task = tokio::spawn(async move {
                gate_task.notified().await;
                let ctx = RequestContext::new(Identity::anonymous());
                bind_pod_volumes(&c_task, &ctx, &plan, opts).await
            });
            tokio::task::yield_now().await;
            gate.notify_one();
            let res = task.await.unwrap();
            assert!(
                res.is_err(),
                "{case}: PreBind must abort when PVC is {case}, got Ok"
            );

            let ctx = RequestContext::new(Identity::anonymous());
            let live_pv: PvObject = client
                .get_typed(
                    &ctx,
                    NamespaceScope::cluster(),
                    "pv-a",
                    &GetOptions::default(),
                )
                .await
                .expect("pv-a must still exist");
            assert!(
                live_pv.0.spec.claim_ref.is_none() && live_pv.0.status.phase == "Available",
                "{case}: PV must stay Available with empty claimRef, got phase={:?} claimRef={:?}",
                live_pv.0.status.phase,
                live_pv.0.spec.claim_ref
            );
        }
    }

    /// Fixfwd2 Item 2 (P1, default-class race): scheduler speculatively
    /// matched an omitted-class (`None`) WFFC PVC to default class A, while
    /// the PV controller retroactively assigned newer default class B before
    /// PreBind wrote the PV. PreBind MUST re-check the live PVC's class and
    /// abort before writing `claimRef` on the class-A PV.
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
    #[tokio::test(start_paused = true)]
    async fn prebind_aborts_pv_write_when_default_class_changes_after_matching() {
        use rk_api_core::{
            Node, PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimVolumeSource, Pod,
            Volume,
        };
        use rk_api_meta::{ObjectMeta, Quantity, Time};
        use rk_api_storage::StorageClass;
        use rk_client_api::mock::MockClient;
        use rk_client_api::{ContentFormat, Identity, ObjectRef, RawObject, ResourceObject};
        use rk_volume_binding::{
            ANN_DEFAULT_STORAGE_CLASS, AssumeOwner, BINDING_WAIT_FOR_FIRST_CONSUMER,
            NOT_SUPPORTED_PROVISIONER, PlannedBinding, PreFilterError, bind_volume_to_claim,
        };

        fn raw<T: ResourceObject>(obj: &T) -> RawObject {
            RawObject::from_body(obj.encode(ContentFormat::Protobuf).unwrap())
                .with_resource_version(obj.metadata().resource_version.clone())
        }

        let mut binder = VolumeBinder::new();
        let mut sc_a = StorageClass {
            metadata: ObjectMeta {
                name: "class-a".to_owned(),
                creation_timestamp: Time::from_unix_seconds(1_700_000_100),
                annotations: Some(BTreeMap::from([(
                    ANN_DEFAULT_STORAGE_CLASS.to_owned(),
                    "true".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            provisioner: NOT_SUPPORTED_PROVISIONER.to_owned(),
            volume_binding_mode: Some(BINDING_WAIT_FOR_FIRST_CONSUMER.to_owned()),
            ..StorageClass::default()
        };
        sc_a.reclaim_policy = Some("Delete".to_owned());
        binder.set_class("class-a", Some(Arc::new(sc_a)));

        let mut pv_a = PersistentVolume {
            metadata: ObjectMeta {
                name: "pv-class-a".to_owned(),
                uid: "uid-pv-a".to_owned(),
                resource_version: "1".to_owned(),
                ..ObjectMeta::default()
            },
            ..PersistentVolume::default()
        };
        pv_a.spec.capacity = Some(BTreeMap::from([(
            "storage".to_owned(),
            "1Gi".parse::<Quantity>().unwrap(),
        )]));
        pv_a.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pv_a.spec.storage_class_name = "class-a".to_owned();
        "Delete".clone_into(&mut pv_a.spec.persistent_volume_reclaim_policy);
        "Available".clone_into(&mut pv_a.status.phase);
        binder.upsert_pv(Arc::new(pv_a.clone()));

        let mut claim = PersistentVolumeClaim {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                name: "c-omitted".to_owned(),
                uid: "uid-pvc-omitted".to_owned(),
                resource_version: "2".to_owned(),
                ..ObjectMeta::default()
            },
            ..PersistentVolumeClaim::default()
        };
        claim.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        claim.spec.resources.requests = Some(BTreeMap::from([(
            "storage".to_owned(),
            "1Gi".parse::<Quantity>().unwrap(),
        )]));
        claim.spec.storage_class_name = None;
        binder.upsert_pvc(Arc::new(claim.clone()));

        let mut pod = Pod {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                name: "p".to_owned(),
                uid: "uid-p".to_owned(),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };
        let mut vol = Volume {
            name: "data".to_owned(),
            ..Volume::default()
        };
        vol.volume_source.persistent_volume_claim =
            Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "c-omitted".to_owned(),
                read_only: false,
            }));
        pod.spec.volumes = vec![vol];

        // Upstream parity (`pv_helpers.go:96`, `volumebinding/binder.go:808-827`):
        // an omitted-class (`None`) unbound PVC is rejected in PreFilter and
        // never speculatively matched against default WFFC class-a.
        assert!(
            matches!(
                binder.pod_claims(&pod),
                Err(PreFilterError::UnboundImmediate)
            ),
            "omitted-class unbound PVC must wait until default class is persisted"
        );

        // Defense-in-depth in PreBind `write_plan`: even if a plan targets
        // `pv-class-a`, PreBind MUST abort before writing `pv-class-a` when
        // the live PVC still has omitted class (`None`) OR was assigned
        // `class-b`.
        let (assumed_pv, _) = bind_volume_to_claim(&pv_a, &claim);
        let plan = BindPlan {
            node: "n1".to_owned(),
            owner: AssumeOwner::new("uid-p", 1),
            static_bindings: vec![PlannedBinding {
                pv: assumed_pv,
                pvc: Arc::new(claim.clone()),
                owned: true,
            }],
            provisions: Vec::new(),
            bound_claims: Vec::new(),
        };

        for (label, live_class) in [("omitted", None), ("class-b", Some("class-b".to_owned()))] {
            let mut live_claim = claim.clone();
            live_claim.spec.storage_class_name = live_class;
            live_claim.metadata.resource_version = "3".to_owned();

            let client = MockClient::new();
            client
                .seed_object(
                    &ObjectRef::cluster(PvObject::gvr(), "pv-class-a"),
                    raw(&PvObject(pv_a.clone())),
                )
                .unwrap();
            client
                .seed_object(
                    &ObjectRef::namespaced(PvcObject::gvr(), "ns", "c-omitted"),
                    raw(&PvcObject(live_claim)),
                )
                .unwrap();
            let node = Node {
                metadata: ObjectMeta {
                    name: "n1".to_owned(),
                    resource_version: "4".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Node::default()
            };
            client
                .seed_object(
                    &ObjectRef::cluster(NodeObject::gvr(), "n1"),
                    raw(&NodeObject(node)),
                )
                .unwrap();

            let ctx = RequestContext::new(Identity::anonymous());
            let opts = VolumeBindingOptions {
                bind_timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(100),
                score_weight: 0,
            };
            let res = bind_pod_volumes(&client, &ctx, &plan, opts).await;
            assert!(
                res.is_err(),
                "{label}: PreBind must abort when live PVC class is {label}, got Ok"
            );
            let live_pv: PvObject = client
                .get_typed(
                    &ctx,
                    NamespaceScope::cluster(),
                    "pv-class-a",
                    &GetOptions::default(),
                )
                .await
                .expect("pv-class-a must still exist");
            assert!(
                live_pv.0.spec.claim_ref.is_none() && live_pv.0.status.phase == "Available",
                "{label}: class-a PV must stay Available with empty claimRef, got phase={:?} claimRef={:?}",
                live_pv.0.status.phase,
                live_pv.0.spec.claim_ref
            );
        }
    }

    #[allow(clippy::unwrap_used)]
    #[test]
    fn volume_prebind_patches_preserve_cas_and_reduce_payload_over_60_percent() {
        use rk_api_core::{PersistentVolume, PersistentVolumeClaim};
        use rk_api_meta::{FieldsV1, ManagedFieldsEntry, ObjectMeta, Quantity};
        use rk_volume_binding::{ANN_SELECTED_NODE, bind_volume_to_claim, set_annotation};

        let managed: Vec<ManagedFieldsEntry> = (0..6)
            .map(|i| ManagedFieldsEntry {
                manager: format!("kube-controller-manager-{i}"),
                operation: "Update".to_owned(),
                api_version: "v1".to_owned(),
                fields_type: "FieldsV1".to_owned(),
                fields_v1: Some(FieldsV1::new(
                    br#"{"f:metadata":{"f:annotations":{},"f:labels":{}},"f:spec":{"f:accessModes":{},"f:capacity":{}}}"#.to_vec(),
                )),
                ..ManagedFieldsEntry::default()
            })
            .collect();

        let mut pv = PersistentVolume {
            metadata: ObjectMeta {
                name: "pv-fast-01".to_owned(),
                uid: "uid-pv-1".to_owned(),
                resource_version: "42".to_owned(),
                managed_fields: managed.clone(),
                ..ObjectMeta::default()
            },
            ..PersistentVolume::default()
        };
        pv.spec.capacity = Some(BTreeMap::from([(
            "storage".to_owned(),
            "100Gi".parse::<Quantity>().unwrap(),
        )]));
        pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pv.spec.storage_class_name = "fast-ssd".to_owned();

        let mut pvc = PersistentVolumeClaim {
            metadata: ObjectMeta {
                namespace: "prod".to_owned(),
                name: "data-0".to_owned(),
                uid: "uid-pvc-1".to_owned(),
                resource_version: "77".to_owned(),
                managed_fields: managed,
                ..ObjectMeta::default()
            },
            ..PersistentVolumeClaim::default()
        };
        pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pvc.spec.storage_class_name = Some("fast-ssd".to_owned());

        let (bound_pv, _) = bind_volume_to_claim(&pv, &pvc);
        let mut full_pv = Vec::new();
        rk_wire::encode_json(&bound_pv, &mut full_pv).unwrap();
        let pv_patch = pv_bind_patch(&bound_pv).unwrap();
        let pv_patch_str = core::str::from_utf8(&pv_patch).unwrap();
        assert!(pv_patch_str.contains(r#""resourceVersion":"42""#));
        assert!(pv_patch_str.contains(r#""uid":"uid-pv-1""#));
        assert!(pv_patch_str.contains(r#""claimRef""#));
        assert!(
            pv_patch.len() * 100 <= full_pv.len() * 40,
            "PV bind patch ({}B) must be <=40% of full PUT ({}B)",
            pv_patch.len(),
            full_pv.len()
        );

        let mut selected_pvc = pvc;
        set_annotation(&mut selected_pvc.metadata, ANN_SELECTED_NODE, "worker-01");
        let mut full_pvc = Vec::new();
        rk_wire::encode_json(&selected_pvc, &mut full_pvc).unwrap();
        let pvc_patch = pvc_selected_node_patch(&selected_pvc);
        let pvc_patch_str = core::str::from_utf8(&pvc_patch).unwrap();
        assert!(pvc_patch_str.contains(r#""resourceVersion":"77""#));
        assert!(pvc_patch_str.contains(r#""uid":"uid-pvc-1""#));
        assert!(pvc_patch_str.contains("worker-01"));
        assert!(
            pvc_patch.len() * 100 <= full_pvc.len() * 40,
            "PVC selected-node patch ({}B) must be <=40% of full PUT ({}B)",
            pvc_patch.len(),
            full_pvc.len()
        );
    }
}
