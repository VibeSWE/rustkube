//! Scheduler-side volume binder (`volumebinding.SchedulerVolumeBinder` +
//! `nodevolumelimits.CSILimits`).
//!
//! Lifecycle of one pod with unbound `WaitForFirstConsumer` claims:
//!
//! 1. **PreFilter** — [`VolumeBinder::pod_claims`] classifies the pod's claims
//!    into bound / delay-binding / immediate (unbound immediate claims reject
//!    the pod: `pod has unbound immediate PersistentVolumeClaims`).
//! 2. **Filter** — [`VolumeBinder::volume_limits_ok`] (CSINode
//!    `allocatable.count`) and [`VolumeBinder::find_pod_volumes`] (bound PV
//!    node affinity, static matches against available PVs, dynamic
//!    provisioning topology / CSINode presence / `CSIStorageCapacity`).
//! 3. **Score** — [`VolumeBinder::score`] (static-binding utilization).
//! 4. **Reserve** — [`VolumeBinder::assume_pod_volumes`] writes assumed PV
//!    `claimRef`s / PVC `selected-node` annotations into the
//!    [`AssumeCache`]s, so a concurrent cycle can never match the same PV.
//! 5. **Unreserve** — [`VolumeBinder::revert`] on bind failure / preemption
//!    (only the entries the plan's [`AssumeOwner`] assumed are released).
//! 6. **PreBind** — the caller persists the [`BindPlan`] and polls
//!    [`check_static_binding`] / [`check_provisioned_claim`] (against the
//!    **current** node labels) until the PV controller (or provisioner)
//!    completed every binding — both halves, with the expected UIDs. A
//!    provisioned claim's PV `(name, uid)` is latched on first sight
//!    ([`ProvisionLatch`]), and every claim that was already `Bound` at
//!    Reserve ([`BoundClaim`]) is re-verified on every pass
//!    ([`check_bound_claim`]): still `Bound` to the same PV incarnation,
//!    both halves, and node affinity against the current labels.
//!
//! A pod mounting one claim through several volumes references it once:
//! claims are validated per reference, then deduplicated by name.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_storage::{CSIDriver, CSINode, CSIStorageCapacity, StorageClass, VolumeAttachment};

use crate::assume::{AssumeCache, AssumeOwner};
use crate::attach::volume_attachment_name;
use crate::claims::{
    annotation, bind_volume_to_claim, claim_class, claim_is_for_pod, claim_request_nanos,
    claim_wants_default_class, has_annotation, is_claim_fully_bound, is_delay_binding_mode,
    is_volume_bound_to_claim, pod_claim_names, pv_capacity_nanos, pv_class, set_annotation,
};
use crate::consts::{
    ANN_BOUND_BY_CONTROLLER, ANN_DYNAMICALLY_PROVISIONED, ANN_SELECTED_NODE, CLAIM_BOUND,
    CLAIM_LOST, ERR_REASON_BIND_CONFLICT, ERR_REASON_CSI_DRIVER_NOT_INSTALLED,
    ERR_REASON_MAX_VOLUME_COUNT, ERR_REASON_NODE_CONFLICT, ERR_REASON_NOT_ENOUGH_SPACE,
    ERR_REASON_PV_NOT_EXIST, ERR_REASON_VOLUME_CONFLICT, ERR_UNBOUND_IMMEDIATE, LOCAL_CSI_DRIVER,
    LOCAL_PATH_PROVISIONER, NOT_SUPPORTED_PROVISIONER, RESOURCE_STORAGE, RWOP, VOLUME_AVAILABLE,
    VOLUME_BOUND,
};
use crate::matching::{MatchNode, find_matching_volume};
use crate::topology::{pv_node_affinity_matches, topology_terms_match};

/// Candidate node as seen by the volume plugins.
#[derive(Copy, Clone, Debug)]
pub struct NodeView<'a> {
    /// Node name.
    pub name: &'a str,
    /// Node labels.
    pub labels: &'a BTreeMap<String, String>,
}

impl<'a> NodeView<'a> {
    const fn as_match(self) -> MatchNode<'a> {
        MatchNode {
            name: self.name,
            labels: self.labels,
        }
    }
}

/// Per-node VolumeBinding / NodeVolumeLimits failure reasons (bit set).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct ConflictReasons(u8);

impl ConflictReasons {
    /// [`ERR_REASON_NODE_CONFLICT`].
    pub const NODE_CONFLICT: Self = Self(1);
    /// [`ERR_REASON_BIND_CONFLICT`].
    pub const BIND_CONFLICT: Self = Self(1 << 1);
    /// [`ERR_REASON_NOT_ENOUGH_SPACE`].
    pub const NOT_ENOUGH_SPACE: Self = Self(1 << 2);
    /// [`ERR_REASON_PV_NOT_EXIST`].
    pub const PV_NOT_EXIST: Self = Self(1 << 3);
    /// [`ERR_REASON_MAX_VOLUME_COUNT`] (`NodeVolumeLimits`).
    pub const MAX_VOLUME_COUNT: Self = Self(1 << 4);
    /// [`ERR_REASON_VOLUME_CONFLICT`] (`VolumeRestrictions` / `ReadWriteOncePod`).
    pub const VOLUME_CONFLICT: Self = Self(1 << 5);
    /// [`ERR_REASON_CSI_DRIVER_NOT_INSTALLED`] (`NodeVolumeLimits`; the
    /// dynamic status message carries the driver name).
    pub const CSI_DRIVER_NOT_INSTALLED: Self = Self(1 << 6);

    const ALL: [(Self, &'static str); 7] = [
        (Self::NODE_CONFLICT, ERR_REASON_NODE_CONFLICT),
        (Self::BIND_CONFLICT, ERR_REASON_BIND_CONFLICT),
        (Self::NOT_ENOUGH_SPACE, ERR_REASON_NOT_ENOUGH_SPACE),
        (Self::PV_NOT_EXIST, ERR_REASON_PV_NOT_EXIST),
        (Self::MAX_VOLUME_COUNT, ERR_REASON_MAX_VOLUME_COUNT),
        (Self::VOLUME_CONFLICT, ERR_REASON_VOLUME_CONFLICT),
        (
            Self::CSI_DRIVER_NOT_INSTALLED,
            ERR_REASON_CSI_DRIVER_NOT_INSTALLED,
        ),
    ];

    /// `true` when no reason is set (the node passes).
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Membership.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    /// Adds `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Upstream reason strings, in upstream append order.
    pub fn messages(self) -> impl Iterator<Item = &'static str> {
        Self::ALL
            .into_iter()
            .filter(move |(r, _)| self.contains(*r))
            .map(|(_, m)| m)
    }
}

const _: () = assert!(core::mem::size_of::<ConflictReasons>() == 1);

/// Why `NodeVolumeLimits` rejected a node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VolumeLimitViolation {
    /// Missing driver with `preventPodSchedulingIfMissing = true`.
    DriverNotInstalled(String),
    /// The node's `CSINode` `allocatable.count` for a driver would be
    /// exceeded (`node(s) exceed max volume count`).
    MaxVolumeCount,
}

/// VolumeBinding PreFilter rejection (`UnschedulableAndUnresolvable`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreFilterError {
    /// `persistentvolumeclaim "<name>" not found`.
    ClaimNotFound(String),
    /// `persistentvolumeclaim "<name>" is being deleted`.
    ClaimBeingDeleted(String),
    /// A generic ephemeral PVC not controlled by the pod.
    ClaimNotOwned {
        /// `namespace/name` of the PVC.
        claim: String,
        /// `namespace/name` of the pod.
        pod: String,
    },
    /// [`ERR_UNBOUND_IMMEDIATE`].
    UnboundImmediate,
    /// The claim is `Lost` (its volume vanished or is bound elsewhere) —
    /// rejected even while `spec.volumeName` / `bind-completed` remain set.
    ClaimLost {
        /// Claim name.
        claim: String,
        /// `spec.volumeName` (may be empty).
        volume: String,
    },
}

impl PreFilterError {
    /// Upstream status message.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::ClaimNotFound(n) => format!("persistentvolumeclaim \"{n}\" not found"),
            Self::ClaimBeingDeleted(n) => format!("persistentvolumeclaim \"{n}\" is being deleted"),
            Self::ClaimNotOwned { claim, pod } => {
                format!("PVC {claim} was not created for pod {pod} (pod is not owner)")
            }
            Self::UnboundImmediate => ERR_UNBOUND_IMMEDIATE.to_owned(),
            Self::ClaimLost { claim, volume } => format!(
                "persistentvolumeclaim \"{claim}\" bound to non-existent persistentvolume \"{volume}\""
            ),
        }
    }
}

/// `PodVolumeClaims`: the pod's claims by binding state.
#[derive(Clone, Debug, Default)]
pub struct PodClaims {
    /// Fully bound claims.
    pub bound: Vec<Arc<PersistentVolumeClaim>>,
    /// Unbound `WaitForFirstConsumer` claims (scheduler binds / provisions).
    pub delay: Vec<Arc<PersistentVolumeClaim>>,
}

/// One PV chosen for one claim.
#[derive(Clone, Debug)]
pub struct StaticBinding {
    /// Matched volume (cache version).
    pub pv: Arc<PersistentVolume>,
    /// Claim.
    pub pvc: Arc<PersistentVolumeClaim>,
}

/// `PodVolumes` found for one node.
#[derive(Clone, Debug, Default)]
pub struct PodVolumes {
    /// Unbound claims matched to available PVs.
    pub static_bindings: Vec<StaticBinding>,
    /// Unbound claims left to dynamic provisioning.
    pub dynamic_provisions: Vec<Arc<PersistentVolumeClaim>>,
}

impl PodVolumes {
    /// `true` when nothing needs binding.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.static_bindings.is_empty() && self.dynamic_provisions.is_empty()
    }
}

/// One reserved static binding.
#[derive(Clone, Debug)]
pub struct PlannedBinding {
    /// The PV with `claimRef` pointing at [`Self::pvc`].
    pub pv: PersistentVolume,
    /// The claim (cache version at Reserve).
    pub pvc: Arc<PersistentVolumeClaim>,
    /// `true` when this plan assumed (owns) the PV and PreBind must write
    /// it; `false` when the PV already pointed at the claim (e.g. another
    /// pod sharing the claim reserved it): PreBind only waits.
    pub owned: bool,
}

/// One reserved dynamic provisioning.
#[derive(Clone, Debug)]
pub struct PlannedProvision {
    /// The claim annotated with `volume.kubernetes.io/selected-node`.
    pub pvc: PersistentVolumeClaim,
    /// `true` when this plan assumed (owns) the annotation and PreBind must
    /// write it; `false` when the claim already selected the node.
    pub owned: bool,
}

/// A claim of the pod that was already fully `Bound` at Reserve: PreBind
/// re-verifies it on every pass ([`check_bound_claim`]) so a claim that went
/// `Lost`, was rebound / recreated, or whose PV no longer admits the node's
/// **current** labels fails the PreBind instead of binding the pod.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundClaim {
    /// Claim namespace.
    pub namespace: String,
    /// Claim name.
    pub name: String,
    /// Claim UID at Reserve.
    pub pvc_uid: String,
    /// `spec.volumeName` at Reserve.
    pub pv_name: String,
    /// The bound PV's UID at Reserve.
    pub pv_uid: String,
}

/// Reserved bindings to persist in PreBind. PreBind re-resolves the node's
/// **current** labels for every completion check (never Reserve-time ones).
#[derive(Clone, Debug)]
pub struct BindPlan {
    /// Selected node.
    pub node: String,
    /// The reserving attempt (Unreserve releases only its own entries).
    pub owner: AssumeOwner,
    /// Static bindings.
    pub static_bindings: Vec<PlannedBinding>,
    /// Dynamic provisionings.
    pub provisions: Vec<PlannedProvision>,
    /// The pod's claims already `Bound` at Reserve (re-verified, never
    /// written).
    pub bound_claims: Vec<BoundClaim>,
}

/// Result of a PreBind completion check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BindingCheck {
    /// Bound as planned.
    Complete,
    /// Not done yet (or the observed object is older than our write).
    Pending,
    /// The binding can no longer complete (unreserve and reschedule).
    Failed(String),
}

#[derive(Clone, Debug, Default)]
struct PodRefs {
    namespace: String,
    /// Deduplicated claim names.
    claims: Vec<String>,
    /// `(driver, handle)` of inline CSI volumes.
    inline: Vec<(String, String)>,
    /// claim → `(driver, handle)` chosen at Reserve for a not-yet-bound
    /// claim (static: the chosen PV's `spec.csi`; dynamic: provisioner).
    planned: BTreeMap<String, (String, String)>,
}

impl PodRefs {
    fn of(pod: &Pod) -> Self {
        let mut claims: Vec<String> = pod_claim_names(pod).into_iter().map(|c| c.claim).collect();
        let inline = inline_csi(pod);
        if claims.is_empty() && inline.is_empty() {
            return Self {
                namespace: String::new(),
                claims,
                inline,
                planned: BTreeMap::new(),
            };
        }
        claims.sort_unstable();
        claims.dedup();
        Self {
            namespace: pod.metadata.namespace.clone(),
            claims,
            inline,
            planned: BTreeMap::new(),
        }
    }
}

/// Identity of one CSI volume slot on a node for `NodeVolumeLimits`
/// accounting, scoped by driver: a real (opaque) CSI `volumeHandle`, or an
/// attachment whose handle could not be resolved. The variants never
/// compare equal, so an unresolved attachment named `N` can never collide
/// with -- and be deduplicated against -- a real volume whose handle is
/// literally any string (e.g. `"va:N"`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VolumeLimitKey {
    /// A CSI `volumeHandle` (PV, planned / provisioned volume, inline).
    Handle(String),
    /// A live `VolumeAttachment` (by name) whose volume handle is unknown.
    UnresolvedAttachment(String),
}

/// `(driver, key)` of one CSI volume slot.
type LimitSlot = (String, VolumeLimitKey);

/// A live `VolumeAttachment` (CSI limit accounting).
#[derive(Clone, Debug)]
struct VaRef {
    node: String,
    driver: String,
    pv: Option<String>,
    inline_handle: Option<String>,
}

/// `namespace/name` cache key.
#[must_use]
pub fn pvc_key(namespace: &str, name: &str) -> String {
    let mut k = String::with_capacity(namespace.len() + 1 + name.len());
    k.push_str(namespace);
    k.push('/');
    k.push_str(name);
    k
}

/// Secondary-index bucket of one PV for [`VolumeBinder::match_static`].
#[derive(Clone, Debug, Eq, PartialEq)]
enum PvIndexKey {
    /// Unbound (`claim_ref.is_none()`), `Available`, non-deleting PV grouped by
    /// `pv_class(pv)`.
    Available(String),
    /// Non-deleting PV with `spec.claimRef` grouped by `(namespace, name)`.
    ClaimRef(String, String),
}

fn pv_index_key(pv: &PersistentVolume) -> Option<PvIndexKey> {
    if pv.metadata.deletion_timestamp.is_some() {
        return None;
    }
    if let Some(claim_ref) = pv.spec.claim_ref.as_deref() {
        return Some(PvIndexKey::ClaimRef(
            claim_ref.namespace.clone(),
            claim_ref.name.clone(),
        ));
    }
    if pv.status.phase == VOLUME_AVAILABLE {
        return Some(PvIndexKey::Available(pv_class(pv).to_owned()));
    }
    None
}

/// Scheduler volume binder state (informer caches + assumptions + per-node
/// volume usage for CSI limits).
#[derive(Debug, Default)]
pub struct VolumeBinder {
    pvs: AssumeCache<PersistentVolume>,
    /// Current secondary-index bucket of each indexed PV name, kept strictly in
    /// sync with `pvs` on upsert / remove / assume / restore.
    pv_index_state: HashMap<String, PvIndexKey>,
    /// Unbound `Available` (non-deleting) PV names grouped by `storageClassName`.
    available_pvs_by_class: HashMap<String, BTreeSet<String>>,
    /// Non-deleting PV names with `spec.claimRef` grouped by `namespace -> name`,
    /// so pre-bound / reserved PVs are resolved in O(1) without heap allocation
    /// or scanning all PVs.
    pvs_by_claim_ref: HashMap<String, HashMap<String, BTreeSet<String>>>,
    pvcs: AssumeCache<PersistentVolumeClaim>,
    classes: HashMap<String, Arc<StorageClass>>,
    csi_nodes: HashMap<String, Arc<CSINode>>,
    csi_drivers: HashMap<String, Arc<CSIDriver>>,
    capacities: HashMap<String, Arc<CSIStorageCapacity>>,
    /// node -> pod UID -> referenced volumes.
    node_pods: HashMap<String, BTreeMap<String, PodRefs>>,
    /// pod UID -> node.
    pod_nodes: HashMap<String, String>,
    /// `VolumeAttachment` name -> attachment (occupies a CSI slot).
    attachments: HashMap<String, VaRef>,
    /// How many `csi_nodes` entries list the built-in local CSI driver,
    /// maintained by [`Self::set_csi_node`] so [`Self::local_csi_active`]
    /// (evaluated per candidate PV per node in Filter) is O(1) instead of a
    /// scan over every `CSINode`. `CSINode`s are immutable `Arc`s, so the
    /// count can only change through `set_csi_node`.
    local_csi_nodes: usize,
    /// node -> names of the `attachments` on it (kept in step with
    /// `attachments` by [`Self::set_attachment`]), so charging one node in
    /// Filter visits only its own attachments instead of every attachment
    /// in the cluster.
    node_attachments: HashMap<String, BTreeSet<String>>,
}

impl VolumeBinder {
    /// Empty binder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Informer add / update of a PV.
    pub fn upsert_pv(&mut self, pv: Arc<PersistentVolume>) {
        let key = pv.metadata.name.clone();
        self.pvs.upsert(&key, pv);
        self.sync_pv_index(&key);
    }

    /// Informer delete of a PV.
    pub fn remove_pv(&mut self, name: &str) {
        self.pvs.remove(name);
        self.sync_pv_index(name);
    }

    /// Synchronizes `available_pvs_by_class` and `pvs_by_claim_ref` for `name`
    /// against its current latest (possibly assumed) state in `self.pvs`.
    fn sync_pv_index(&mut self, name: &str) {
        let next = self.pvs.get(name).and_then(|pv| pv_index_key(pv));
        if self.pv_index_state.get(name) == next.as_ref() {
            return;
        }
        if let Some(old) = self.pv_index_state.remove(name) {
            match &old {
                PvIndexKey::Available(class) => {
                    if let Some(names) = self.available_pvs_by_class.get_mut(class.as_str()) {
                        names.remove(name);
                        if names.is_empty() {
                            self.available_pvs_by_class.remove(class.as_str());
                        }
                    }
                }
                PvIndexKey::ClaimRef(ns, claim_name) => {
                    if let Some(ns_map) = self.pvs_by_claim_ref.get_mut(ns.as_str()) {
                        if let Some(names) = ns_map.get_mut(claim_name.as_str()) {
                            names.remove(name);
                            if names.is_empty() {
                                ns_map.remove(claim_name.as_str());
                            }
                        }
                        if ns_map.is_empty() {
                            self.pvs_by_claim_ref.remove(ns.as_str());
                        }
                    }
                }
            }
        }
        if let Some(new_key) = next {
            match &new_key {
                PvIndexKey::Available(class) => {
                    self.available_pvs_by_class
                        .entry(class.clone())
                        .or_default()
                        .insert(name.to_owned());
                }
                PvIndexKey::ClaimRef(ns, claim_name) => {
                    self.pvs_by_claim_ref
                        .entry(ns.clone())
                        .or_default()
                        .entry(claim_name.clone())
                        .or_default()
                        .insert(name.to_owned());
                }
            }
            self.pv_index_state.insert(name.to_owned(), new_key);
        } else {
            if self.pv_index_state.capacity() > 256
                && self.pv_index_state.capacity() > self.pv_index_state.len().saturating_mul(4)
            {
                self.pv_index_state
                    .shrink_to(self.pv_index_state.len().saturating_mul(2));
            }
            if self.pvs_by_claim_ref.capacity() > 256
                && self.pvs_by_claim_ref.capacity() > self.pvs_by_claim_ref.len().saturating_mul(4)
            {
                self.pvs_by_claim_ref
                    .shrink_to(self.pvs_by_claim_ref.len().saturating_mul(2));
            }
        }
    }

    /// Informer add / update of a PVC.
    pub fn upsert_pvc(&mut self, pvc: Arc<PersistentVolumeClaim>) {
        let key = pvc_key(&pvc.metadata.namespace, &pvc.metadata.name);
        self.pvcs.upsert(&key, pvc);
    }

    /// Informer delete of a PVC.
    pub fn remove_pvc(&mut self, namespace: &str, name: &str) {
        self.pvcs.remove(&pvc_key(namespace, name));
    }

    /// Informer add / update / delete (`None`) of a StorageClass.
    pub fn set_class(&mut self, name: &str, class: Option<Arc<StorageClass>>) {
        set_or_remove(&mut self.classes, name, class);
    }

    /// Informer add / update / delete (`None`) of a CSINode.
    pub fn set_csi_node(&mut self, name: &str, node: Option<Arc<CSINode>>) {
        let lists_new = node.as_deref().is_some_and(lists_local_csi);
        let old = match node {
            Some(node) => self.csi_nodes.insert(name.to_owned(), node),
            None => self.csi_nodes.remove(name),
        };
        let lists_old = old.as_deref().is_some_and(lists_local_csi);
        self.local_csi_nodes = self
            .local_csi_nodes
            .saturating_add(usize::from(lists_new))
            .saturating_sub(usize::from(lists_old));
    }

    /// Informer add / update / delete (`None`) of a CSIDriver.
    pub fn set_csi_driver(&mut self, name: &str, driver: Option<Arc<CSIDriver>>) {
        set_or_remove(&mut self.csi_drivers, name, driver);
    }

    /// Informer add / update / delete (`None`) of a CSIStorageCapacity.
    pub fn set_capacity(&mut self, key: &str, cap: Option<Arc<CSIStorageCapacity>>) {
        set_or_remove(&mut self.capacities, key, cap);
    }

    /// Informer add / update / delete (`None`) of a `VolumeAttachment`: a
    /// live attachment occupies a CSI slot on its node (even with no pod).
    pub fn set_attachment(&mut self, name: &str, va: Option<&VolumeAttachment>) {
        if let Some(old) = self.attachments.remove(name) {
            self.unindex_attachment(&old.node, name);
        }
        let Some(va) = va else {
            return;
        };
        let src = &va.spec.source;
        let inline_handle = src
            .inline_volume_spec
            .as_deref()
            .and_then(|s| s.persistent_volume_source.csi.as_deref())
            .map(|c| c.volume_handle.clone());
        self.node_attachments
            .entry(va.spec.node_name.clone())
            .or_default()
            .insert(name.to_owned());
        self.attachments.insert(
            name.to_owned(),
            VaRef {
                node: va.spec.node_name.clone(),
                driver: va.spec.attacher.clone(),
                pv: src.persistent_volume_name.clone(),
                inline_handle,
            },
        );
    }

    /// Drops `name` from `node`'s attachment index (and the node entry once
    /// it is empty).
    fn unindex_attachment(&mut self, node: &str, name: &str) {
        if let Some(names) = self.node_attachments.get_mut(node) {
            names.remove(name);
            if names.is_empty() {
                self.node_attachments.remove(node);
            }
        }
    }

    /// Latest (possibly assumed) PV.
    #[must_use]
    pub fn pv(&self, name: &str) -> Option<&Arc<PersistentVolume>> {
        self.pvs.get(name)
    }

    /// Latest (possibly assumed) PVC.
    #[must_use]
    pub fn pvc(&self, namespace: &str, name: &str) -> Option<&Arc<PersistentVolumeClaim>> {
        self.pvcs.get(&pvc_key(namespace, name))
    }

    /// `true` while the PV carries an assumed (reserved) version.
    #[must_use]
    pub fn pv_is_assumed(&self, name: &str) -> bool {
        self.pvs.is_assumed(name)
    }

    /// `true` while the PVC carries an assumed (reserved) version.
    #[must_use]
    pub fn pvc_is_assumed(&self, namespace: &str, name: &str) -> bool {
        self.pvcs.is_assumed(&pvc_key(namespace, name))
    }

    /// Owner of the PV's assumed version.
    #[must_use]
    pub fn pv_owner(&self, name: &str) -> Option<&AssumeOwner> {
        self.pvs.owner(name)
    }

    /// Owner of the PVC's assumed version.
    #[must_use]
    pub fn pvc_owner(&self, namespace: &str, name: &str) -> Option<&AssumeOwner> {
        self.pvcs.owner(&pvc_key(namespace, name))
    }

    /// StorageClass by name.
    #[must_use]
    pub fn class(&self, name: &str) -> Option<&Arc<StorageClass>> {
        self.classes.get(name)
    }

    /// Records that `pod` runs (or is assumed) on `node` (CSI limits). The
    /// volumes planned at Reserve are kept for the same incarnation on the
    /// same node (the claims may not be observed bound yet).
    ///
    /// Stateless pods (no PVCs, no inline CSI volumes, and no existing planned
    /// reservations) are not retained in `node_pods` / `pod_nodes`.
    pub fn set_pod_node(&mut self, pod: &Pod, node: &str) {
        self.set_pod_node_inner(pod, node, None);
    }

    /// Reserve: records `pod` on `node` with the CSI volumes `vols` plans
    /// for its not-yet-bound claims, so later cycles charge them.
    pub fn reserve_pod_node(&mut self, pod: &Pod, node: &str, vols: &PodVolumes) {
        let planned = self.planned_volumes(&pod.metadata.namespace, vols);
        self.set_pod_node_inner(pod, node, Some(planned));
    }

    fn set_pod_node_inner(
        &mut self,
        pod: &Pod,
        node: &str,
        planned_override: Option<BTreeMap<String, (String, String)>>,
    ) {
        let uid = pod.metadata.uid.as_str();
        if self.pod_nodes.get(uid).is_some_and(|n| n != node) {
            self.remove_pod(uid);
        }
        let mut refs = PodRefs::of(pod);
        refs.planned = match planned_override {
            Some(planned) => planned,
            None => self
                .node_pods
                .get_mut(node)
                .and_then(|pods| pods.get_mut(uid))
                .map(|old| core::mem::take(&mut old.planned))
                .unwrap_or_default(),
        };
        if refs.claims.is_empty() && refs.inline.is_empty() && refs.planned.is_empty() {
            self.remove_pod(uid);
            return;
        }
        let uid_owned = uid.to_owned();
        self.node_pods
            .entry(node.to_owned())
            .or_default()
            .insert(uid_owned.clone(), refs);
        self.pod_nodes.insert(uid_owned, node.to_owned());
    }

    /// Forgets a pod's node volume usage.
    pub fn remove_pod(&mut self, uid: &str) {
        if let Some(node) = self.pod_nodes.remove(uid) {
            if let Some(pods) = self.node_pods.get_mut(&node) {
                pods.remove(uid);
                if pods.is_empty() {
                    self.node_pods.remove(&node);
                }
            }
            if self.pod_nodes.capacity() > 256
                && self.pod_nodes.capacity() > self.pod_nodes.len().saturating_mul(4)
            {
                self.pod_nodes
                    .shrink_to(self.pod_nodes.len().saturating_mul(2));
            }
            if self.node_pods.capacity() > 256
                && self.node_pods.capacity() > self.node_pods.len().saturating_mul(4)
            {
                self.node_pods
                    .shrink_to(self.node_pods.len().saturating_mul(2));
            }
        }
    }

    /// PreFilter: `None` when the pod references no claim (plugin skipped).
    ///
    /// # Errors
    ///
    /// [`PreFilterError`] (`UnschedulableAndUnresolvable`).
    pub fn pod_claims(&self, pod: &Pod) -> Result<Option<PodClaims>, PreFilterError> {
        let names = pod_claim_names(pod);
        if names.is_empty() {
            return Ok(None);
        }
        let ns = &pod.metadata.namespace;
        let mut out = PodClaims::default();
        let mut immediate = false;
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for c in &names {
            let Some(pvc) = self.pvcs.get(&pvc_key(ns, &c.claim)) else {
                return Err(PreFilterError::ClaimNotFound(c.claim.clone()));
            };
            if c.ephemeral && !claim_is_for_pod(pod, pvc) {
                return Err(PreFilterError::ClaimNotOwned {
                    claim: pvc_key(ns, &c.claim),
                    pod: pvc_key(ns, &pod.metadata.name),
                });
            }
            if pvc.metadata.deletion_timestamp.is_some() {
                return Err(PreFilterError::ClaimBeingDeleted(c.claim.clone()));
            }
            if pvc.status.phase == CLAIM_LOST {
                return Err(PreFilterError::ClaimLost {
                    claim: c.claim.clone(),
                    volume: pvc.spec.volume_name.clone(),
                });
            }
            // Every reference is validated; each claim is classified once.
            if !seen.insert(c.claim.as_str()) {
                continue;
            }
            if is_claim_fully_bound(pvc) {
                out.bound.push(Arc::clone(pvc));
            } else if pvc.spec.volume_name.is_empty()
                && is_delay_binding_mode(self.resolve_class(pvc).map(|c| &**c))
            {
                out.delay.push(Arc::clone(pvc));
            } else {
                immediate = true;
            }
        }
        if immediate {
            return Err(PreFilterError::UnboundImmediate);
        }
        Ok(Some(out))
    }

    /// `true` if any `ReadWriteOncePod` PVC referenced by `pod` (in `claims`)
    /// is already used by another active scheduled/assumed pod (not in
    /// `removed_pod_uids`). Enforces upstream `VolumeRestrictions` single-pod
    /// exclusivity cluster-wide.
    #[must_use]
    pub fn has_rwop_conflict(
        &self,
        pod: &Pod,
        claims: &PodClaims,
        removed_pod_uids: &[&str],
    ) -> bool {
        let pod_uid = pod.metadata.uid.as_str();
        for pvc in claims.bound.iter().chain(&claims.delay) {
            let pv = (!pvc.spec.volume_name.is_empty())
                .then(|| self.pvs.get(&pvc.spec.volume_name))
                .flatten();
            let is_rwop = pvc.spec.access_modes.iter().any(|m| m == RWOP)
                || pvc.status.access_modes.iter().any(|m| m == RWOP)
                || pv.is_some_and(|v| v.spec.access_modes.iter().any(|m| m == RWOP));
            if !is_rwop {
                continue;
            }
            for pods in self.node_pods.values() {
                for (other_uid, refs) in pods {
                    if other_uid == pod_uid || removed_pod_uids.contains(&other_uid.as_str()) {
                        continue;
                    }
                    if refs.namespace == pvc.metadata.namespace
                        && refs.claims.binary_search(&pvc.metadata.name).is_ok()
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Filter (`FindPodVolumes`): reasons the node is infeasible, plus the
    /// static bindings / provisions that make it feasible.
    #[must_use]
    pub fn find_pod_volumes(
        &self,
        claims: &PodClaims,
        node: NodeView<'_>,
    ) -> (ConflictReasons, PodVolumes) {
        let mut reasons = ConflictReasons::default();
        let mut vols = PodVolumes::default();
        for pvc in &claims.bound {
            if pvc.status.phase == CLAIM_LOST {
                reasons.insert(ConflictReasons::PV_NOT_EXIST);
                break;
            }
            match self.pvs.get(&pvc.spec.volume_name) {
                None => {
                    reasons.insert(ConflictReasons::PV_NOT_EXIST);
                    break;
                }
                Some(pv)
                    if !pv_node_affinity_matches(pv, node.labels, node.name)
                        || !self.pv_driver_on_node(pv, node) =>
                {
                    reasons.insert(ConflictReasons::NODE_CONFLICT);
                    break;
                }
                Some(_) => {}
            }
        }
        if claims.delay.is_empty() {
            return (reasons, vols);
        }
        let mut to_match = Vec::new();
        let mut to_provision = Vec::new();
        for pvc in &claims.delay {
            match annotation(&pvc.metadata, ANN_SELECTED_NODE) {
                Some(sel) if sel != node.name => {
                    // Fast path: provisioning already targets another node.
                    reasons.insert(ConflictReasons::BIND_CONFLICT);
                    return (reasons, PodVolumes::default());
                }
                Some(_) => to_provision.push(Arc::clone(pvc)),
                None => to_match.push(Arc::clone(pvc)),
            }
        }
        self.match_static(
            &mut to_match,
            node,
            &mut vols,
            &mut to_provision,
            &mut reasons,
        );
        if !to_provision.is_empty() {
            let (satisfied, sufficient) = self.check_provisions(&to_provision, node);
            if !satisfied {
                reasons.insert(ConflictReasons::BIND_CONFLICT);
            } else if !sufficient {
                reasons.insert(ConflictReasons::NOT_ENOUGH_SPACE);
            } else {
                vols.dynamic_provisions = to_provision;
            }
        }
        (reasons, vols)
    }

    /// `findMatchingVolumes`: smallest claims first, each PV chosen once.
    fn match_static(
        &self,
        to_match: &mut [Arc<PersistentVolumeClaim>],
        node: NodeView<'_>,
        vols: &mut PodVolumes,
        unmatched: &mut Vec<Arc<PersistentVolumeClaim>>,
        reasons: &mut ConflictReasons,
    ) {
        to_match.sort_by_key(|c| claim_request_nanos(c));
        let mut chosen: BTreeSet<String> = BTreeSet::new();
        for pvc in to_match.iter() {
            if claim_wants_default_class(pvc) {
                unmatched.push(Arc::clone(pvc));
                continue;
            }
            let class = claim_class(pvc);
            // Visit PVs referencing this claim first (pre-bound / reserved),
            // then unbound `Available` PVs in `class`, avoiding a full scan of
            // unrelated bound PVs in the cluster. Keep pre-bound PVs in the
            // candidate set so a pre-bound PV whose CSI driver is absent on
            // `node` blocks scheduling onto `node` instead of falling through
            // to dynamic provisioning; for general Available PVs, require the
            // PV's CSI driver to exist on `node`.
            let prebound = self
                .pvs_by_claim_ref
                .get(pvc.metadata.namespace.as_str())
                .and_then(|ns| ns.get(pvc.metadata.name.as_str()))
                .into_iter()
                .flatten();
            let available = self.available_pvs_by_class.get(class).into_iter().flatten();
            let candidates = prebound
                .chain(available)
                .filter_map(|name| self.pvs.get(name))
                .map(|a| &**a)
                .filter(|pv| {
                    probe::pv_scanned();
                    pv_class(pv) == class
                        && (is_volume_bound_to_claim(pv, pvc) || self.pv_driver_on_node(pv, node))
                });
            let hit = find_matching_volume(
                pvc,
                candidates,
                Some(node.as_match()),
                &|n| chosen.contains(n),
                true,
            )
            .map(|pv| pv.metadata.name.clone());
            match hit.and_then(|n| self.pvs.get(&n).map(|pv| (n, pv))) {
                Some((name, pv)) => {
                    if !self.pv_driver_on_node(pv, node) {
                        reasons.insert(ConflictReasons::NODE_CONFLICT);
                        continue;
                    }
                    vols.static_bindings.push(StaticBinding {
                        pv: Arc::clone(pv),
                        pvc: Arc::clone(pvc),
                    });
                    chosen.insert(name);
                }
                None => unmatched.push(Arc::clone(pvc)),
            }
        }
    }

    /// Persisted `StorageClass` of `pvc` (upstream `pv_helpers.go:96`
    /// `IsDelayBindingMode` & `volumebinding/binder.go:808-827`): only a
    /// persisted non-empty `spec.storageClassName` (or legacy beta annotation)
    /// resolves to a class. An unbound claim whose `storageClassName` is still
    /// `None` (omitted) returns `None` so the scheduler never speculatively
    /// matches or binds it before default-class assignment persists the
    /// immutable class name.
    fn resolve_class(&self, pvc: &PersistentVolumeClaim) -> Option<&Arc<StorageClass>> {
        let name = claim_class(pvc);
        if name.is_empty() {
            return None;
        }
        self.classes.get(name)
    }

    /// Whether the built-in node-local CSI driver (`local.csi.rustkube.io`) is
    /// active in this cluster: either its cluster-wide `CSIDriver` object exists
    /// or at least one node's `CSINode` advertises `local.csi.rustkube.io`.
    ///
    /// Checking `CSINode` presence in addition to `CSIDriver` ensures that
    /// deleting the cluster-wide `CSIDriver` object while the node plugin stays
    /// registered never disables local-driver node filtering for shimmed
    /// `rancher.io/local-path` claims or adopted PVs (which would otherwise
    /// select an agent without the plugin and stall in `WrongNode`), while
    /// preserving upstream / K3s behavior on `--no-local-csi` clusters where
    /// neither exists.
    fn local_csi_active(&self) -> bool {
        self.csi_drivers.contains_key(LOCAL_CSI_DRIVER) || self.local_csi_nodes > 0
    }

    /// Maps a shimmed provisioner (`rancher.io/local-path`) onto the built-in
    /// CSI driver (`local.csi.rustkube.io`) when the built-in driver is active
    /// ([`Self::local_csi_active`]), so nodes without the local driver in
    /// their `CSINode` are never selected for `local-path`
    /// `WaitForFirstConsumer` claims.
    fn effective_csi_driver<'a>(&self, provisioner: &'a str) -> &'a str {
        if provisioner == LOCAL_PATH_PROVISIONER && self.local_csi_active() {
            LOCAL_CSI_DRIVER
        } else {
            provisioner
        }
    }

    /// CSI driver required on `node` to mount `pv` (if any): `spec.csi.driver`
    /// (mapped through [`Self::effective_csi_driver`]), or `LOCAL_CSI_DRIVER`
    /// for an adopted `rancher.io/local-path` `hostPath` / `local` PV when the
    /// built-in local CSI driver is active ([`Self::local_csi_active`]).
    fn pv_csi_driver<'a>(&self, pv: &'a PersistentVolume) -> Option<&'a str> {
        let src = &pv.spec.persistent_volume_source;
        if let Some(csi) = src.csi.as_deref().filter(|c| !c.driver.is_empty()) {
            return Some(self.effective_csi_driver(&csi.driver));
        }
        if (src.host_path.is_some() || src.local.is_some()) && self.local_csi_active() {
            let provisioned_by = annotation(&pv.metadata, ANN_DYNAMICALLY_PROVISIONED);
            let is_local_path = provisioned_by == Some(LOCAL_PATH_PROVISIONER)
                || pv.spec.storage_class_name == "local-path"
                || self
                    .classes
                    .get(pv_class(pv))
                    .is_some_and(|sc| sc.provisioner == LOCAL_PATH_PROVISIONER);
            if is_local_path {
                return Some(LOCAL_CSI_DRIVER);
            }
        }
        None
    }

    /// Whether `node` can mount `pv` for the built-in node-local CSI driver
    /// (`local.csi.rustkube.io` / adopted `rancher.io/local-path` PVs).
    ///
    /// Upstream Kubernetes `VolumeBinding` (`checkBoundClaims` /
    /// `findMatchingVolumes`) checks `nodeAffinity` rather than `CSINode` for
    /// external CSI drivers, so external drivers (such as attach-only or
    /// third-party CSI drivers) are not rejected here; only the built-in
    /// node-local driver requires a matching `CSINode` entry on `node`.
    ///
    /// For the built-in driver the `CSINode` registration is checked even
    /// when the cluster-wide `CSIDriver` object is absent (deleted, not yet
    /// restored, or never created): a PV that explicitly names
    /// `local.csi.rustkube.io` is only mountable on a node whose plugin is
    /// registered, so the missing `CSIDriver` must never widen placement to
    /// agents without the driver.
    fn pv_driver_on_node(&self, pv: &PersistentVolume, node: NodeView<'_>) -> bool {
        match self.pv_csi_driver(pv) {
            Some(driver) if driver == LOCAL_CSI_DRIVER => {
                self.csi_node_lists_driver(LOCAL_CSI_DRIVER, node)
            }
            _ => true,
        }
    }

    /// `checkVolumeProvisions` → `(satisfied, sufficient_storage)`.
    fn check_provisions(
        &self,
        claims: &[Arc<PersistentVolumeClaim>],
        node: NodeView<'_>,
    ) -> (bool, bool) {
        for pvc in claims {
            let Some(class) = self.resolve_class(pvc) else {
                return (false, true);
            };
            let prov = class.provisioner.as_str();
            if prov.is_empty() || prov == NOT_SUPPORTED_PROVISIONER {
                return (false, true);
            }
            let effective = self.effective_csi_driver(prov);
            if !topology_terms_match(&class.allowed_topologies, node.labels)
                || !self.csi_driver_on_node(effective, node)
            {
                return (false, true);
            }
            if !self.has_enough_capacity(effective, pvc, class, node) {
                return (true, false);
            }
        }
        (true, true)
    }

    /// `CSIDriver.spec.preventPodSchedulingIfMissing` (upstream
    /// `pkg/scheduler/framework/plugins/nodevolumelimits/csi.go`
    /// `checkCSIDriverOnNode`, default `false`).
    ///
    /// The built-in node-local driver (`local.csi.rustkube.io`) always requires
    /// `CSINode` registration even when API defaulting persists
    /// `preventPodSchedulingIfMissing = Some(false)`, because node-local
    /// volumes cannot mount on an agent node lacking the built-in driver.
    fn prevent_pod_scheduling_if_missing(&self, driver: &str) -> bool {
        if driver == LOCAL_CSI_DRIVER {
            return true;
        }
        self.csi_drivers
            .get(driver)
            .and_then(|d| d.spec.prevent_pod_scheduling_if_missing)
            .unwrap_or(false)
    }

    /// Checks `CSINode` registration / topology keys for a CSI provisioner:
    /// when the driver is present on `CSINode`, every topology key it reports
    /// must exist in `node.labels`; when it is missing from `CSINode`, the
    /// node is rejected iff `CSIDriver.spec.preventPodSchedulingIfMissing` is
    /// `true` (matching upstream `nodevolumelimits/csi.go` and
    /// `volumebinding`), and always rejected for the built-in node-local
    /// driver (`local.csi.rustkube.io`).
    fn csi_driver_on_node(&self, driver: &str, node: NodeView<'_>) -> bool {
        let driver = self.effective_csi_driver(driver);
        if driver == LOCAL_CSI_DRIVER {
            return self.csi_node_lists_driver(LOCAL_CSI_DRIVER, node);
        }
        if !self.csi_drivers.contains_key(driver) {
            return true;
        }
        let node_driver = self
            .csi_nodes
            .get(node.name)
            .and_then(|n| n.spec.drivers.as_deref())
            .and_then(|ds| ds.iter().find(|d| d.name == driver));
        match node_driver {
            Some(d) => d
                .topology_keys
                .as_deref()
                .unwrap_or_default()
                .iter()
                .all(|k| node.labels.contains_key(k)),
            None => !self.prevent_pod_scheduling_if_missing(driver),
        }
    }

    /// Whether `node`'s `CSINode` lists `driver` with every topology key it
    /// reports present in the node labels (independent of whether a
    /// cluster-wide `CSIDriver` object exists).
    fn csi_node_lists_driver(&self, driver: &str, node: NodeView<'_>) -> bool {
        self.csi_nodes
            .get(node.name)
            .and_then(|n| n.spec.drivers.as_deref())
            .and_then(|ds| ds.iter().find(|d| d.name == driver))
            .is_some_and(|d| {
                d.topology_keys
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .all(|k| node.labels.contains_key(k))
            })
    }

    /// `hasEnoughCapacity` (only for drivers with `storageCapacity: true`).
    fn has_enough_capacity(
        &self,
        provisioner: &str,
        pvc: &PersistentVolumeClaim,
        class: &StorageClass,
        node: NodeView<'_>,
    ) -> bool {
        let has_request = pvc
            .spec
            .resources
            .requests
            .as_ref()
            .is_some_and(|r| r.contains_key(RESOURCE_STORAGE));
        let tracked = self
            .csi_drivers
            .get(provisioner)
            .and_then(|d| d.spec.storage_capacity)
            .unwrap_or(false);
        if !has_request || !tracked {
            return true;
        }
        let want = claim_request_nanos(pvc);
        self.capacities.values().any(|c| {
            let limit = c.maximum_volume_size.as_ref().or(c.capacity.as_ref());
            c.storage_class_name == class.metadata.name
                && limit
                    .and_then(rk_api_meta::Quantity::as_nanos_i128)
                    .is_some_and(|l| l >= want)
                && c.node_topology
                    .as_deref()
                    .is_some_and(|sel| sel.matches(node.labels).unwrap_or(false))
        })
    }

    /// `(provisioner, unbound-<key>)` of a claim left to dynamic
    /// provisioning (`None` for static-only / unknown classes).
    fn provisioner_volume(
        &self,
        ns: &str,
        pvc: &PersistentVolumeClaim,
    ) -> Option<(String, String)> {
        let class = self.resolve_class(pvc)?;
        let prov = class.provisioner.as_str();
        if prov.is_empty() || prov == NOT_SUPPORTED_PROVISIONER {
            return None;
        }
        let driver = self.effective_csi_driver(prov);
        Some((
            driver.to_owned(),
            format!("unbound-{}", pvc_key(ns, &pvc.metadata.name)),
        ))
    }

    /// claim → `(driver, handle)` planned by `vols`: the chosen PV's
    /// `spec.csi` for static bindings (never the class provisioner, which is
    /// `kubernetes.io/no-provisioner` for static classes), the provisioner
    /// for dynamic provisionings.
    fn planned_volumes(&self, ns: &str, vols: &PodVolumes) -> BTreeMap<String, (String, String)> {
        let mut out = BTreeMap::new();
        for b in &vols.static_bindings {
            if let Some(csi) = b.pv.spec.persistent_volume_source.csi.as_deref() {
                out.insert(
                    b.pvc.metadata.name.clone(),
                    (csi.driver.clone(), csi.volume_handle.clone()),
                );
            }
        }
        for c in &vols.dynamic_provisions {
            if let Some(v) = self.provisioner_volume(ns, c) {
                out.insert(c.metadata.name.clone(), v);
            }
        }
        out
    }

    /// `(driver, handle)` of one claim for CSI limit accounting: the bound
    /// PV, else the Reserve-time plan, else the class provisioner.
    fn csi_volume_of(&self, refs: &PodRefs, claim: &str) -> Option<(String, String)> {
        let pvc = self.pvcs.get(&pvc_key(&refs.namespace, claim));
        if let Some(pvc) = pvc.filter(|p| !p.spec.volume_name.is_empty()) {
            if let Some(pv) = self.pvs.get(&pvc.spec.volume_name) {
                let csi = pv.spec.persistent_volume_source.csi.as_deref()?;
                return Some((csi.driver.clone(), csi.volume_handle.clone()));
            }
        }
        if let Some(v) = refs.planned.get(claim) {
            return Some(v.clone());
        }
        let pvc = pvc?;
        if !pvc.spec.volume_name.is_empty() {
            return None;
        }
        self.provisioner_volume(&refs.namespace, pvc)
    }

    fn pod_csi_volumes(&self, refs: &PodRefs, out: &mut BTreeSet<LimitSlot>) {
        for c in &refs.claims {
            if let Some((driver, handle)) = self.csi_volume_of(refs, c) {
                out.insert((driver, VolumeLimitKey::Handle(handle)));
            }
        }
        out.extend(
            refs.inline
                .iter()
                .map(|(d, h)| (d.clone(), VolumeLimitKey::Handle(h.clone()))),
        );
    }

    /// `(driver, handle)` occupied by an attachment: always charged to its
    /// `spec.attacher`. The PV's (or inline spec's) handle is only used as
    /// the dedup key when its driver is the attacher AND
    /// `(handle, attacher, node)` hashes to the attachment's name;
    /// otherwise (e.g. the PV was recreated with another driver or handle)
    /// the attachment keeps its own [`VolumeLimitKey::UnresolvedAttachment`]
    /// key, so it can never be erased from, or collapsed into another
    /// volume of (whatever that volume's handle string), its driver's
    /// occupied slots.
    fn attachment_volume(&self, name: &str, va: &VaRef) -> LimitSlot {
        let driver = &va.driver;
        let handle = va.inline_handle.clone().or_else(|| {
            let pv = self.pvs.get(va.pv.as_deref()?)?;
            let csi = pv.spec.persistent_volume_source.csi.as_deref()?;
            (csi.driver == *driver).then(|| csi.volume_handle.clone())
        });
        match handle {
            Some(h) if volume_attachment_name(&h, driver, &va.node) == name => {
                (driver.clone(), VolumeLimitKey::Handle(h))
            }
            _ => (
                driver.clone(),
                VolumeLimitKey::UnresolvedAttachment(name.to_owned()),
            ),
        }
    }

    /// Deduplicated union of every CSI volume occupying a slot on `node`:
    /// live `VolumeAttachment`s, assigned pods' volumes and active scheduler
    /// reservations (assumed pods with their planned volumes), except the
    /// pod `skip_uid` and the pods in `removed_uids` (preemption victims;
    /// their live `VolumeAttachment`s keep charging the node until detached).
    fn node_volumes(
        &self,
        node: &str,
        skip_uid: &str,
        removed_uids: &[&str],
    ) -> BTreeSet<LimitSlot> {
        let mut out = BTreeSet::new();
        for name in self.node_attachments.get(node).into_iter().flatten() {
            probe::attachment_visited();
            if let Some(va) = self.attachments.get(name).filter(|va| va.node == node) {
                out.insert(self.attachment_volume(name, va));
            }
        }
        for (uid, refs) in self.node_pods.get(node).into_iter().flatten() {
            if uid != skip_uid && !removed_uids.contains(&uid.as_str()) {
                self.pod_csi_volumes(refs, &mut out);
            }
        }
        out
    }

    /// `NodeVolumeLimits` (CSI, upstream `nodevolumelimits/csi.go`): checks
    /// `CSIDriver.spec.preventPodSchedulingIfMissing` before numeric limits
    /// for every CSI driver the pod uses (bound claims, static bindings,
    /// dynamic WFFC provisions and inline CSI volumes), rejecting a node
    /// missing the driver when `preventPodSchedulingIfMissing == true`, and
    /// otherwise enforcing `CSINode.spec.drivers[].allocatable.count`.
    #[must_use]
    pub fn volume_limits_ok(&self, pod: &Pod, node: NodeView<'_>, vols: &PodVolumes) -> bool {
        self.volume_limits_check(pod, node, vols).is_ok()
    }

    /// [`Self::volume_limits_ok`] with the concrete violation.
    ///
    /// # Errors
    /// [`VolumeLimitViolation::DriverNotInstalled`] when a driver with
    /// `preventPodSchedulingIfMissing` is missing from the node's `CSINode`,
    /// else [`VolumeLimitViolation::MaxVolumeCount`] when the numeric count
    /// would be exceeded.
    pub fn volume_limits_check(
        &self,
        pod: &Pod,
        node: NodeView<'_>,
        vols: &PodVolumes,
    ) -> Result<(), VolumeLimitViolation> {
        self.volume_limits_check_without(pod, node, vols, &[])
    }

    /// [`Self::volume_limits_ok_without`] with the concrete violation.
    ///
    /// # Errors
    /// As [`Self::volume_limits_check`].
    pub fn volume_limits_check_without(
        &self,
        pod: &Pod,
        node: NodeView<'_>,
        vols: &PodVolumes,
        removed_uids: &[&str],
    ) -> Result<(), VolumeLimitViolation> {
        let mut mine = PodRefs::of(pod);
        mine.planned = self.planned_volumes(&pod.metadata.namespace, vols);
        let mut new_vols = BTreeSet::new();
        self.pod_csi_volumes(&mine, &mut new_vols);
        if new_vols.is_empty() {
            return Ok(());
        }
        let drivers = self
            .csi_nodes
            .get(node.name)
            .and_then(|n| n.spec.drivers.as_deref())
            .unwrap_or_default();
        let mut checked_drivers: BTreeSet<&str> = BTreeSet::new();
        let mut attached: Option<BTreeSet<LimitSlot>> = None;
        for (driver, _) in &new_vols {
            if !checked_drivers.insert(driver.as_str()) {
                continue;
            }
            let Some(node_driver) = drivers.iter().find(|d| d.name == *driver) else {
                if self.prevent_pod_scheduling_if_missing(driver) {
                    return Err(VolumeLimitViolation::DriverNotInstalled(driver.clone()));
                }
                continue;
            };
            let Some(limit) = node_driver.allocatable.as_deref().and_then(|a| a.count) else {
                continue;
            };
            let limit = usize::try_from(limit).unwrap_or(0);
            let attached = attached.get_or_insert_with(|| {
                self.node_volumes(node.name, &pod.metadata.uid, removed_uids)
            });
            let have = attached.iter().filter(|(drv, _)| drv == driver).count();
            let add = new_vols
                .iter()
                .filter(|v| v.0 == *driver && !attached.contains(*v))
                .count();
            if add > 0 && have + add > limit {
                return Err(VolumeLimitViolation::MaxVolumeCount);
            }
        }
        Ok(())
    }

    /// [`Self::volume_limits_ok`] with the pods in `removed_uids`
    /// hypothetically removed from the node (preemption simulation): their
    /// pod-referenced volumes stop counting, live `VolumeAttachment`s keep
    /// counting.
    #[must_use]
    pub fn volume_limits_ok_without(
        &self,
        pod: &Pod,
        node: NodeView<'_>,
        vols: &PodVolumes,
        removed_uids: &[&str],
    ) -> bool {
        self.volume_limits_check_without(pod, node, vols, removed_uids)
            .is_ok()
    }

    /// Score (`VolumeBinding` static-binding utilization, `0..=100`): the
    /// mean per-class `requested / capacity` of the chosen PVs, so the node
    /// whose matching PVs fit tightest scores highest.
    #[must_use]
    pub fn score(&self, vols: &PodVolumes) -> i64 {
        let mut per_class: BTreeMap<&str, (i128, i128)> = BTreeMap::new();
        for b in &vols.static_bindings {
            let e = per_class.entry(pv_class(&b.pv)).or_default();
            e.0 = e.0.saturating_add(claim_request_nanos(&b.pvc));
            e.1 = e.1.saturating_add(pv_capacity_nanos(&b.pv));
        }
        if per_class.is_empty() {
            return 0;
        }
        let mut total = 0i128;
        for (req, cap) in per_class.values() {
            total += if *cap <= 0 {
                0
            } else {
                (req.saturating_mul(100) / cap).clamp(0, 100)
            };
        }
        let n = i128::try_from(per_class.len()).unwrap_or(1).max(1);
        i64::try_from(total / n).unwrap_or(0)
    }

    /// Reserve (`AssumePodVolumes`): assumes, owned by `owner`, every
    /// static binding's `claimRef` and every provisioned claim's
    /// `selected-node`. An entry that already carries the wanted state
    /// (e.g. reserved by another pod sharing the claim) is planned but not
    /// owned. The plan also records every claim of `pod` already fully
    /// `Bound` now ([`BindPlan::bound_claims`]).
    ///
    /// Returns `None` **only** when `pod` references no claim at all: a pod
    /// whose claims are ALL already bound (nothing to write) still gets a
    /// plan, so PreBind always re-verifies its bound claims
    /// ([`check_bound_claim`]: still `Bound`, not `Lost`, node affinity
    /// against the node's **current** labels) before `pods/binding`.
    ///
    /// # Errors
    ///
    /// An assumption conflicted with another owner's reservation or an
    /// out-of-sync version (everything assumed so far is reverted).
    pub fn assume_pod_volumes(
        &mut self,
        pod: &Pod,
        node: NodeView<'_>,
        vols: &PodVolumes,
        owner: &AssumeOwner,
    ) -> Result<Option<BindPlan>, String> {
        if pod_claim_names(pod).is_empty() {
            return Ok(None);
        }
        let mut plan = BindPlan {
            node: node.name.to_owned(),
            owner: owner.clone(),
            static_bindings: Vec::with_capacity(vols.static_bindings.len()),
            provisions: Vec::with_capacity(vols.dynamic_provisions.len()),
            bound_claims: self.bound_claims_of(pod),
        };
        for b in &vols.static_bindings {
            if claim_wants_default_class(&b.pvc) {
                self.revert(&plan);
                return Err(format!(
                    "claim {}/{} has omitted storageClassName; refusing speculative PV assume",
                    b.pvc.metadata.namespace, b.pvc.metadata.name
                ));
            }
            let (pv, dirty) = bind_volume_to_claim(&b.pv, &b.pvc);
            if dirty {
                if let Err(e) = self.pvs.assume(&pv.metadata.name, pv.clone(), owner) {
                    self.revert(&plan);
                    return Err(e.0);
                }
                self.sync_pv_index(&pv.metadata.name);
            }
            plan.static_bindings.push(PlannedBinding {
                pv,
                pvc: Arc::clone(&b.pvc),
                owned: dirty,
            });
        }
        for c in &vols.dynamic_provisions {
            if claim_wants_default_class(c) {
                self.revert(&plan);
                return Err(format!(
                    "claim {}/{} has omitted storageClassName; refusing speculative provision assume",
                    c.metadata.namespace, c.metadata.name
                ));
            }
            let already = annotation(&c.metadata, ANN_SELECTED_NODE) == Some(node.name);
            let mut pvc = PersistentVolumeClaim::clone(c);
            if !already {
                set_annotation(&mut pvc.metadata, ANN_SELECTED_NODE, node.name);
                let key = pvc_key(&pvc.metadata.namespace, &pvc.metadata.name);
                if let Err(e) = self.pvcs.assume(&key, pvc.clone(), owner) {
                    self.revert(&plan);
                    return Err(e.0);
                }
            }
            plan.provisions.push(PlannedProvision {
                pvc,
                owned: !already,
            });
        }
        Ok(Some(plan))
    }

    /// The pod's claims that are fully `Bound` now (PreFilter's
    /// [`PodClaims::bound`]), with the UIDs of the claim and its PV, for
    /// [`BindPlan::bound_claims`]. A PV missing from the cache records an
    /// empty UID (re-verification then fails closed).
    #[must_use]
    pub fn bound_claims_of(&self, pod: &Pod) -> Vec<BoundClaim> {
        let Ok(Some(claims)) = self.pod_claims(pod) else {
            return Vec::new();
        };
        claims
            .bound
            .iter()
            .map(|pvc| BoundClaim {
                namespace: pvc.metadata.namespace.clone(),
                name: pvc.metadata.name.clone(),
                pvc_uid: pvc.metadata.uid.clone(),
                pv_name: pvc.spec.volume_name.clone(),
                pv_uid: self
                    .pvs
                    .get(&pvc.spec.volume_name)
                    .map(|pv| pv.metadata.uid.clone())
                    .unwrap_or_default(),
            })
            .collect()
    }

    /// Unreserve (`RevertAssumedPodVolumes`): restores only the entries
    /// `plan.owner` assumed. Returns `true` when any assumption was released
    /// (pods parked on those volumes should be woken).
    pub fn revert(&mut self, plan: &BindPlan) -> bool {
        let mut released = false;
        for b in plan.static_bindings.iter().filter(|b| b.owned) {
            if self.pvs.restore(&b.pv.metadata.name, &plan.owner) {
                self.sync_pv_index(&b.pv.metadata.name);
                released = true;
            }
        }
        for p in plan.provisions.iter().filter(|p| p.owned) {
            let key = pvc_key(&p.pvc.metadata.namespace, &p.pvc.metadata.name);
            released |= self.pvcs.restore(&key, &plan.owner);
        }
        released
    }
}

/// Whether a `CSINode` lists the built-in local CSI driver.
fn lists_local_csi(node: &CSINode) -> bool {
    probe::csi_node_scanned();
    node.spec
        .drivers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|d| d.name == LOCAL_CSI_DRIVER)
}

fn set_or_remove<T>(map: &mut HashMap<String, Arc<T>>, key: &str, v: Option<Arc<T>>) {
    match v {
        Some(v) => {
            map.insert(key.to_owned(), v);
        }
        None => {
            map.remove(key);
        }
    }
}

fn inline_csi(pod: &Pod) -> Vec<(String, String)> {
    pod.spec
        .volumes
        .iter()
        .filter_map(|v| {
            v.volume_source
                .csi
                .as_deref()
                .map(|c| (c.driver.clone(), format!("{}-{}", pod.metadata.uid, v.name)))
        })
        .collect()
}

/// Test-only work counters for the per-node Filter hot path (no-ops, and
/// fully inlined away, outside `cfg(test)`).
#[cfg(not(test))]
mod probe {
    #[inline]
    pub(super) const fn csi_node_scanned() {}
    #[inline]
    pub(super) const fn attachment_visited() {}
    #[inline]
    pub(super) const fn pv_scanned() {}
}

/// Test-only work counters for the per-node Filter hot path (thread-local,
/// so parallel tests never pollute each other).
#[cfg(test)]
mod probe {
    use std::cell::Cell;

    thread_local! {
        static CSI_NODE_SCANS: Cell<usize> = const { Cell::new(0) };
        static ATTACHMENT_VISITS: Cell<usize> = const { Cell::new(0) };
        static PV_SCANS: Cell<usize> = const { Cell::new(0) };
    }

    /// One `CSINode` inspected for the built-in local CSI driver.
    pub(super) fn csi_node_scanned() {
        CSI_NODE_SCANS.with(|c| c.set(c.get().saturating_add(1)));
    }

    /// One `VolumeAttachment` visited while charging a node's CSI slots.
    pub(super) fn attachment_visited() {
        ATTACHMENT_VISITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    /// One PV inspected as a candidate in `match_static`.
    pub(super) fn pv_scanned() {
        PV_SCANS.with(|c| c.set(c.get().saturating_add(1)));
    }

    /// `(csi_node_scans, attachment_visits)` since the last call (resets).
    pub(super) fn take() -> (usize, usize) {
        (
            CSI_NODE_SCANS.with(|c| c.replace(0)),
            ATTACHMENT_VISITS.with(|c| c.replace(0)),
        )
    }

    /// PVs inspected in `match_static` since the last call (resets).
    pub(super) fn take_pv_scans() -> usize {
        PV_SCANS.with(|c| c.replace(0))
    }
}

fn rv(meta: &rk_api_meta::ObjectMeta) -> u64 {
    crate::assume::rv_of(meta)
}

fn claim_ref_matches(pv: &PersistentVolume, pvc: &PersistentVolumeClaim) -> bool {
    pv.spec.claim_ref.as_deref().is_some_and(|r| {
        !r.uid.is_empty()
            && r.uid == pvc.metadata.uid
            && r.name == pvc.metadata.name
            && r.namespace == pvc.metadata.namespace
    })
}

/// Completion of one bound pair: both halves of the bidirectional binding,
/// both phases `Bound`, and the PV's node affinity against the **current**
/// node labels.
fn check_bound_pair(
    pv: &PersistentVolume,
    pvc: &PersistentVolumeClaim,
    node: NodeView<'_>,
) -> BindingCheck {
    if pvc.spec.volume_name != pv.metadata.name {
        return BindingCheck::Failed(format!(
            "claim {:?} bound to volume {:?}, not {:?}",
            pvc.metadata.name, pvc.spec.volume_name, pv.metadata.name
        ));
    }
    if !claim_ref_matches(pv, pvc) {
        return BindingCheck::Failed(format!(
            "pv {:?} claimRef does not match claim {:?} (uid {:?})",
            pv.metadata.name, pvc.metadata.name, pvc.metadata.uid
        ));
    }
    if !pv_node_affinity_matches(pv, node.labels, node.name) {
        return BindingCheck::Failed(format!(
            "pv {:?} node affinity doesn't match node {:?}",
            pv.metadata.name, node.name
        ));
    }
    if pv.status.phase == VOLUME_BOUND && pvc.status.phase == CLAIM_BOUND {
        BindingCheck::Complete
    } else {
        BindingCheck::Pending
    }
}

/// PreBind `checkBindings` for one static binding: `expected_pv` is the PV
/// as written by PreBind (its `resourceVersion` is the floor for `api_pv`),
/// `expected_pvc` the claim it was reserved for; `node` carries the node's
/// **current** labels.
///
/// Fails when either object vanished or was recreated (UID), the claim is
/// `Lost`, `claimRef` was reset or points elsewhere, the claim bound
/// another volume, or the PV's node affinity no longer admits the node.
/// Complete only once both halves and both phases are `Bound`.
#[must_use]
pub fn check_static_binding(
    expected_pv: &PersistentVolume,
    expected_pvc: &PersistentVolumeClaim,
    api_pv: Option<&PersistentVolume>,
    api_pvc: Option<&PersistentVolumeClaim>,
    node: NodeView<'_>,
) -> BindingCheck {
    let (Some(pv), Some(pvc)) = (api_pv, api_pvc) else {
        return BindingCheck::Failed(format!(
            "failed to check binding: pv {:?} or its claim not found",
            expected_pv.metadata.name
        ));
    };
    if pv.metadata.uid != expected_pv.metadata.uid {
        return BindingCheck::Failed(format!(
            "pv {:?} was recreated (uid {:?}, expected {:?})",
            pv.metadata.name, pv.metadata.uid, expected_pv.metadata.uid
        ));
    }
    if pvc.metadata.uid != expected_pvc.metadata.uid {
        return BindingCheck::Failed(format!(
            "claim {:?} was recreated (uid {:?}, expected {:?})",
            pvc.metadata.name, pvc.metadata.uid, expected_pvc.metadata.uid
        ));
    }
    if rv(&expected_pv.metadata) > rv(&pv.metadata) {
        return BindingCheck::Pending;
    }
    if pvc.status.phase == CLAIM_LOST {
        return BindingCheck::Failed(format!("claim {:?} is Lost", pvc.metadata.name));
    }
    if !pv_node_affinity_matches(pv, node.labels, node.name) {
        return BindingCheck::Failed(format!(
            "pv {:?} node affinity doesn't match node {:?}",
            pv.metadata.name, node.name
        ));
    }
    if pv
        .spec
        .claim_ref
        .as_deref()
        .is_none_or(|r| r.uid.is_empty())
    {
        return BindingCheck::Failed(format!("ClaimRef got reset for pv {:?}", pv.metadata.name));
    }
    if !claim_ref_matches(pv, pvc) {
        return BindingCheck::Failed(format!(
            "pv {:?} is bound to another claim",
            pv.metadata.name
        ));
    }
    if claim_wants_default_class(pvc)
        || (has_annotation(&pv.metadata, ANN_BOUND_BY_CONTROLLER)
            && claim_class(pvc) != pv_class(pv))
    {
        return BindingCheck::Failed(format!(
            "claim {:?} class {:?} does not match controller-bound pv {:?} class {:?}",
            pvc.metadata.name,
            pvc.spec.storage_class_name,
            pv.metadata.name,
            pv_class(pv)
        ));
    }
    if !is_claim_fully_bound(pvc) {
        return BindingCheck::Pending;
    }
    check_bound_pair(pv, pvc, node)
}

/// PreBind `checkBindings` for one provisioned claim: `expected` is the PVC
/// as written by PreBind; `api_pv` the PV named by the live claim's
/// `spec.volumeName`; `node` carries the node's **current** labels.
///
/// Fails when the claim vanished or was recreated (UID), is `Lost`, lost /
/// changed its `selected-node`, or bound a PV whose `claimRef` or node
/// affinity does not match. Complete only once both halves and both phases
/// are `Bound`.
#[must_use]
pub fn check_provisioned_claim(
    expected: &PersistentVolumeClaim,
    api_pvc: Option<&PersistentVolumeClaim>,
    api_pv: Option<&PersistentVolume>,
    node: NodeView<'_>,
) -> BindingCheck {
    let Some(pvc) = api_pvc else {
        return BindingCheck::Failed(format!(
            "failed to check binding: claim {:?} not found",
            expected.metadata.name
        ));
    };
    if pvc.metadata.uid != expected.metadata.uid {
        return BindingCheck::Failed(format!(
            "claim {:?} was recreated (uid {:?}, expected {:?})",
            pvc.metadata.name, pvc.metadata.uid, expected.metadata.uid
        ));
    }
    if rv(&expected.metadata) > rv(&pvc.metadata) {
        return BindingCheck::Pending;
    }
    if pvc.status.phase == CLAIM_LOST {
        return BindingCheck::Failed(format!("claim {:?} is Lost", pvc.metadata.name));
    }
    match annotation(&pvc.metadata, ANN_SELECTED_NODE) {
        None => {
            return BindingCheck::Failed(format!(
                "selectedNode annotation reset for PVC {:?}",
                pvc.metadata.name
            ));
        }
        Some(n) if n != node.name => {
            return BindingCheck::Failed(format!(
                "provisioning failed for PVC {:?}",
                pvc.metadata.name
            ));
        }
        Some(_) => {}
    }
    if pvc.spec.volume_name.is_empty() {
        return BindingCheck::Pending;
    }
    // A PV not yet observed is tolerated (API propagation delay).
    let Some(pv) = api_pv.filter(|pv| pv.metadata.name == pvc.spec.volume_name) else {
        return BindingCheck::Pending;
    };
    if !pv_node_affinity_matches(pv, node.labels, node.name) {
        return BindingCheck::Failed(format!(
            "pv {:?} node affinity doesn't match node {:?}",
            pv.metadata.name, node.name
        ));
    }
    if pv.spec.claim_ref.is_some() && !claim_ref_matches(pv, pvc) {
        return BindingCheck::Failed(format!(
            "pv {:?} is bound to another claim",
            pv.metadata.name
        ));
    }
    if !is_claim_fully_bound(pvc) || pv.spec.claim_ref.is_none() {
        return BindingCheck::Pending;
    }
    check_bound_pair(pv, pvc, node)
}

/// PreBind re-verification of a claim that was already `Bound` at Reserve
/// (`expected`): `api_pvc` / `api_pv` are live reads of the claim and of
/// `expected.pv_name`; `node` carries the node's **current** labels.
///
/// Fails when either object vanished or was recreated (UID), the claim is
/// `Lost`, now names another volume, either half of the binding no longer
/// points at the other, either phase left `Bound`, or the PV's node
/// affinity no longer admits the node. Never `Pending`: the claim was
/// bound, so anything short of [`BindingCheck::Complete`] is a failure.
#[must_use]
pub fn check_bound_claim(
    expected: &BoundClaim,
    api_pvc: Option<&PersistentVolumeClaim>,
    api_pv: Option<&PersistentVolume>,
    node: NodeView<'_>,
) -> BindingCheck {
    let (Some(pvc), Some(pv)) = (api_pvc, api_pv) else {
        return BindingCheck::Failed(format!(
            "bound claim {:?} or its volume {:?} not found",
            expected.name, expected.pv_name
        ));
    };
    if pvc.metadata.uid != expected.pvc_uid {
        return BindingCheck::Failed(format!(
            "claim {:?} was recreated (uid {:?}, expected {:?})",
            pvc.metadata.name, pvc.metadata.uid, expected.pvc_uid
        ));
    }
    if pvc.status.phase == CLAIM_LOST {
        return BindingCheck::Failed(format!("claim {:?} is Lost", pvc.metadata.name));
    }
    if pvc.spec.volume_name != expected.pv_name || pv.metadata.name != expected.pv_name {
        return BindingCheck::Failed(format!(
            "claim {:?} is bound to volume {:?}, expected {:?}",
            pvc.metadata.name, pvc.spec.volume_name, expected.pv_name
        ));
    }
    if pv.metadata.uid != expected.pv_uid {
        return BindingCheck::Failed(format!(
            "pv {:?} was recreated (uid {:?}, expected {:?})",
            pv.metadata.name, pv.metadata.uid, expected.pv_uid
        ));
    }
    match check_bound_pair(pv, pvc, node) {
        BindingCheck::Pending => BindingCheck::Failed(format!(
            "claim {:?} / pv {:?} is no longer Bound",
            pvc.metadata.name, pv.metadata.name
        )),
        other => other,
    }
}

/// The `(pv name, pv uid)` a dynamically provisioned claim was first
/// observed bound to during one PreBind attempt (`None`: not seen yet).
///
/// Once latched, any later poll observing another PV name, another PV UID
/// (the PV was deleted and recreated under the same name) or no PV at all
/// fails the PreBind, so scheduling retries with fresh validation instead
/// of silently accepting a different volume.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProvisionLatch(Option<(String, String)>);

impl ProvisionLatch {
    /// The latched `(pv name, pv uid)`.
    #[must_use]
    pub fn latched(&self) -> Option<(&str, &str)> {
        self.0.as_ref().map(|(n, u)| (n.as_str(), u.as_str()))
    }

    /// Folds one poll: `api_pvc` is the live claim, `api_pv` the live PV
    /// named by its `spec.volumeName`. Latches the first PV with a
    /// non-empty UID; returns [`BindingCheck::Failed`] when an already
    /// latched claim now observes another PV name or UID.
    pub fn observe(
        &mut self,
        api_pvc: Option<&PersistentVolumeClaim>,
        api_pv: Option<&PersistentVolume>,
    ) -> Option<BindingCheck> {
        let vol = api_pvc.map_or("", |c| c.spec.volume_name.as_str());
        let pv = api_pv.filter(|pv| !vol.is_empty() && pv.metadata.name == vol);
        match &self.0 {
            Some((name, uid)) => {
                if pv.is_some_and(|pv| pv.metadata.name == *name && pv.metadata.uid == *uid) {
                    return None;
                }
                Some(BindingCheck::Failed(format!(
                    "provisioned volume of claim {:?} changed: observed pv {name:?} (uid {uid:?}), now pv {:?} (uid {:?})",
                    api_pvc.map_or("", |c| c.metadata.name.as_str()),
                    vol,
                    pv.map_or("", |pv| pv.metadata.uid.as_str()),
                )))
            }
            None => {
                if let Some(pv) = pv.filter(|pv| !pv.metadata.uid.is_empty()) {
                    self.0 = Some((pv.metadata.name.clone(), pv.metadata.uid.clone()));
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use rk_api_core::{
        CSIPersistentVolumeSource, CSIVolumeSource, HostPathVolumeSource, PersistentVolume,
        PersistentVolumeClaim, PersistentVolumeClaimVolumeSource, Pod, Volume,
    };
    use rk_api_meta::{ObjectMeta, Quantity};
    use rk_api_storage::{
        CSIDriver, CSINode, CSINodeDriver, CSINodeSpec, StorageClass, VolumeAttachment,
        VolumeAttachmentSource, VolumeAttachmentSpec, VolumeNodeResources,
    };

    use super::{LimitSlot, NodeView, VolumeBinder, probe};
    use crate::attach::volume_attachment_name;
    use crate::consts::LOCAL_CSI_DRIVER;

    const NODES: usize = 32;
    const HOST_PATH_PVS: usize = 64;
    const ATTACHMENTS_PER_NODE: usize = 8;
    const DRIVER: &str = "csi.example.com";

    fn meta(name: &str) -> ObjectMeta {
        ObjectMeta {
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            resource_version: "10".to_owned(),
            ..ObjectMeta::default()
        }
    }

    fn storage(size: &str) -> BTreeMap<String, Quantity> {
        BTreeMap::from([("storage".to_owned(), Quantity::parse(size).unwrap())])
    }

    /// `NODES` nodes whose `CSINode`s list only an external driver (the
    /// built-in local CSI driver is inactive: the `--no-local-csi` / K3s
    /// shape), `HOST_PATH_PVS` adopted `hostPath` PVs too small for the
    /// claim (so every candidate is evaluated on every node), and
    /// `ATTACHMENTS_PER_NODE` live `VolumeAttachment`s per node.
    fn fixture() -> (VolumeBinder, Pod, Vec<String>) {
        let mut b = VolumeBinder::new();
        b.set_class(
            "manual",
            Some(Arc::new(StorageClass {
                metadata: meta("manual"),
                provisioner: "kubernetes.io/no-provisioner".to_owned(),
                volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),
                ..StorageClass::default()
            })),
        );
        let nodes: Vec<String> = (0..NODES).map(|i| format!("n{i}")).collect();
        for n in &nodes {
            let node = CSINode {
                metadata: meta(n),
                spec: CSINodeSpec {
                    drivers: Some(vec![CSINodeDriver {
                        name: DRIVER.to_owned(),
                        node_id: n.clone(),
                        allocatable: Some(Box::new(VolumeNodeResources { count: Some(1000) })),
                        ..CSINodeDriver::default()
                    }]),
                    ..CSINodeSpec::default()
                },
                ..CSINode::default()
            };
            b.set_csi_node(n, Some(Arc::new(node)));
            for a in 0..ATTACHMENTS_PER_NODE {
                let name = format!("csi-{n}-{a}");
                let va = VolumeAttachment {
                    metadata: meta(&name),
                    spec: VolumeAttachmentSpec {
                        attacher: DRIVER.to_owned(),
                        source: VolumeAttachmentSource {
                            persistent_volume_name: Some(format!("gone-{name}")),
                            inline_volume_spec: None,
                        },
                        node_name: n.clone(),
                    },
                    ..VolumeAttachment::default()
                };
                b.set_attachment(&name, Some(&va));
            }
        }
        for i in 0..HOST_PATH_PVS {
            let mut pv = PersistentVolume {
                metadata: meta(&format!("hp-{i}")),
                ..PersistentVolume::default()
            };
            pv.spec.capacity = Some(storage("1Gi"));
            pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            "manual".clone_into(&mut pv.spec.storage_class_name);
            pv.spec.persistent_volume_source.host_path = Some(Box::new(HostPathVolumeSource {
                path: format!("/srv/hp-{i}"),
                type_: None,
            }));
            pv.status.phase = "Available".to_owned();
            b.upsert_pv(Arc::new(pv));
        }
        let mut pvc = PersistentVolumeClaim {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("c")
            },
            ..PersistentVolumeClaim::default()
        };
        pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pvc.spec.resources.requests = Some(storage("2Gi"));
        pvc.spec.storage_class_name = Some("manual".to_owned());
        b.upsert_pvc(Arc::new(pvc));

        let mut pod = Pod {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("p")
            },
            ..Pod::default()
        };
        let mut claim = Volume {
            name: "data".to_owned(),
            ..Volume::default()
        };
        claim.volume_source.persistent_volume_claim =
            Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "c".to_owned(),
                read_only: false,
            }));
        let mut inline = Volume {
            name: "inline".to_owned(),
            ..Volume::default()
        };
        inline.volume_source.csi = Some(Box::new(CSIVolumeSource {
            driver: DRIVER.to_owned(),
            ..CSIVolumeSource::default()
        }));
        pod.spec.volumes = vec![claim, inline];
        (b, pod, nodes)
    }

    fn csi_node_with(name: &str, drivers: &[&str]) -> CSINode {
        CSINode {
            metadata: meta(name),
            spec: CSINodeSpec {
                drivers: Some(
                    drivers
                        .iter()
                        .map(|d| CSINodeDriver {
                            name: (*d).to_owned(),
                            node_id: name.to_owned(),
                            ..CSINodeDriver::default()
                        })
                        .collect(),
                ),
                ..CSINodeSpec::default()
            },
            ..CSINode::default()
        }
    }

    /// The pre-cache O(`CSINode`s) scan, kept as the reference.
    fn reference_local_csi_active(b: &VolumeBinder) -> bool {
        b.csi_drivers.contains_key(LOCAL_CSI_DRIVER)
            || b.csi_nodes.values().any(|n| {
                n.spec
                    .drivers
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .any(|d| d.name == LOCAL_CSI_DRIVER)
            })
    }

    /// The maintained local-driver `CSINode` count answers exactly like the
    /// full scan across adds, same-value updates, retargets, deletes of
    /// present and absent nodes, driver-less nodes and `CSIDriver` toggles.
    #[test]
    fn local_csi_active_matches_reference_scan() {
        let mut b = VolumeBinder::new();
        let local = |n: &str| Some(csi_node_with(n, &[DRIVER, LOCAL_CSI_DRIVER]));
        let external = |n: &str| Some(csi_node_with(n, &[DRIVER]));
        let steps = [
            ("a", external("a")),
            ("b", local("b")),
            ("b", local("b")),
            ("c", local("c")),
            ("b", external("b")),
            ("c", None),
            ("c", None),
            ("missing", None),
            ("d", Some(CSINode::default())),
            ("a", local("a")),
            ("d", local("d")),
            ("a", None),
            ("d", Some(csi_node_with("d", &[]))),
            ("e", local("e")),
            ("e", local("e")),
            ("e", None),
        ];
        let mut seen = [false, false];
        for (i, (name, node)) in steps.into_iter().enumerate() {
            b.set_csi_node(name, node.map(Arc::new));
            let want = reference_local_csi_active(&b);
            assert_eq!(b.local_csi_active(), want, "step {i} ({name})");
            seen[usize::from(want)] = true;
            b.set_csi_driver(LOCAL_CSI_DRIVER, Some(Arc::new(CSIDriver::default())));
            assert!(b.local_csi_active() && reference_local_csi_active(&b));
            b.set_csi_driver(LOCAL_CSI_DRIVER, None);
            assert_eq!(
                b.local_csi_active(),
                want,
                "step {i} ({name}) after CSIDriver"
            );
        }
        assert_eq!(seen, [true, true], "both answers exercised");
    }

    fn attachment_on(name: &str, node: &str, pv: &str) -> VolumeAttachment {
        VolumeAttachment {
            metadata: meta(name),
            spec: VolumeAttachmentSpec {
                attacher: DRIVER.to_owned(),
                source: VolumeAttachmentSource {
                    persistent_volume_name: Some(pv.to_owned()),
                    inline_volume_spec: None,
                },
                node_name: node.to_owned(),
            },
            ..VolumeAttachment::default()
        }
    }

    /// The pre-index full scan over every attachment, kept as the reference.
    fn reference_attachment_slots(b: &VolumeBinder, node: &str) -> BTreeSet<LimitSlot> {
        b.attachments
            .iter()
            .filter(|(_, va)| va.node == node)
            .map(|(name, va)| b.attachment_volume(name, va))
            .collect()
    }

    /// The per-node attachment index charges exactly what the full scan
    /// did across adds, same-node updates, node moves, PV retargets
    /// (resolved and unresolved handles), deletes of present and absent
    /// attachments; and it never keeps stale or empty entries.
    #[test]
    fn node_attachment_index_matches_reference_scan() {
        let mut b = VolumeBinder::new();
        let mut pv = PersistentVolume {
            metadata: meta("pv-1"),
            ..PersistentVolume::default()
        };
        pv.spec.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
            driver: DRIVER.to_owned(),
            volume_handle: "h-1".to_owned(),
            ..CSIPersistentVolumeSource::default()
        }));
        b.upsert_pv(Arc::new(pv));
        let resolved_name = volume_attachment_name("h-1", DRIVER, "n1");
        let resolved = resolved_name.as_str();
        let steps = [
            ("va-a", Some(attachment_on("va-a", "n1", "gone"))),
            ("va-b", Some(attachment_on("va-b", "n1", "pv-1"))),
            ("va-c", Some(attachment_on("va-c", "n2", "gone"))),
            ("va-a", Some(attachment_on("va-a", "n1", "pv-1"))),
            ("va-b", Some(attachment_on("va-b", "n2", "pv-1"))),
            (resolved, Some(attachment_on(resolved, "n1", "pv-1"))),
            ("va-c", None),
            ("va-c", None),
            ("missing", None),
            ("va-a", Some(attachment_on("va-a", "n3", "gone"))),
            (resolved, Some(attachment_on(resolved, "n2", "pv-1"))),
            ("va-b", None),
            (resolved, None),
        ];
        let nodes = ["n1", "n2", "n3", "n4"];
        for (i, (name, va)) in steps.into_iter().enumerate() {
            b.set_attachment(name, va.as_ref());
            for node in nodes {
                assert_eq!(
                    b.node_volumes(node, "", &[]),
                    reference_attachment_slots(&b, node),
                    "step {i} ({name}) on {node}"
                );
            }
            let indexed: usize = b.node_attachments.values().map(BTreeSet::len).sum();
            assert_eq!(indexed, b.attachments.len(), "step {i}: index size");
            assert!(b.node_attachments.values().all(|s| !s.is_empty()));
        }
        assert_eq!((b.attachments.len(), b.node_attachments.len()), (1, 1));
    }

    /// Probe: one pod's Filter work over every node (`find_pod_volumes` +
    /// `volume_limits_ok`), counted as `CSINode`s scanned for the built-in
    /// local CSI driver and `VolumeAttachment`s visited for CSI limits.
    #[test]
    fn filter_work_probe() {
        let (b, pod, nodes) = fixture();
        let claims = b.pod_claims(&pod).unwrap().unwrap();
        assert_eq!(claims.delay.len(), 1);
        let labels = BTreeMap::new();
        let _reset = probe::take();
        let mut fits = 0_usize;
        for n in &nodes {
            let view = NodeView {
                name: n,
                labels: &labels,
            };
            let (reasons, vols) = b.find_pod_volumes(&claims, view);
            assert!(
                !reasons.is_empty(),
                "no PV fits and the class cannot provision"
            );
            fits += usize::from(b.volume_limits_ok(&pod, view, &vols));
        }
        let (scans, visits) = probe::take();
        assert_eq!(fits, NODES, "1000 slots per node");

        const LOCAL_CSI_SCAN_BUDGET: usize = 0;
        assert_eq!(
            scans, LOCAL_CSI_SCAN_BUDGET,
            "LOCAL_CSI_SCAN measured {scans}"
        );
        const NODE_VOLUMES_VA_VISIT_BUDGET: usize = 256;
        assert!(
            visits <= NODE_VOLUMES_VA_VISIT_BUDGET,
            "NODE_VOLUMES_VA_VISIT measured {visits}"
        );
    }

    /// A `CSINode` allowing `count` volumes of [`DRIVER`].
    fn csi_node_with_limit(name: &str, count: i32) -> CSINode {
        CSINode {
            metadata: meta(name),
            spec: CSINodeSpec {
                drivers: Some(vec![CSINodeDriver {
                    name: DRIVER.to_owned(),
                    node_id: name.to_owned(),
                    allocatable: Some(Box::new(VolumeNodeResources { count: Some(count) })),
                    ..CSINodeDriver::default()
                }]),
                ..CSINodeSpec::default()
            },
            ..CSINode::default()
        }
    }

    #[test]
    fn set_pod_node_skips_stateless_pods_and_tracks_pvc_and_inline_csi() {
        let mut b = VolumeBinder::new();
        b.set_csi_node("n1", Some(Arc::new(csi_node_with_limit("n1", 2))));

        // Stateless pods must not populate `node_pods` or `pod_nodes`.
        for i in 0..1000 {
            let stateless = Pod {
                metadata: ObjectMeta {
                    namespace: "ns".to_owned(),
                    ..meta(&format!("stateless-{i}"))
                },
                ..Pod::default()
            };
            b.set_pod_node(&stateless, &format!("n{}", i % 10));
        }
        assert!(b.node_pods.is_empty(), "stateless pods must not be tracked");
        assert!(b.pod_nodes.is_empty(), "stateless pods must not be tracked");

        // PVC-backed pod + inline CSI pod are both tracked and count toward limits.
        let mut pv1 = PersistentVolume {
            metadata: meta("pv-1"),
            ..PersistentVolume::default()
        };
        pv1.spec.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
            driver: DRIVER.to_owned(),
            volume_handle: "h-pvc".to_owned(),
            ..CSIPersistentVolumeSource::default()
        }));
        b.upsert_pv(Arc::new(pv1));

        let mut pvc1 = PersistentVolumeClaim {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("claim-1")
            },
            ..PersistentVolumeClaim::default()
        };
        pvc1.spec.volume_name = "pv-1".to_owned();
        b.upsert_pvc(Arc::new(pvc1));

        let mut pvc_pod = Pod {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("pvc-pod")
            },
            ..Pod::default()
        };
        let mut vol_pvc = Volume {
            name: "data".to_owned(),
            ..Volume::default()
        };
        vol_pvc.volume_source.persistent_volume_claim =
            Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "claim-1".to_owned(),
                read_only: false,
            }));
        pvc_pod.spec.volumes = vec![vol_pvc];

        let mut inline_pod = Pod {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("inline-pod")
            },
            ..Pod::default()
        };
        let mut vol_inline = Volume {
            name: "scratch".to_owned(),
            ..Volume::default()
        };
        vol_inline.volume_source.csi = Some(Box::new(CSIVolumeSource {
            driver: DRIVER.to_owned(),
            ..CSIVolumeSource::default()
        }));
        inline_pod.spec.volumes = vec![vol_inline];

        b.set_pod_node(&pvc_pod, "n1");
        b.set_pod_node(&inline_pod, "n1");
        assert_eq!(b.pod_nodes.len(), 2);
        assert_eq!(b.node_pods.get("n1").map(BTreeMap::len), Some(2));

        // Third distinct CSI volume on `n1` exceeds allocatable.count = 2.
        let mut third_pod = Pod {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("third-pod")
            },
            ..Pod::default()
        };
        let mut vol_third = Volume {
            name: "extra".to_owned(),
            ..Volume::default()
        };
        vol_third.volume_source.csi = Some(Box::new(CSIVolumeSource {
            driver: DRIVER.to_owned(),
            ..CSIVolumeSource::default()
        }));
        third_pod.spec.volumes = vec![vol_third];

        let labels = BTreeMap::new();
        let view = NodeView {
            name: "n1",
            labels: &labels,
        };
        assert!(
            !b.volume_limits_ok(&third_pod, view, &super::PodVolumes::default()),
            "PVC + inline CSI pods should occupy both CSI slots on n1"
        );

        // Updating a previously-tracked pod to stateless removes it from the index.
        let became_stateless = Pod {
            metadata: inline_pod.metadata.clone(),
            ..Pod::default()
        };
        b.set_pod_node(&became_stateless, "n1");
        assert_eq!(b.pod_nodes.len(), 1);
        assert!(
            b.volume_limits_ok(&third_pod, view, &super::PodVolumes::default()),
            "slot freed once inline pod became stateless"
        );

        b.remove_pod(&pvc_pod.metadata.uid);
        assert!(b.pod_nodes.is_empty());
        assert!(b.node_pods.is_empty());
    }

    #[test]
    fn remove_pod_shrinks_oversized_pod_maps_after_scale_down() {
        let mut b = VolumeBinder::new();
        for i in 0..400 {
            let mut p = Pod {
                metadata: ObjectMeta {
                    namespace: "ns".to_owned(),
                    ..meta(&format!("burst-{i}"))
                },
                ..Pod::default()
            };
            let mut v = Volume {
                name: "v".to_owned(),
                ..Volume::default()
            };
            v.volume_source.csi = Some(Box::new(CSIVolumeSource {
                driver: DRIVER.to_owned(),
                ..CSIVolumeSource::default()
            }));
            p.spec.volumes = vec![v];
            b.set_pod_node(&p, &format!("burst-node-{i}"));
        }
        assert_eq!(b.pod_nodes.len(), 400);
        assert_eq!(b.node_pods.len(), 400);
        for i in 0..400 {
            b.remove_pod(&format!("uid-burst-{i}"));
        }
        assert!(b.pod_nodes.is_empty());
        assert!(b.node_pods.is_empty());
        assert!(
            b.pod_nodes.capacity() <= 256,
            "pod_nodes capacity should shrink, got {}",
            b.pod_nodes.capacity()
        );
        assert!(
            b.node_pods.capacity() <= 256,
            "node_pods capacity should shrink, got {}",
            b.node_pods.capacity()
        );
    }

    #[test]
    fn match_static_uses_secondary_pv_index_and_skips_bound_and_other_class_pvs() {
        use rk_api_core::ObjectReference;

        let mut b = VolumeBinder::new();
        for class in ["fast", "slow"] {
            b.set_class(
                class,
                Some(Arc::new(StorageClass {
                    metadata: meta(class),
                    provisioner: "kubernetes.io/no-provisioner".to_owned(),
                    volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),
                    ..StorageClass::default()
                })),
            );
        }

        // 400 bound PVs in "fast" + 400 available PVs in "slow".
        for i in 0..400 {
            let mut bound = PersistentVolume {
                metadata: meta(&format!("bound-fast-{i}")),
                ..PersistentVolume::default()
            };
            bound.spec.storage_class_name = "fast".to_owned();
            bound.spec.capacity = Some(storage("10Gi"));
            bound.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            bound.spec.claim_ref = Some(Box::new(ObjectReference {
                namespace: "ns".to_owned(),
                name: format!("other-claim-{i}"),
                uid: format!("uid-other-{i}"),
                ..ObjectReference::default()
            }));
            bound.status.phase = "Bound".to_owned();
            b.upsert_pv(Arc::new(bound));

            let mut slow = PersistentVolume {
                metadata: meta(&format!("avail-slow-{i}")),
                ..PersistentVolume::default()
            };
            slow.spec.storage_class_name = "slow".to_owned();
            slow.spec.capacity = Some(storage("10Gi"));
            slow.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            slow.status.phase = "Available".to_owned();
            b.upsert_pv(Arc::new(slow));
        }

        // Only 3 available PVs in "fast" (1Gi, 5Gi, 10Gi).
        for (name, size) in [
            ("avail-fast-1", "1Gi"),
            ("avail-fast-5", "5Gi"),
            ("avail-fast-10", "10Gi"),
        ] {
            let mut pv = PersistentVolume {
                metadata: meta(name),
                ..PersistentVolume::default()
            };
            pv.spec.storage_class_name = "fast".to_owned();
            pv.spec.capacity = Some(storage(size));
            pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            pv.status.phase = "Available".to_owned();
            b.upsert_pv(Arc::new(pv));
        }

        let mut pvc = PersistentVolumeClaim {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("want-fast")
            },
            ..PersistentVolumeClaim::default()
        };
        pvc.spec.storage_class_name = Some("fast".to_owned());
        pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pvc.spec.resources.requests = Some(storage("4Gi"));
        b.upsert_pvc(Arc::new(pvc));

        let mut pod = Pod {
            metadata: ObjectMeta {
                namespace: "ns".to_owned(),
                ..meta("pod-fast")
            },
            ..Pod::default()
        };
        let mut vol = Volume {
            name: "v".to_owned(),
            ..Volume::default()
        };
        vol.volume_source.persistent_volume_claim =
            Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "want-fast".to_owned(),
                read_only: false,
            }));
        pod.spec.volumes = vec![vol];

        let claims = b.pod_claims(&pod).unwrap().unwrap();
        let labels = BTreeMap::new();
        let node = NodeView {
            name: "n1",
            labels: &labels,
        };
        let _ = probe::take_pv_scans();
        let (reasons, vols) = b.find_pod_volumes(&claims, node);
        let scanned = probe::take_pv_scans();

        assert!(reasons.is_empty(), "expected match, got {reasons:?}");
        assert_eq!(vols.static_bindings.len(), 1);
        assert_eq!(vols.static_bindings[0].pv.metadata.name, "avail-fast-5");
        assert_eq!(
            scanned, 3,
            "match_static must visit only the 3 available PVs in class 'fast', got {scanned}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pv_index_stays_synchronized_across_upsert_assume_revert_and_remove() {
        use crate::assume::AssumeOwner;
        use rk_api_meta::Time;

        let mut b = VolumeBinder::new();
        b.set_class(
            "fast",
            Some(Arc::new(StorageClass {
                metadata: meta("fast"),
                provisioner: "kubernetes.io/no-provisioner".to_owned(),
                volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),
                ..StorageClass::default()
            })),
        );
        b.set_class(
            "archive",
            Some(Arc::new(StorageClass {
                metadata: meta("archive"),
                provisioner: "kubernetes.io/no-provisioner".to_owned(),
                volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),
                ..StorageClass::default()
            })),
        );

        let mk_pv = |name: &str, rv: &str, class: &str, phase: &str| {
            let mut pv = PersistentVolume {
                metadata: ObjectMeta {
                    resource_version: rv.to_owned(),
                    ..meta(name)
                },
                ..PersistentVolume::default()
            };
            pv.spec.storage_class_name = class.to_owned();
            pv.spec.capacity = Some(storage("5Gi"));
            pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            pv.status.phase = phase.to_owned();
            pv
        };
        let mk_pvc = |name: &str, class: &str| {
            let mut pvc = PersistentVolumeClaim {
                metadata: ObjectMeta {
                    namespace: "ns".to_owned(),
                    ..meta(name)
                },
                ..PersistentVolumeClaim::default()
            };
            pvc.spec.storage_class_name = Some(class.to_owned());
            pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
            pvc.spec.resources.requests = Some(storage("4Gi"));
            pvc
        };
        let mk_pod = |name: &str, claim: &str| {
            let mut pod = Pod {
                metadata: ObjectMeta {
                    namespace: "ns".to_owned(),
                    ..meta(name)
                },
                ..Pod::default()
            };
            let mut vol = Volume {
                name: "v".to_owned(),
                ..Volume::default()
            };
            vol.volume_source.persistent_volume_claim =
                Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: claim.to_owned(),
                    read_only: false,
                }));
            pod.spec.volumes = vec![vol];
            pod
        };

        b.upsert_pv(Arc::new(mk_pv("pv-1", "10", "fast", "Available")));
        b.upsert_pvc(Arc::new(mk_pvc("c1", "fast")));
        b.upsert_pvc(Arc::new(mk_pvc("c2", "fast")));
        let pod1 = mk_pod("pod-1", "c1");
        let pod1_shared = mk_pod("pod-1-shared", "c1");
        let pod2 = mk_pod("pod-2", "c2");
        let labels = BTreeMap::new();
        let node = NodeView {
            name: "n1",
            labels: &labels,
        };

        // 1. Assume moves pv-1 out of available_pvs_by_class into pvs_by_claim_ref["ns/c1"].
        let c1 = b.pod_claims(&pod1).unwrap().unwrap();
        let (reasons, vols) = b.find_pod_volumes(&c1, node);
        assert!(reasons.is_empty());
        let owner = AssumeOwner::new("uid-pod-1", 1);
        let plan = b
            .assume_pod_volumes(&pod1, node, &vols, &owner)
            .unwrap()
            .unwrap();
        assert!(!b.available_pvs_by_class.contains_key("fast"));
        assert!(
            b.pvs_by_claim_ref
                .get("ns")
                .and_then(|m| m.get("c1"))
                .is_some_and(|s| s.contains("pv-1"))
        );

        // Stale informer replay while assumed must keep pv-1 in pvs_by_claim_ref.
        b.upsert_pv(Arc::new(mk_pv("pv-1", "10", "fast", "Available")));
        assert!(!b.available_pvs_by_class.contains_key("fast"));

        // Unrelated claim c2 scans 0 PVs and fails to bind.
        let c2 = b.pod_claims(&pod2).unwrap().unwrap();
        let _ = probe::take_pv_scans();
        let (r2, _) = b.find_pod_volumes(&c2, node);
        assert!(!r2.is_empty());
        assert_eq!(probe::take_pv_scans(), 0);

        // Shared pod referencing c1 still finds the assumed PV via pvs_by_claim_ref.
        let c1_shared = b.pod_claims(&pod1_shared).unwrap().unwrap();
        let (r_shared, v_shared) = b.find_pod_volumes(&c1_shared, node);
        assert!(r_shared.is_empty());
        assert_eq!(v_shared.static_bindings.len(), 1);
        assert_eq!(v_shared.static_bindings[0].pv.metadata.name, "pv-1");

        // 2. Revert moves pv-1 back into available_pvs_by_class["fast"].
        assert!(b.revert(&plan));
        assert!(
            b.available_pvs_by_class
                .get("fast")
                .is_some_and(|s| s.contains("pv-1"))
        );
        assert!(
            b.pvs_by_claim_ref
                .get("ns")
                .and_then(|m| m.get("c1"))
                .is_none()
        );
        let (r2_after, v2_after) = b.find_pod_volumes(&c2, node);
        assert!(r2_after.is_empty());
        assert_eq!(v2_after.static_bindings[0].pv.metadata.name, "pv-1");

        // 3. Reclassifying pv-1 moves it between class buckets.
        b.upsert_pv(Arc::new(mk_pv("pv-1", "11", "archive", "Available")));
        assert!(!b.available_pvs_by_class.contains_key("fast"));
        assert!(
            b.available_pvs_by_class
                .get("archive")
                .is_some_and(|s| s.contains("pv-1"))
        );

        // 4. Marking pv-1 terminating removes it from all buckets.
        let mut deleting = mk_pv("pv-1", "12", "archive", "Available");
        deleting.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
        b.upsert_pv(Arc::new(deleting));
        assert!(b.available_pvs_by_class.is_empty());
        assert!(b.pvs_by_claim_ref.is_empty());
        assert!(b.pv_index_state.is_empty());

        // 5. Removing pv-1 cleans up cleanly.
        b.upsert_pv(Arc::new(mk_pv("pv-1", "13", "fast", "Available")));
        assert_eq!(b.pv_index_state.len(), 1);
        b.remove_pv("pv-1");
        assert!(b.available_pvs_by_class.is_empty());
        assert!(b.pvs_by_claim_ref.is_empty());
        assert!(b.pv_index_state.is_empty());
    }

    #[test]
    fn rwop_exclusivity_and_legacy_volume_zone_labels_are_enforced() {
        use super::{CLAIM_BOUND, ConflictReasons, RWOP, VOLUME_BOUND};
        let mut b = VolumeBinder::new();
        let mut pv = PersistentVolume::default();
        pv.metadata.name = "pv-rwop".to_owned();
        pv.metadata.labels = Some(BTreeMap::from([(
            "topology.kubernetes.io/zone".to_owned(),
            "us-east-1a__us-east-1b".to_owned(),
        )]));
        pv.spec.access_modes = vec![RWOP.to_owned()];
        pv.status.phase = VOLUME_BOUND.to_owned();
        b.upsert_pv(Arc::new(pv));

        let mut pvc = PersistentVolumeClaim::default();
        pvc.metadata.namespace = "ns".to_owned();
        pvc.metadata.name = "claim-rwop".to_owned();
        pvc.spec.volume_name = "pv-rwop".to_owned();
        pvc.spec.access_modes = vec![RWOP.to_owned()];
        pvc.status.phase = CLAIM_BOUND.to_owned();
        pvc.metadata.annotations = Some(BTreeMap::from([(
            crate::consts::ANN_BIND_COMPLETED.to_owned(),
            "yes".to_owned(),
        )]));
        b.upsert_pvc(Arc::new(pvc));

        let mk_pod = |uid: &str, name: &str| {
            let mut p = Pod::default();
            p.metadata.namespace = "ns".to_owned();
            p.metadata.name = name.to_owned();
            p.metadata.uid = uid.to_owned();
            p.spec.volumes.push(rk_api_core::Volume {
                name: "data".to_owned(),
                volume_source: rk_api_core::VolumeSource {
                    persistent_volume_claim: Some(Box::new(
                        rk_api_core::PersistentVolumeClaimVolumeSource {
                            claim_name: "claim-rwop".to_owned(),
                            read_only: false,
                        },
                    )),
                    ..Default::default()
                },
            });
            p
        };

        let pod1 = mk_pod("u1", "p1");
        let pod2 = mk_pod("u2", "p2");
        let claims1 = b.pod_claims(&pod1).unwrap().unwrap();
        let claims2 = b.pod_claims(&pod2).unwrap().unwrap();

        // Legacy VolumeZone: matching zone passes, mismatched zone fails.
        let zone_a = BTreeMap::from([(
            "topology.kubernetes.io/zone".to_owned(),
            "us-east-1a".to_owned(),
        )]);
        let zone_c = BTreeMap::from([(
            "topology.kubernetes.io/zone".to_owned(),
            "us-east-1c".to_owned(),
        )]);
        assert!(
            b.find_pod_volumes(
                &claims1,
                NodeView {
                    name: "n1",
                    labels: &zone_a
                }
            )
            .0
            .is_empty()
        );
        assert!(
            b.find_pod_volumes(
                &claims1,
                NodeView {
                    name: "n2",
                    labels: &zone_c
                }
            )
            .0
            .contains(ConflictReasons::NODE_CONFLICT)
        );

        // RWOP: free before pod1 schedules; blocked for pod2 once pod1 is placed;
        // unblocked if pod1 is removed or hypothetically preempted.
        assert!(!b.has_rwop_conflict(&pod1, &claims1, &[]));
        b.set_pod_node(&pod1, "n1");
        assert!(!b.has_rwop_conflict(&pod1, &claims1, &[]));
        assert!(b.has_rwop_conflict(&pod2, &claims2, &[]));
        assert!(!b.has_rwop_conflict(&pod2, &claims2, &["u1"]));
        b.remove_pod("u1");
        assert!(!b.has_rwop_conflict(&pod2, &claims2, &[]));
    }
}
