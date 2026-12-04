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
//! 5. **Unreserve** — [`VolumeBinder::revert`] on bind failure / preemption.
//! 6. **PreBind** — the caller persists the [`BindPlan`] and polls
//!    [`check_static_binding`] / [`check_provisioned_claim`] until the PV
//!    controller (or provisioner) completed every binding.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_storage::{CSIDriver, CSINode, CSIStorageCapacity, StorageClass};

use crate::assume::AssumeCache;
use crate::claims::{
    annotation, bind_volume_to_claim, claim_class, claim_is_for_pod, claim_request_nanos,
    is_claim_fully_bound, is_delay_binding_mode, pod_claim_names, pv_capacity_nanos, pv_class,
    set_annotation,
};
use crate::consts::{
    ANN_SELECTED_NODE, ERR_REASON_BIND_CONFLICT, ERR_REASON_MAX_VOLUME_COUNT,
    ERR_REASON_NODE_CONFLICT, ERR_REASON_NOT_ENOUGH_SPACE, ERR_REASON_PV_NOT_EXIST,
    ERR_UNBOUND_IMMEDIATE, NOT_SUPPORTED_PROVISIONER, RESOURCE_STORAGE,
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

    const ALL: [(Self, &'static str); 5] = [
        (Self::NODE_CONFLICT, ERR_REASON_NODE_CONFLICT),
        (Self::BIND_CONFLICT, ERR_REASON_BIND_CONFLICT),
        (Self::NOT_ENOUGH_SPACE, ERR_REASON_NOT_ENOUGH_SPACE),
        (Self::PV_NOT_EXIST, ERR_REASON_PV_NOT_EXIST),
        (Self::MAX_VOLUME_COUNT, ERR_REASON_MAX_VOLUME_COUNT),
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

/// Reserved bindings to persist in PreBind.
#[derive(Clone, Debug)]
pub struct BindPlan {
    /// Selected node.
    pub node: String,
    /// Node labels at Reserve time (PreBind re-checks PV node affinity).
    pub node_labels: BTreeMap<String, String>,
    /// `(assumed PV with claimRef, claim)` per static binding.
    pub static_bindings: Vec<(PersistentVolume, Arc<PersistentVolumeClaim>)>,
    /// Assumed claims annotated with `volume.kubernetes.io/selected-node`.
    pub provisions: Vec<PersistentVolumeClaim>,
}

impl BindPlan {
    /// Node view of the plan's node.
    #[must_use]
    pub fn node_view(&self) -> NodeView<'_> {
        NodeView {
            name: &self.node,
            labels: &self.node_labels,
        }
    }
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
    claims: Vec<String>,
    /// `(driver, handle)` of inline CSI volumes.
    inline: Vec<(String, String)>,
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

/// Scheduler volume binder state (informer caches + assumptions + per-node
/// volume usage for CSI limits).
#[derive(Debug, Default)]
pub struct VolumeBinder {
    pvs: AssumeCache<PersistentVolume>,
    pvcs: AssumeCache<PersistentVolumeClaim>,
    classes: HashMap<String, Arc<StorageClass>>,
    csi_nodes: HashMap<String, Arc<CSINode>>,
    csi_drivers: HashMap<String, Arc<CSIDriver>>,
    capacities: HashMap<String, Arc<CSIStorageCapacity>>,
    /// node -> pod UID -> referenced volumes.
    node_pods: HashMap<String, BTreeMap<String, PodRefs>>,
    /// pod UID -> node.
    pod_nodes: HashMap<String, String>,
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
    }

    /// Informer delete of a PV.
    pub fn remove_pv(&mut self, name: &str) {
        self.pvs.remove(name);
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
        set_or_remove(&mut self.csi_nodes, name, node);
    }

    /// Informer add / update / delete (`None`) of a CSIDriver.
    pub fn set_csi_driver(&mut self, name: &str, driver: Option<Arc<CSIDriver>>) {
        set_or_remove(&mut self.csi_drivers, name, driver);
    }

    /// Informer add / update / delete (`None`) of a CSIStorageCapacity.
    pub fn set_capacity(&mut self, key: &str, cap: Option<Arc<CSIStorageCapacity>>) {
        set_or_remove(&mut self.capacities, key, cap);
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

    /// StorageClass by name.
    #[must_use]
    pub fn class(&self, name: &str) -> Option<&Arc<StorageClass>> {
        self.classes.get(name)
    }

    /// Records that `pod` runs (or is assumed) on `node` (CSI limits).
    pub fn set_pod_node(&mut self, pod: &Pod, node: &str) {
        let uid = pod.metadata.uid.clone();
        if self.pod_nodes.get(&uid).is_some_and(|n| n != node) {
            self.remove_pod(&uid);
        }
        let refs = PodRefs {
            namespace: pod.metadata.namespace.clone(),
            claims: pod_claim_names(pod).into_iter().map(|c| c.claim).collect(),
            inline: inline_csi(pod),
        };
        self.node_pods
            .entry(node.to_owned())
            .or_default()
            .insert(uid.clone(), refs);
        self.pod_nodes.insert(uid, node.to_owned());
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
        for c in names {
            let Some(pvc) = self.pvcs.get(&pvc_key(ns, &c.claim)) else {
                return Err(PreFilterError::ClaimNotFound(c.claim));
            };
            if c.ephemeral && !claim_is_for_pod(pod, pvc) {
                return Err(PreFilterError::ClaimNotOwned {
                    claim: pvc_key(ns, &c.claim),
                    pod: pvc_key(ns, &pod.metadata.name),
                });
            }
            if pvc.metadata.deletion_timestamp.is_some() {
                return Err(PreFilterError::ClaimBeingDeleted(c.claim));
            }
            if is_claim_fully_bound(pvc) {
                out.bound.push(Arc::clone(pvc));
            } else if pvc.spec.volume_name.is_empty()
                && is_delay_binding_mode(self.classes.get(claim_class(pvc)).map(|c| &**c))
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
            match self.pvs.get(&pvc.spec.volume_name) {
                None => {
                    reasons.insert(ConflictReasons::PV_NOT_EXIST);
                    break;
                }
                Some(pv) if !pv_node_affinity_matches(pv, node.labels, node.name) => {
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
        self.match_static(&mut to_match, node, &mut vols, &mut to_provision);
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
    ) {
        to_match.sort_by_key(|c| claim_request_nanos(c));
        let mut chosen: BTreeSet<String> = BTreeSet::new();
        for pvc in to_match.iter() {
            let class = claim_class(pvc);
            let candidates = self
                .pvs
                .values()
                .map(|a| &**a)
                .filter(|pv| pv_class(pv) == class);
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

    /// `checkVolumeProvisions` → `(satisfied, sufficient_storage)`.
    fn check_provisions(
        &self,
        claims: &[Arc<PersistentVolumeClaim>],
        node: NodeView<'_>,
    ) -> (bool, bool) {
        for pvc in claims {
            let Some(class) = self.classes.get(claim_class(pvc)) else {
                return (false, true);
            };
            let prov = class.provisioner.as_str();
            if prov.is_empty() || prov == NOT_SUPPORTED_PROVISIONER {
                return (false, true);
            }
            if !topology_terms_match(&class.allowed_topologies, node.labels)
                || !self.csi_driver_on_node(prov, node)
            {
                return (false, true);
            }
            if !self.has_enough_capacity(prov, pvc, class, node) {
                return (true, false);
            }
        }
        (true, true)
    }

    /// A provisioner registered as a `CSIDriver` must also be installed on
    /// the node (`CSINode.spec.drivers[]`) with every topology key it
    /// reports present in the node labels.
    fn csi_driver_on_node(&self, driver: &str, node: NodeView<'_>) -> bool {
        if !self.csi_drivers.contains_key(driver) {
            return true;
        }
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

    /// `(driver, handle)` of one claim for CSI limit accounting.
    fn csi_volume_of(&self, ns: &str, claim: &str) -> Option<(String, String)> {
        let pvc = self.pvcs.get(&pvc_key(ns, claim))?;
        if !pvc.spec.volume_name.is_empty() {
            let pv = self.pvs.get(&pvc.spec.volume_name)?;
            let csi = pv.spec.persistent_volume_source.csi.as_deref()?;
            return Some((csi.driver.clone(), csi.volume_handle.clone()));
        }
        let class = self.classes.get(claim_class(pvc))?;
        Some((
            class.provisioner.clone(),
            format!("unbound-{}", pvc_key(ns, claim)),
        ))
    }

    fn pod_csi_volumes(&self, refs: &PodRefs, out: &mut BTreeSet<(String, String)>) {
        for c in &refs.claims {
            if let Some(v) = self.csi_volume_of(&refs.namespace, c) {
                out.insert(v);
            }
        }
        out.extend(refs.inline.iter().cloned());
    }

    /// `NodeVolumeLimits` (CSI): `false` when adding the pod's new unique CSI
    /// volumes would exceed a driver's `CSINode` `allocatable.count`.
    #[must_use]
    pub fn volume_limits_ok(&self, pod: &Pod, node: NodeView<'_>) -> bool {
        let Some(drivers) = self
            .csi_nodes
            .get(node.name)
            .and_then(|n| n.spec.drivers.as_deref())
        else {
            return true;
        };
        let mine = PodRefs {
            namespace: pod.metadata.namespace.clone(),
            claims: pod_claim_names(pod).into_iter().map(|c| c.claim).collect(),
            inline: inline_csi(pod),
        };
        let mut new_vols = BTreeSet::new();
        self.pod_csi_volumes(&mine, &mut new_vols);
        if new_vols.is_empty() {
            return true;
        }
        let mut attached = BTreeSet::new();
        for (uid, refs) in self.node_pods.get(node.name).into_iter().flatten() {
            if *uid != pod.metadata.uid {
                self.pod_csi_volumes(refs, &mut attached);
            }
        }
        drivers.iter().all(|d| {
            let Some(limit) = d.allocatable.as_deref().and_then(|a| a.count) else {
                return true;
            };
            let limit = usize::try_from(limit).unwrap_or(0);
            let have = attached.iter().filter(|(drv, _)| *drv == d.name).count();
            let add = new_vols
                .iter()
                .filter(|v| v.0 == d.name && !attached.contains(*v))
                .count();
            add == 0 || have + add <= limit
        })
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

    /// Reserve (`AssumePodVolumes`): assumes every static binding's
    /// `claimRef` and every provisioned claim's `selected-node`. Returns
    /// `None` when every claim is already bound.
    ///
    /// # Errors
    ///
    /// An assumption conflicted (everything assumed so far is reverted).
    pub fn assume_pod_volumes(
        &mut self,
        node: NodeView<'_>,
        vols: &PodVolumes,
    ) -> Result<Option<BindPlan>, String> {
        if vols.is_empty() {
            return Ok(None);
        }
        let mut plan = BindPlan {
            node: node.name.to_owned(),
            node_labels: node.labels.clone(),
            static_bindings: Vec::with_capacity(vols.static_bindings.len()),
            provisions: Vec::with_capacity(vols.dynamic_provisions.len()),
        };
        for b in &vols.static_bindings {
            let (pv, dirty) = bind_volume_to_claim(&b.pv, &b.pvc);
            if dirty {
                if let Err(e) = self.pvs.assume(&pv.metadata.name, pv.clone()) {
                    self.revert(&plan);
                    return Err(e.0);
                }
            }
            plan.static_bindings.push((pv, Arc::clone(&b.pvc)));
        }
        for c in &vols.dynamic_provisions {
            let mut pvc = PersistentVolumeClaim::clone(c);
            set_annotation(&mut pvc.metadata, ANN_SELECTED_NODE, node.name);
            let key = pvc_key(&pvc.metadata.namespace, &pvc.metadata.name);
            if let Err(e) = self.pvcs.assume(&key, pvc.clone()) {
                self.revert(&plan);
                return Err(e.0);
            }
            plan.provisions.push(pvc);
        }
        Ok(Some(plan))
    }

    /// Unreserve (`RevertAssumedPodVolumes`).
    pub fn revert(&mut self, plan: &BindPlan) {
        for (pv, _) in &plan.static_bindings {
            self.pvs.restore(&pv.metadata.name);
        }
        for pvc in &plan.provisions {
            self.pvcs
                .restore(&pvc_key(&pvc.metadata.namespace, &pvc.metadata.name));
        }
    }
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

fn rv(meta: &rk_api_meta::ObjectMeta) -> u64 {
    crate::assume::rv_of(meta)
}

/// PreBind `checkBindings` for one static binding: `expected` is the PV as
/// written by PreBind (its `resourceVersion` is the floor for `api_pv`).
#[must_use]
pub fn check_static_binding(
    expected: &PersistentVolume,
    api_pv: Option<&PersistentVolume>,
    api_pvc: Option<&PersistentVolumeClaim>,
    node: NodeView<'_>,
) -> BindingCheck {
    let (Some(pv), Some(pvc)) = (api_pv, api_pvc) else {
        return BindingCheck::Failed(format!(
            "failed to check binding: pv {:?} or its claim not found",
            expected.metadata.name
        ));
    };
    if rv(&expected.metadata) > rv(&pv.metadata) {
        return BindingCheck::Pending;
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
    if is_claim_fully_bound(pvc) {
        BindingCheck::Complete
    } else {
        BindingCheck::Pending
    }
}

/// PreBind `checkBindings` for one provisioned claim: `expected` is the PVC
/// as written by PreBind.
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
    if rv(&expected.metadata) > rv(&pvc.metadata) {
        return BindingCheck::Pending;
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
    if !pvc.spec.volume_name.is_empty() {
        // A PV not yet observed is tolerated (API propagation delay).
        let Some(pv) = api_pv else {
            return BindingCheck::Pending;
        };
        if !pv_node_affinity_matches(pv, node.labels, node.name) {
            return BindingCheck::Failed(format!(
                "pv {:?} node affinity doesn't match node {:?}",
                pv.metadata.name, node.name
            ));
        }
    }
    if is_claim_fully_bound(pvc) {
        BindingCheck::Complete
    } else {
        BindingCheck::Pending
    }
}
