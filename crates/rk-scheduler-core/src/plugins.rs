//! Static-dispatch ports of the upstream default-profile plugins
//! (`k8s.io/kubernetes@v1.37.3/pkg/scheduler/framework/plugins`):
//! PreFilter / Filter / PreScore / Score / NormalizeScore for `NodeName`,
//! `NodeUnschedulable`, `TaintToleration`, `NodeAffinity`, `NodePorts`,
//! `NodeResourcesFit` (`LeastAllocated` / `MostAllocated`),
//! `NodeResourcesBalancedAllocation`, `PodTopologySpread` and
//! `InterPodAffinity` (classic non-fast-path semantics), plus the two-pass
//! nominated-pod Filter (`RunFilterPluginsWithNominatedPods`).
//!
//! Every per-cycle structure lives in caller-owned scratch vectors (sorted
//! `(key, count)` runs + binary search), so steady-state cycles never touch
//! the heap.

use self::extra::extra_fits;
use crate::cycle::{ResourceScoringStrategy, reserve_capped};
use crate::diagnosis::{Diagnosis, FailReason};
use crate::extension::NodeExtension;
use crate::info::{HostPort, NodeInfo, PodInfo, ResourceVec, SpreadConstraint};
use crate::intern::{Interner, Sym};
use crate::selector::{AffinityTerm, LabelSelector, Labels};
use crate::snapshot::{ClusterSnapshot, NodeId, NodeSlot};

mod extra;

/// `fwk.MaxNodeScore`.
pub const MAX_NODE_SCORE: i64 = 100;

/// Sorts `v` by key and sums duplicate keys in place (no allocation).
pub(crate) fn coalesce<K: Ord + Copy>(v: &mut Vec<(K, i64)>) {
    v.sort_unstable_by_key(|e| e.0);
    v.dedup_by(|later, kept| {
        if later.0 == kept.0 {
            kept.1 = kept.1.saturating_add(later.1);
            true
        } else {
            false
        }
    });
}

/// Count stored under `k` in a [`coalesce`]d run.
#[inline]
pub(crate) fn lookup<K: Ord + Copy>(v: &[(K, i64)], k: K) -> Option<i64> {
    v.binary_search_by_key(&k, |e| e.0)
        .ok()
        .and_then(|i| v.get(i))
        .map(|e| e.1)
}

/// `true` when `node` carries every topology key of `constraints`.
#[inline]
fn has_all_keys<'a>(node: &NodeInfo, mut keys: impl Iterator<Item = &'a SpreadConstraint>) -> bool {
    keys.all(|c| node.labels.has(c.topology_key))
}

/// Per-cycle read-only context.
pub(crate) struct Cycle<'a> {
    pub(crate) snap: &'a ClusterSnapshot,
    pub(crate) pod: &'a PodInfo,
    pub(crate) interner: &'a Interner,
    /// Incoming pod's namespace labels (`labels.Set{}` when unknown).
    pub(crate) ns_labels: &'a Labels,
    pub(crate) hard_pod_affinity_weight: i32,
    pub(crate) strategy: ResourceScoringStrategy,
}

/// Higher-or-equal-priority pods nominated onto one candidate node (excluding
/// the pod being scheduled), added by pass 1 of
/// `RunFilterPluginsWithNominatedPods` (`addGENominatedPods`).
#[derive(Copy, Clone)]
pub(crate) struct Nominees<'a> {
    snap: &'a ClusterSnapshot,
    list: &'a [u32],
    pod: &'a PodInfo,
}

impl<'a> Nominees<'a> {
    pub(crate) fn iter(self) -> impl Iterator<Item = &'a PodInfo> + 'a {
        let Self { snap, list, pod } = self;
        list.iter()
            .filter_map(move |&i| snap.nominated_info(i))
            .filter(move |n| n.priority >= pod.priority && n.uid != pod.uid)
    }
}

impl<'a> Cycle<'a> {
    /// Eligible nominees on `node` (`None` when none would be added, so
    /// pass 1 is skipped exactly like upstream's `podsAdded == false`).
    #[inline]
    pub(crate) fn nominees_on(&self, node: &NodeInfo) -> Option<Nominees<'a>> {
        let list = self.snap.nominated_on(node.name)?;
        let nom = Nominees {
            snap: self.snap,
            list,
            pod: self.pod,
        };
        nom.iter().next().map(|_| nom)
    }

    pub(crate) fn pod_infos_on<'s>(
        &self,
        node: &'s NodeSlot,
    ) -> impl Iterator<Item = &'s PodInfo> + 's
    where
        'a: 's,
    {
        let snap: &'a ClusterSnapshot = self.snap;
        let pods = &snap.pods;
        node.pods
            .iter()
            .filter_map(move |&p| pods.get(p as usize).and_then(|s| s.info.as_deref()))
    }

    /// `matchNodeInclusionPolicies`.
    fn included(&self, c: &SpreadConstraint, node: &NodeInfo) -> bool {
        #[cfg(test)]
        crate::work::bump(crate::work::INCLUDED_EVALS);
        if c.honor_node_affinity && !self.pod.matches_required_node_affinity(node, self.interner) {
            return false;
        }
        !(c.honor_node_taints && self.pod.untolerated_filter_taint(node).is_some())
    }

    /// Incoming-pod term vs existing pod (namespaces merged from the lister;
    /// the existing pod's namespace labels are looked up only when needed).
    fn incoming_term_matches(&self, t: &AffinityTerm, p: &PodInfo) -> bool {
        let snap: &'a ClusterSnapshot = self.snap;
        t.matches_with(
            p.namespace,
            &p.labels,
            || snap.namespace_labels(p.namespace),
            self.interner,
        )
    }

    /// Existing-pod term vs incoming pod (incoming namespace labels).
    fn existing_term_matches(&self, t: &AffinityTerm) -> bool {
        t.matches(
            self.pod.namespace,
            &self.pod.labels,
            Some(self.ns_labels),
            self.interner,
        )
    }

    fn live_nodes(&self) -> impl Iterator<Item = (&'a NodeSlot, &'a NodeInfo)> + 'a {
        let snap: &'a ClusterSnapshot = self.snap;
        let nodes = &snap.nodes;
        snap.live.iter().filter_map(move |&s| {
            let slot = nodes.get(s as usize)?;
            slot.info.as_ref().map(|i| (slot, i))
        })
    }

    fn live_nodes_indexed(&self) -> impl Iterator<Item = (u32, &'a NodeSlot, &'a NodeInfo)> + 'a {
        let snap: &'a ClusterSnapshot = self.snap;
        let nodes = &snap.nodes;
        snap.live.iter().filter_map(move |&s| {
            let slot = nodes.get(s as usize)?;
            slot.info.as_ref().map(|i| (s, slot, i))
        })
    }
}

// ============================================================================
// PreFilter
// ============================================================================

/// Hard (`DoNotSchedule`) spread constraint PreFilter result.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct HardSpread {
    /// Index into `pod.spread`.
    idx: u32,
    min_match: i64,
    num_domains: i64,
    /// Domain holding `min_match` (`criticalPaths[0]`).
    min_domain: Sym,
    /// Second-smallest domain count (`criticalPaths[1]`), for nominee updates.
    min2: i64,
    /// `selfMatchNum`: the constraint's selector matches the incoming pod's
    /// own labels (`0`/`1`; pod-invariant, so computed once per cycle instead
    /// of per node in Filter).
    self_match: i64,
}

/// PreFilter state (lives in [`crate::ScheduleScratch`]).
#[derive(Debug, Default)]
pub(crate) struct PreFilterState {
    hard: Vec<HardSpread>,
    hard_domains: Vec<((u32, Sym), i64)>,
    /// Per-node bitmask of included hard spread constraints (bits `0..64`),
    /// avoiding repeated per-constraint pod scans across all live nodes.
    hard_node_mask: Vec<u64>,
    /// Deduplicated explicit target namespaces for `InterPodAffinity` fast path.
    target_ns: Vec<Sym>,
    ipa_active: bool,
    self_affinity: bool,
    aff_counts: Vec<((Sym, Sym), i64)>,
    anti_counts: Vec<((Sym, Sym), i64)>,
    existing_anti: Vec<((Sym, Sym), i64)>,
}

impl PreFilterState {
    pub(crate) fn clear(&mut self) {
        self.hard.clear();
        self.hard_domains.clear();
        self.hard_node_mask.clear();
        self.target_ns.clear();
        self.ipa_active = false;
        self.self_affinity = false;
        self.aff_counts.clear();
        self.anti_counts.clear();
        self.existing_anti.clear();
    }

    pub(crate) fn reserve(&mut self, nodes: usize, pods: usize) {
        reserve_capped(&mut self.hard_domains, nodes);
        reserve_capped(&mut self.hard_node_mask, nodes);
        reserve_capped(&mut self.target_ns, 16);
        reserve_capped(&mut self.aff_counts, pods);
        reserve_capped(&mut self.anti_counts, pods);
        reserve_capped(&mut self.existing_anti, pods);
    }

    pub(crate) fn trim(&mut self, max_bytes: usize) {
        trim_vec(&mut self.hard, max_bytes);
        trim_vec(&mut self.hard_domains, max_bytes);
        trim_vec(&mut self.hard_node_mask, max_bytes);
        trim_vec(&mut self.target_ns, max_bytes);
        trim_vec(&mut self.aff_counts, max_bytes);
        trim_vec(&mut self.anti_counts, max_bytes);
        trim_vec(&mut self.existing_anti, max_bytes);
    }

    /// Runs `PodTopologySpread` and `InterPodAffinity` PreFilter.
    pub(crate) fn compute(&mut self, cy: &Cycle<'_>) {
        self.clear();
        self.prefilter_spread(cy);
        self.prefilter_interpod(cy);
    }

    fn prefilter_spread(&mut self, cy: &Cycle<'_>) {
        let pod = cy.pod;
        for (i, c) in pod.spread.iter().enumerate() {
            if c.hard {
                self.hard.push(HardSpread {
                    idx: u32::try_from(i).unwrap_or(u32::MAX),
                    self_match: i64::from(c.selector.matches(&pod.labels, cy.interner)),
                    ..HardSpread::default()
                });
            }
        }
        if self.hard.is_empty() {
            return;
        }
        let hard_cs = || pod.spread.iter().filter(|c| c.hard);
        self.hard_node_mask.clear();
        self.hard_node_mask.resize(cy.snap.nodes.len(), 0);
        // Pass 1: discover eligible topology domains and record per-node
        // inclusion bitmasks in O(N * H) without touching any pods.
        for (node_idx, _, info) in cy.live_nodes_indexed() {
            if !has_all_keys(info, hard_cs()) {
                continue;
            }
            let mut mask = 0u64;
            for (h_pos, h) in self.hard.iter().enumerate() {
                let Some(c) = pod.spread.get(h.idx as usize) else {
                    continue;
                };
                if !cy.included(c, info) {
                    continue;
                }
                let Some(value) = info.labels.get(c.topology_key) else {
                    continue;
                };
                if h_pos < 64 {
                    mask |= 1u64 << h_pos;
                }
                self.hard_domains.push(((h.idx, value), 0));
            }
            if mask != 0 {
                if let Some(m) = self.hard_node_mask.get_mut(node_idx as usize) {
                    *m = mask;
                }
            }
        }
        coalesce(&mut self.hard_domains);
        if !self.hard_domains.is_empty() {
            self.count_hard_spread_pods(cy);
        }
        for h in &mut self.hard {
            let mut min = i64::from(i32::MAX);
            let mut min2 = i64::from(i32::MAX);
            let mut min_domain = Sym::EMPTY;
            let mut domains = 0i64;
            for &((ci, v), count) in &self.hard_domains {
                if ci == h.idx {
                    domains += 1;
                    if count < min {
                        min2 = min;
                        min = count;
                        min_domain = v;
                    } else if count < min2 {
                        min2 = count;
                    }
                }
            }
            h.min_match = min;
            h.min2 = min2;
            h.min_domain = min_domain;
            h.num_domains = domains;
        }
    }

    /// Pass 2 of [`Self::prefilter_spread`]: single scan over pods in
    /// `pod.namespace` (`O(P_ns * H)`), never scanning unrelated namespaces or
    /// re-scanning pods per constraint on every node.
    fn count_hard_spread_pods(&mut self, cy: &Cycle<'_>) {
        let pod = cy.pod;
        let hard_cs = || pod.spread.iter().filter(|c| c.hard);
        let many_hard = self.hard.len() > 64;
        for &ps in cy.snap.pods_in_namespace(pod.namespace) {
            let Some(pslot) = cy.snap.pods.get(ps as usize) else {
                continue;
            };
            let Some(p) = pslot.info.as_deref() else {
                continue;
            };
            if p.terminating {
                continue;
            }
            let mask = self
                .hard_node_mask
                .get(pslot.node as usize)
                .copied()
                .unwrap_or(0);
            if mask == 0 && !many_hard {
                continue;
            }
            let Some(node_info) = cy
                .snap
                .nodes
                .get(pslot.node as usize)
                .and_then(|n| n.info.as_ref())
            else {
                continue;
            };
            if many_hard && !has_all_keys(node_info, hard_cs()) {
                continue;
            }
            for (h_pos, h) in self.hard.iter().enumerate() {
                let Some(c) = pod.spread.get(h.idx as usize) else {
                    continue;
                };
                if h_pos < 64 {
                    if (mask & (1u64 << h_pos)) == 0 {
                        continue;
                    }
                } else if !cy.included(c, node_info) {
                    continue;
                }
                if !c.selector.matches(&p.labels, cy.interner) {
                    continue;
                }
                let Some(value) = node_info.labels.get(c.topology_key) else {
                    continue;
                };
                if let Ok(i) = self
                    .hard_domains
                    .binary_search_by_key(&(h.idx, value), |e| e.0)
                {
                    if let Some(e) = self.hard_domains.get_mut(i) {
                        e.1 = e.1.saturating_add(1);
                    }
                }
            }
        }
    }

    fn prefilter_interpod(&mut self, cy: &Cycle<'_>) {
        let pod = cy.pod;
        // Existing pods' required anti-affinity vs the incoming pod.
        for &ps in &cy.snap.anti_affinity_pods {
            let Some(slot) = cy.snap.pods.get(ps as usize) else {
                continue;
            };
            let Some(existing) = slot.info.as_deref() else {
                continue;
            };
            let Some(node) = cy
                .snap
                .nodes
                .get(slot.node as usize)
                .and_then(|n| n.info.as_ref())
            else {
                continue;
            };
            for t in &existing.required_anti_affinity {
                if cy.existing_term_matches(t) {
                    if let Some(v) = node.labels.get(t.topology_key) {
                        self.existing_anti.push(((t.topology_key, v), 1));
                    }
                }
            }
        }
        coalesce(&mut self.existing_anti);
        let aff = &pod.required_affinity;
        let anti = &pod.required_anti_affinity;
        if !aff.is_empty() || !anti.is_empty() {
            // Fast path: when every anti-affinity term targets only explicit
            // namespaces (no `namespaceSelector`) and required affinity either
            // is empty or has at least one explicit-namespace term (all
            // required affinity terms must match the same pod), scan only
            // `pods_by_ns` for those namespaces instead of the whole cluster.
            let aff_narrow = aff
                .iter()
                .find(|t| matches!(t.ns_selector, LabelSelector::Nothing));
            let anti_all_narrow = anti
                .iter()
                .all(|t| matches!(t.ns_selector, LabelSelector::Nothing));
            if (aff.is_empty() || aff_narrow.is_some()) && anti_all_narrow {
                self.target_ns.clear();
                if let Some(t) = aff_narrow {
                    self.target_ns.extend_from_slice(&t.namespaces);
                }
                for t in anti {
                    self.target_ns.extend_from_slice(&t.namespaces);
                }
                self.target_ns.sort_unstable();
                self.target_ns.dedup();
                for &ns in &self.target_ns {
                    for &ps in cy.snap.pods_in_namespace(ns) {
                        let Some(pslot) = cy.snap.pods.get(ps as usize) else {
                            continue;
                        };
                        let Some(p) = pslot.info.as_deref() else {
                            continue;
                        };
                        let Some(info) = cy
                            .snap
                            .nodes
                            .get(pslot.node as usize)
                            .and_then(|n| n.info.as_ref())
                        else {
                            continue;
                        };
                        if !aff.is_empty() && aff.iter().all(|t| cy.incoming_term_matches(t, p)) {
                            for t in aff {
                                if let Some(v) = info.labels.get(t.topology_key) {
                                    self.aff_counts.push(((t.topology_key, v), 1));
                                }
                            }
                        }
                        for t in anti {
                            if cy.incoming_term_matches(t, p) {
                                if let Some(v) = info.labels.get(t.topology_key) {
                                    self.anti_counts.push(((t.topology_key, v), 1));
                                }
                            }
                        }
                    }
                }
            } else {
                for (slot, info) in cy.live_nodes() {
                    for p in cy.pod_infos_on(slot) {
                        if !aff.is_empty() && aff.iter().all(|t| cy.incoming_term_matches(t, p)) {
                            for t in aff {
                                if let Some(v) = info.labels.get(t.topology_key) {
                                    self.aff_counts.push(((t.topology_key, v), 1));
                                }
                            }
                        }
                        for t in anti {
                            if cy.incoming_term_matches(t, p) {
                                if let Some(v) = info.labels.get(t.topology_key) {
                                    self.anti_counts.push(((t.topology_key, v), 1));
                                }
                            }
                        }
                    }
                }
            }
            coalesce(&mut self.aff_counts);
            coalesce(&mut self.anti_counts);
        }
        self.self_affinity =
            !aff.is_empty() && aff.iter().all(|t| cy.incoming_term_matches(t, pod));
        self.ipa_active = !self.existing_anti.is_empty() || !aff.is_empty() || !anti.is_empty();
    }
}

// ============================================================================
// Filter
// ============================================================================

/// Runs every Filter plugin on one node in upstream order, stopping at the
/// first rejecting plugin; records its reason(s) into `diag`.
///
/// Upstream `RunFilterPluginsWithNominatedPods`: when higher-or-equal
/// priority pods are nominated onto this node, pass 1 runs the filters with
/// those nominees added (resources, pod count, host ports, spread counts and
/// inter-pod (anti-)affinity) and pass 2 without them; the node is feasible
/// only if **both** pass, so a lower-priority pod can never take capacity
/// reserved for a nominated pod (nor rely on it for affinity).
#[inline]
pub(crate) fn filter_node<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    (slot_idx, slot): (u32, &NodeSlot),
    node: &NodeInfo,
    diag: &mut Diagnosis,
    ext: &mut E,
) -> bool {
    // NodeName / NodeUnschedulable / TaintToleration / NodeAffinity and the
    // existing-pod NodePorts check are identical in both passes.
    if let Some(r) = filter_simple(cy, slot, node) {
        diag.record(r);
        return false;
    }
    if let Some(nom) = cy.nominees_on(node) {
        if !filter_rest(cy, pre, (slot_idx, slot), node, Some(nom), diag, ext) {
            return false;
        }
    }
    filter_rest(cy, pre, (slot_idx, slot), node, None, diag, ext)
}

/// Upstream Filter status code of one node for the cycle's pod, as far as
/// `DefaultPreemption` tells them apart (`fwk.Code`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FilterCode {
    /// Every Filter plugin passed.
    Success,
    /// Rejected, but evicting pods from the node might help.
    Unschedulable,
    /// Rejected and no eviction on the node can change that.
    UnschedulableAndUnresolvable,
}

/// Runs the same Filter pipeline as the scheduling cycle ([`filter_node`],
/// including the nominated-pods pass) on one node and classifies the status
/// of the first rejecting plugin exactly like upstream:
///
/// * `NodeName`, `NodeUnschedulable`, `TaintToleration`, `NodeAffinity`,
///   `VolumeBinding`, `DynamicResources`, a missing topology-spread label
///   and unmatched pod-affinity rules are `UnschedulableAndUnresolvable`;
/// * `NodePorts`, `Too many pods`, `NodeVolumeLimits`, spread skew and
///   (existing-pod) anti-affinity are `Unschedulable`;
/// * `NodeResourcesFit` is `UnschedulableAndUnresolvable` only when an
///   insufficient resource is requested beyond the node's **allocatable**
///   (`InsufficientResource.Unresolvable`), else `Unschedulable`.
pub(crate) fn filter_node_code<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    (slot_idx, slot): (u32, &NodeSlot),
    node: &NodeInfo,
    ext: &mut E,
) -> FilterCode {
    let mut diag = Diagnosis::default();
    if filter_node(cy, pre, (slot_idx, slot), node, &mut diag, ext) {
        return FilterCode::Success;
    }
    let req = &cy.pod.requests;
    let extra = ext.extra_requests(NodeId(slot_idx));
    let alloc = &node.allocatable;
    let unresolvable = FailReason::ALL
        .into_iter()
        .filter(|r| diag.count(*r) > 0)
        .any(|r| match r {
            FailReason::NodeNameMismatch
            | FailReason::NodeUnschedulable
            | FailReason::UntoleratedTaint
            | FailReason::NodeAffinityMismatch
            | FailReason::SpreadMissingLabel
            | FailReason::AffinityRulesNotMatch
            | FailReason::VolumeNodeConflict
            | FailReason::VolumeBindConflict
            | FailReason::VolumeNotEnoughSpace
            | FailReason::VolumePvNotExist
            | FailReason::DraClaimNotFound
            | FailReason::DraClaimNotCreated
            | FailReason::DraNodeMismatch
            | FailReason::DraCannotAllocate
            | FailReason::DraReservedForFull
            | FailReason::DraClaimNotAvailable
            | FailReason::DraClaimWriteUnsettled
            | FailReason::DraNodeAllocatable
            | FailReason::CsiDriverNotInstalled => true,
            FailReason::InsufficientCpu => {
                req.milli_cpu + extra.map_or(0, |e| e.milli_cpu) > alloc.milli_cpu
            }
            FailReason::InsufficientMemory => {
                req.memory + extra.map_or(0, |e| e.memory) > alloc.memory
            }
            FailReason::InsufficientEphemeralStorage => {
                req.ephemeral_storage + extra.map_or(0, |e| e.ephemeral_storage)
                    > alloc.ephemeral_storage
            }
            FailReason::NodePortsConflict
            | FailReason::TooManyPods
            | FailReason::SpreadConstraintsNotMatch
            | FailReason::AntiAffinityRulesNotMatch
            | FailReason::ExistingAntiAffinityRulesNotMatch
            | FailReason::MaxVolumeCountExceeded
            | FailReason::VolumeConflict => false,
        })
        || req
            .scalars
            .iter()
            .chain(extra.iter().flat_map(|e| &e.scalars))
            .any(|&(name, _)| {
                let q = req.scalar(name) + extra.map_or(0, |e| e.scalar(name));
                diag.scalar_count(name) > 0 && q > alloc.scalar(name)
            });
    if unresolvable {
        FilterCode::UnschedulableAndUnresolvable
    } else {
        FilterCode::Unschedulable
    }
}

/// `NodePorts` (nominees) + `NodeResourcesFit` + `PodTopologySpread` +
/// `InterPodAffinity` for one pass.
fn filter_rest<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    (slot_idx, slot): (u32, &NodeSlot),
    node: &NodeInfo,
    nom: Option<Nominees<'_>>,
    diag: &mut Diagnosis,
    ext: &mut E,
) -> bool {
    if let Some(nom) = nom {
        let conflict = nom.iter().any(|n| {
            n.host_ports
                .iter()
                .any(|&u| cy.pod.host_ports.iter().any(|hp| port_conflicts(u, *hp)))
        });
        if conflict {
            diag.record(FailReason::NodePortsConflict);
            return false;
        }
    }
    if !filter_fit(cy, slot, node, nom, diag, ext) {
        return false;
    }
    if ext.active() {
        // `NodeVolumeLimits` / `VolumeBinding` (upstream default-profile
        // position: after `NodeResourcesFit`, before `PodTopologySpread`).
        let id = NodeId(slot_idx);
        let name = cy.snap.node_name(id).unwrap_or("");
        let verdict = ext.filter(id, name);
        if !verdict.is_pass() {
            let detail = ext.take_failure_detail(id, name);
            diag.record_verdict_detail(verdict, detail);
            return false;
        }
    }
    let reason = filter_spread(cy, pre, node, nom).or_else(|| filter_interpod(cy, pre, node, nom));
    if let Some(r) = reason {
        diag.record(r);
        return false;
    }
    if ext.active() {
        // `DynamicResources` (upstream default-profile position: after
        // `PodTopologySpread` and `InterPodAffinity`, before `DefaultPreemption`).
        let id = NodeId(slot_idx);
        let name = cy.snap.node_name(id).unwrap_or("");
        let verdict = ext.filter_late(id, name);
        if !verdict.is_pass() {
            let detail = ext.take_failure_detail(id, name);
            diag.record_verdict_detail(verdict, detail);
            return false;
        }
        if let Some(extra) = ext.extra_requests(id) {
            return extra_fits(cy.pod, extra, slot, node, &[], nom, Some(diag));
        }
    }
    true
}

/// `NodeName`, `NodeUnschedulable`, `TaintToleration`, `NodeAffinity` — the
/// node-only filters that removing pods on the node can never change.
#[inline]
pub(crate) fn filter_static_node(cy: &Cycle<'_>, node: &NodeInfo) -> Option<FailReason> {
    let pod = cy.pod;
    if !pod.node_name.is_empty() && pod.node_name != node.name {
        return Some(FailReason::NodeNameMismatch);
    }
    if node.unschedulable && !pod.tolerates_unschedulable {
        return Some(FailReason::NodeUnschedulable);
    }
    if pod.untolerated_filter_taint(node).is_some() {
        return Some(FailReason::UntoleratedTaint);
    }
    if !pod.matches_required_node_affinity(node, cy.interner) {
        return Some(FailReason::NodeAffinityMismatch);
    }
    None
}

/// `NodeName`, `NodeUnschedulable`, `TaintToleration`, `NodeAffinity`, `NodePorts`.
#[inline]
fn filter_simple(cy: &Cycle<'_>, slot: &NodeSlot, node: &NodeInfo) -> Option<FailReason> {
    if let Some(r) = filter_static_node(cy, node) {
        return Some(r);
    }
    if cy
        .pod
        .host_ports
        .iter()
        .any(|hp| ports_conflict(&slot.ports, hp.ip, hp.protocol, hp.port))
    {
        return Some(FailReason::NodePortsConflict);
    }
    None
}

/// Runs the full pod-dependent Filter pipeline on `(slot_idx, slot, node)`
/// with `removed` pods (and their UIDs in `removed_uids`) hypothetically
/// removed from that node, including two-pass higher-or-equal-priority
/// nominated pods (`RunFilterPluginsWithNominatedPods`).
///
/// Caller must have already checked [`filter_static_node`] for this node.
pub(crate) fn filter_simulated_node<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    (slot_idx, slot): (u32, &NodeSlot),
    node: &NodeInfo,
    removed: &[&PodInfo],
    removed_uids: &[&str],
    ext: &mut E,
) -> bool {
    if !sim_ports_ok(cy.pod, slot, removed, None) {
        return false;
    }
    if let Some(nom) = cy.nominees_on(node) {
        if !filter_simulated_pass(
            cy,
            pre,
            (slot_idx, slot),
            node,
            removed,
            removed_uids,
            Some(nom),
            ext,
        ) {
            return false;
        }
    }
    filter_simulated_pass(
        cy,
        pre,
        (slot_idx, slot),
        node,
        removed,
        removed_uids,
        None,
        ext,
    )
}

#[allow(clippy::too_many_arguments)]
fn filter_simulated_pass<E: NodeExtension>(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    (slot_idx, slot): (u32, &NodeSlot),
    node: &NodeInfo,
    removed: &[&PodInfo],
    removed_uids: &[&str],
    nom: Option<Nominees<'_>>,
    ext: &mut E,
) -> bool {
    if nom.is_some() && !sim_ports_ok(cy.pod, slot, removed, nom) {
        return false;
    }
    if !sim_fit_ok(cy, slot, node, removed, nom, ext) {
        return false;
    }
    let id = NodeId(slot_idx);
    let name = if ext.active() {
        cy.snap.node_name(id).unwrap_or("")
    } else {
        ""
    };
    if ext.active() && !ext.filter_without_pods(id, name, removed_uids).is_pass() {
        let _ = ext.take_failure_detail(id, name);
        return false;
    }
    if !sim_spread_ok(cy, pre, node, removed, nom) || !sim_interpod_ok(cy, pre, node, removed, nom)
    {
        return false;
    }
    if ext.active()
        && !ext
            .filter_late_without_pods(id, name, removed_uids)
            .is_pass()
    {
        let _ = ext.take_failure_detail(id, name);
        return false;
    }
    ext.extra_requests(id)
        .is_none_or(|extra| extra_fits(cy.pod, extra, slot, node, removed, nom, None))
}

fn sim_ports_ok(
    pod: &PodInfo,
    slot: &NodeSlot,
    removed: &[&PodInfo],
    nom: Option<Nominees<'_>>,
) -> bool {
    if pod.host_ports.is_empty() {
        return true;
    }
    if let Some(nom) = nom {
        let conflict = nom.iter().any(|n| {
            n.host_ports
                .iter()
                .any(|&u| pod.host_ports.iter().any(|hp| port_conflicts(u, *hp)))
        });
        if conflict {
            return false;
        }
    } else {
        for &want in &pod.host_ports {
            for &(used, count) in &slot.ports {
                if count == 0 || !port_conflicts(used, want) {
                    continue;
                }
                let rem = removed
                    .iter()
                    .flat_map(|p| p.host_ports.iter())
                    .filter(|&&hp| hp == used)
                    .count();
                let rem_u32 = u32::try_from(rem).unwrap_or(u32::MAX);
                if count > rem_u32 {
                    return false;
                }
            }
        }
    }
    true
}

fn sim_fit_ok<E: NodeExtension>(
    cy: &Cycle<'_>,
    slot: &NodeSlot,
    node: &NodeInfo,
    removed: &[&PodInfo],
    nom: Option<Nominees<'_>>,
    ext: &E,
) -> bool {
    let pod = cy.pod;
    let extra_pods = nom.map_or(0, |n| n.iter().count());
    let live_pods = slot
        .pods
        .len()
        .saturating_sub(removed.len())
        .saturating_add(extra_pods);
    let pods_after = i128::try_from(live_pods)
        .unwrap_or(i128::MAX)
        .saturating_add(1);
    if pods_after > node.allowed_pods {
        return false;
    }
    let req = &pod.requests;
    if req.is_zero() {
        return true;
    }
    let alloc = &node.allocatable;
    let used = &slot.requested;
    let rem_sum = |f: fn(&PodInfo) -> i128| removed.iter().map(|p| f(p)).sum::<i128>();
    let nom_sum = |f: fn(&PodInfo) -> i128| nom.map_or(0, |n| n.iter().map(f).sum::<i128>());
    let free = |a: i128, u: i128, r: i128, e: i128| {
        a.saturating_sub(u.saturating_sub(r)).saturating_sub(e)
    };
    if req.milli_cpu > 0
        && req.milli_cpu
            > free(
                alloc.milli_cpu,
                used.milli_cpu,
                rem_sum(|p| p.requests.milli_cpu),
                nom_sum(|p| p.requests.milli_cpu),
            )
    {
        return false;
    }
    if req.memory > 0
        && req.memory
            > free(
                alloc.memory,
                used.memory,
                rem_sum(|p| p.requests.memory),
                nom_sum(|p| p.requests.memory),
            )
    {
        return false;
    }
    if req.ephemeral_storage > 0
        && req.ephemeral_storage
            > free(
                alloc.ephemeral_storage,
                used.ephemeral_storage,
                rem_sum(|p| p.requests.ephemeral_storage),
                nom_sum(|p| p.requests.ephemeral_storage),
            )
    {
        return false;
    }
    for &(name, q) in &req.scalars {
        if q == 0 {
            continue;
        }
        let alloc_scalar = alloc.scalar(name);
        if alloc_scalar == 0
            && ext.active()
            && ext.is_dra_extended_resource(cy.interner.resolve(name))
        {
            continue;
        }
        let r: i128 = removed.iter().map(|p| p.requests.scalar(name)).sum();
        let e: i128 = nom.map_or(0, |n| n.iter().map(|p| p.requests.scalar(name)).sum());
        if q > free(alloc_scalar, used.scalar(name), r, e) {
            return false;
        }
    }
    true
}

fn sim_spread_ok(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    node: &NodeInfo,
    removed: &[&PodInfo],
    nom: Option<Nominees<'_>>,
) -> bool {
    let pod = cy.pod;
    let all_keys = || has_all_keys(node, pod.spread.iter().filter(|c| c.hard));
    for h in &pre.hard {
        let Some(c) = pod.spread.get(h.idx as usize) else {
            continue;
        };
        let Some(value) = node.labels.get(c.topology_key) else {
            return false;
        };
        let node_included = all_keys() && cy.included(c, node);
        let removed_match = if node_included {
            let k = removed
                .iter()
                .filter(|p| {
                    !p.terminating
                        && p.namespace == pod.namespace
                        && c.selector.matches(&p.labels, cy.interner)
                })
                .count();
            i64::try_from(k).unwrap_or(i64::MAX)
        } else {
            0
        };
        let added = match nom {
            Some(n) if node_included => {
                let k = n
                    .iter()
                    .filter(|p| {
                        p.namespace == pod.namespace && c.selector.matches(&p.labels, cy.interner)
                    })
                    .count();
                i64::try_from(k).unwrap_or(i64::MAX)
            }
            _ => 0,
        };
        let match_num = lookup(&pre.hard_domains, (h.idx, value))
            .unwrap_or(0)
            .saturating_sub(removed_match)
            .saturating_add(added);
        let critical_min = if value == h.min_domain {
            match_num.min(h.min2)
        } else {
            h.min_match.min(match_num)
        };
        let min_match = if h.num_domains < i64::from(c.min_domains) {
            0
        } else {
            critical_min
        };
        if match_num + h.self_match - min_match > i64::from(c.max_skew) {
            return false;
        }
    }
    true
}

fn sim_interpod_ok(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    node: &NodeInfo,
    removed: &[&PodInfo],
    nom: Option<Nominees<'_>>,
) -> bool {
    if !pre.ipa_active {
        return true;
    }
    let pod = cy.pod;
    if !pod.required_affinity.is_empty() {
        let removed_all_match = i64::try_from(
            removed
                .iter()
                .filter(|p| {
                    pod.required_affinity
                        .iter()
                        .all(|t| cy.incoming_term_matches(t, p))
                })
                .count(),
        )
        .unwrap_or(i64::MAX);
        // Upstream increments `(term.topologyKey, value)` once per term for a
        // pod matching all terms, so removing one such pod decrements a pair
        // once per term sharing that topology key.
        let terms_with_key = |tk| {
            i64::try_from(
                pod.required_affinity
                    .iter()
                    .filter(|t| t.topology_key == tk)
                    .count(),
            )
            .unwrap_or(i64::MAX)
        };
        let mut pods_exist = true;
        for t in &pod.required_affinity {
            let Some(v) = node.labels.get(t.topology_key) else {
                return false;
            };
            let rem = lookup(&pre.aff_counts, (t.topology_key, v))
                .unwrap_or(0)
                .saturating_sub(removed_all_match.saturating_mul(terms_with_key(t.topology_key)));
            if rem <= 0 {
                pods_exist = false;
            }
        }
        if !pods_exist {
            let total_remaining: i64 = pre
                .aff_counts
                .iter()
                .map(|&((tk, v), c)| {
                    if node.labels.get(tk) == Some(v) {
                        c.saturating_sub(removed_all_match.saturating_mul(terms_with_key(tk)))
                    } else {
                        c
                    }
                })
                .sum();
            if !(total_remaining <= 0 && pre.self_affinity) {
                return false;
            }
        }
    }
    if !pre.anti_counts.is_empty() {
        for t in &pod.required_anti_affinity {
            if let Some(v) = node.labels.get(t.topology_key) {
                let base = lookup(&pre.anti_counts, (t.topology_key, v)).unwrap_or(0);
                if base > 0 {
                    // The pair aggregates every anti-affinity term with this
                    // topology key: subtract each removed pod once per
                    // matching term sharing the key (upstream `RemovePod`).
                    let rem = i64::try_from(
                        removed
                            .iter()
                            .map(|p| {
                                pod.required_anti_affinity
                                    .iter()
                                    .filter(|t2| {
                                        t2.topology_key == t.topology_key
                                            && cy.incoming_term_matches(t2, p)
                                    })
                                    .count()
                            })
                            .sum::<usize>(),
                    )
                    .unwrap_or(i64::MAX);
                    if base.saturating_sub(rem) > 0 {
                        return false;
                    }
                }
            }
        }
    }
    if let Some(n) = nom {
        let blocked = pod.required_anti_affinity.iter().any(|t| {
            node.labels.has(t.topology_key) && n.iter().any(|p| cy.incoming_term_matches(t, p))
        });
        if blocked {
            return false;
        }
    }
    if !pre.existing_anti.is_empty() {
        for &(k, v) in node.labels.pairs() {
            let base = lookup(&pre.existing_anti, (k, v)).unwrap_or(0);
            if base > 0 {
                let rem = i64::try_from(
                    removed
                        .iter()
                        .flat_map(|p| p.required_anti_affinity.iter())
                        .filter(|t| t.topology_key == k && cy.existing_term_matches(t))
                        .count(),
                )
                .unwrap_or(i64::MAX);
                if base.saturating_sub(rem) > 0 {
                    return false;
                }
            }
        }
    }
    if let Some(n) = nom {
        let blocked = n.iter().any(|p| {
            p.required_anti_affinity
                .iter()
                .any(|t| node.labels.has(t.topology_key) && cy.existing_term_matches(t))
        });
        if blocked {
            return false;
        }
    }
    true
}

/// `HostPortInfo.CheckConflict` for one used port: `0.0.0.0` conflicts with
/// any IP for the same `(protocol, port)`; a specific IP conflicts with itself
/// and `0.0.0.0`.
#[inline]
fn port_conflicts(used: HostPort, want: HostPort) -> bool {
    used.port == want.port
        && used.protocol == want.protocol
        && (want.ip == Sym::BIND_ALL_IP || used.ip == Sym::BIND_ALL_IP || used.ip == want.ip)
}

/// `HostPortInfo.CheckConflict` against a node's port multiset.
#[inline]
fn ports_conflict(used: &[(HostPort, u32)], ip: Sym, protocol: Sym, port: i32) -> bool {
    let want = HostPort { ip, protocol, port };
    used.iter().any(|&(u, c)| c > 0 && port_conflicts(u, want))
}

/// `NodeResourcesFit` Filter (`fitsRequest`) with optional nominees added to
/// the node's requested resources and pod count; may record several reasons.
fn filter_fit<E: NodeExtension>(
    cy: &Cycle<'_>,
    slot: &NodeSlot,
    node: &NodeInfo,
    nom: Option<Nominees<'_>>,
    diag: &mut Diagnosis,
    ext: &E,
) -> bool {
    let pod = cy.pod;
    let mut fits = true;
    let extra_pods = nom.map_or(0, |n| n.iter().count());
    // Exact `i128` against the exact allocatable pod count (no `i64` clamp).
    let pods_after = i128::try_from(slot.pods.len().saturating_add(extra_pods))
        .unwrap_or(i128::MAX)
        .saturating_add(1);
    if pods_after > node.allowed_pods {
        diag.record(FailReason::TooManyPods);
        fits = false;
    }
    let req = &pod.requests;
    if req.is_zero() {
        return fits;
    }
    let alloc = &node.allocatable;
    let used = &slot.requested;
    let extra = |f: fn(&PodInfo) -> i128| nom.map_or(0, |n| n.iter().map(f).sum::<i128>());
    let free = |a: i128, u: i128, e: i128| a.saturating_sub(u).saturating_sub(e);
    if req.milli_cpu > 0
        && req.milli_cpu
            > free(
                alloc.milli_cpu,
                used.milli_cpu,
                extra(|p| p.requests.milli_cpu),
            )
    {
        diag.record(FailReason::InsufficientCpu);
        fits = false;
    }
    if req.memory > 0 && req.memory > free(alloc.memory, used.memory, extra(|p| p.requests.memory))
    {
        diag.record(FailReason::InsufficientMemory);
        fits = false;
    }
    if req.ephemeral_storage > 0
        && req.ephemeral_storage
            > free(
                alloc.ephemeral_storage,
                used.ephemeral_storage,
                extra(|p| p.requests.ephemeral_storage),
            )
    {
        diag.record(FailReason::InsufficientEphemeralStorage);
        fits = false;
    }
    for &(name, q) in &req.scalars {
        if q == 0 {
            continue;
        }
        let alloc_scalar = alloc.scalar(name);
        if alloc_scalar == 0
            && ext.active()
            && ext.is_dra_extended_resource(cy.interner.resolve(name))
        {
            continue;
        }
        let e = nom.map_or(0, |n| {
            n.iter().map(|p| p.requests.scalar(name)).sum::<i128>()
        });
        if q > free(alloc_scalar, used.scalar(name), e) {
            diag.record_scalar(name);
            fits = false;
        }
    }
    fits
}

/// `PodTopologySpread` Filter. With nominees (pass 1) the node's domain
/// count grows by the matching nominees and the critical-path minimum is
/// updated like upstream `preFilterState.updateWithPod` / `criticalPaths.update`.
fn filter_spread(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    node: &NodeInfo,
    nom: Option<Nominees<'_>>,
) -> Option<FailReason> {
    let pod = cy.pod;
    let all_keys = || has_all_keys(node, pod.spread.iter().filter(|c| c.hard));
    for h in &pre.hard {
        let Some(c) = pod.spread.get(h.idx as usize) else {
            continue;
        };
        let Some(value) = node.labels.get(c.topology_key) else {
            return Some(FailReason::SpreadMissingLabel);
        };
        let added = match nom {
            Some(n) if all_keys() && cy.included(c, node) => {
                let k = n
                    .iter()
                    .filter(|p| {
                        p.namespace == pod.namespace && c.selector.matches(&p.labels, cy.interner)
                    })
                    .count();
                i64::try_from(k).unwrap_or(i64::MAX)
            }
            _ => 0,
        };
        let match_num = lookup(&pre.hard_domains, (h.idx, value))
            .unwrap_or(0)
            .saturating_add(added);
        let critical_min = if added > 0 && value == h.min_domain {
            match_num.min(h.min2)
        } else {
            h.min_match
        };
        let min_match = if h.num_domains < i64::from(c.min_domains) {
            0
        } else {
            critical_min
        };
        if match_num + h.self_match - min_match > i64::from(c.max_skew) {
            return Some(FailReason::SpreadConstraintsNotMatch);
        }
    }
    None
}

/// `InterPodAffinity` Filter (classic path). With nominees (pass 1) their
/// required anti-affinity and the incoming pod's anti-affinity against them
/// are added like upstream `AddPod` (affinity counts only ever grow, so they
/// cannot turn pass 1 into a rejection that pass 2 would not also produce).
fn filter_interpod(
    cy: &Cycle<'_>,
    pre: &PreFilterState,
    node: &NodeInfo,
    nom: Option<Nominees<'_>>,
) -> Option<FailReason> {
    if !pre.ipa_active {
        // PreFilter returned Skip: neither Filter nor AddPod runs upstream.
        return None;
    }
    let pod = cy.pod;
    if !pod.required_affinity.is_empty() {
        let mut pods_exist = true;
        for t in &pod.required_affinity {
            let Some(v) = node.labels.get(t.topology_key) else {
                return Some(FailReason::AffinityRulesNotMatch);
            };
            if lookup(&pre.aff_counts, (t.topology_key, v)).unwrap_or(0) <= 0 {
                pods_exist = false;
            }
        }
        if !(pods_exist || (pre.aff_counts.is_empty() && pre.self_affinity)) {
            return Some(FailReason::AffinityRulesNotMatch);
        }
    }
    if !pre.anti_counts.is_empty() {
        for t in &pod.required_anti_affinity {
            if let Some(v) = node.labels.get(t.topology_key) {
                if lookup(&pre.anti_counts, (t.topology_key, v)).unwrap_or(0) > 0 {
                    return Some(FailReason::AntiAffinityRulesNotMatch);
                }
            }
        }
    }
    if let Some(n) = nom {
        let blocked = pod.required_anti_affinity.iter().any(|t| {
            node.labels.has(t.topology_key) && n.iter().any(|p| cy.incoming_term_matches(t, p))
        });
        if blocked {
            return Some(FailReason::AntiAffinityRulesNotMatch);
        }
    }
    // `satisfyExistingPodsAntiAffinity`: look up only this node's own
    // `(key, value)` labels in the sorted cluster-wide table (upstream
    // iterates `nodeInfo.Node().Labels` with map lookups) instead of scanning
    // every blocked topology pair per candidate node.
    if !pre.existing_anti.is_empty() {
        for &(k, v) in node.labels.pairs() {
            if lookup(&pre.existing_anti, (k, v)).unwrap_or(0) > 0 {
                return Some(FailReason::ExistingAntiAffinityRulesNotMatch);
            }
        }
    }
    if let Some(n) = nom {
        let blocked = n.iter().any(|p| {
            p.required_anti_affinity
                .iter()
                .any(|t| node.labels.has(t.topology_key) && cy.existing_term_matches(t))
        });
        if blocked {
            return Some(FailReason::ExistingAntiAffinityRulesNotMatch);
        }
    }
    None
}

// ============================================================================
// Score
// ============================================================================

/// Score plugin column in per-node score rows.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ScorePlugin {
    /// `TaintToleration` (weight 3).
    TaintToleration = 0,
    /// `NodeAffinity` (weight 2).
    NodeAffinity = 1,
    /// `NodeResourcesFit` (`LeastAllocated` / `MostAllocated`, weight 1).
    NodeResourcesFit = 2,
    /// `PodTopologySpread` (weight 2).
    PodTopologySpread = 3,
    /// `InterPodAffinity` (weight 2).
    InterPodAffinity = 4,
    /// `NodeResourcesBalancedAllocation` (weight 1).
    NodeResourcesBalancedAllocation = 5,
}

/// Number of score plugins.
pub const NUM_SCORE_PLUGINS: usize = 6;

/// Soft spread constraint PreScore state.
#[derive(Copy, Clone, Debug, Default)]
struct SoftSpread {
    idx: u32,
    weight: f64,
}

/// PreScore state (lives in [`crate::ScheduleScratch`]).
#[derive(Debug, Default)]
pub(crate) struct PreScoreState {
    pub(crate) node_affinity_active: bool,
    pub(crate) spread_active: bool,
    pub(crate) ipa_active: bool,
    /// `NodeResourcesBalancedAllocation.PreScore` did not `Skip` (the pod
    /// requests some cpu/memory).
    pub(crate) balanced_active: bool,
    soft: Vec<SoftSpread>,
    soft_domains: Vec<((u32, Sym), i64)>,
    /// Per-(constraint, node_slot) counts for `kubernetes.io/hostname` soft
    /// spread constraints, computed once over `pods_by_ns` instead of scanning
    /// every pod on every feasible node during Score.
    soft_host_counts: Vec<((u32, u32), i64)>,
    /// Lazy per-node inclusion bitmask for non-hostname soft spread constraints
    /// (bit 63 = computed, bits `0..63` = constraint included).
    soft_node_mask: Vec<u64>,
    /// Deduplicated explicit target namespaces for `InterPodAffinity` PreScore.
    target_ns: Vec<Sym>,
    /// Per feasible node: `IgnoredNodes` membership for soft spread.
    pub(crate) spread_ignored: Vec<bool>,
    ipa: Vec<((Sym, Sym), i64)>,
}

impl PreScoreState {
    pub(crate) fn reserve(&mut self, nodes: usize, pods: usize) {
        reserve_capped(&mut self.soft_domains, nodes);
        reserve_capped(&mut self.soft_host_counts, nodes);
        reserve_capped(&mut self.soft_node_mask, nodes);
        reserve_capped(&mut self.target_ns, 16);
        reserve_capped(&mut self.spread_ignored, nodes);
        reserve_capped(&mut self.ipa, pods.max(nodes));
    }

    pub(crate) fn trim(&mut self, max_bytes: usize) {
        trim_vec(&mut self.soft, max_bytes);
        trim_vec(&mut self.soft_domains, max_bytes);
        trim_vec(&mut self.soft_host_counts, max_bytes);
        trim_vec(&mut self.soft_node_mask, max_bytes);
        trim_vec(&mut self.target_ns, max_bytes);
        trim_vec(&mut self.spread_ignored, max_bytes);
        trim_vec(&mut self.ipa, max_bytes);
    }

    /// Runs every PreScore over the feasible node list.
    pub(crate) fn compute(&mut self, cy: &Cycle<'_>, feasible: &[u32]) {
        self.node_affinity_active = !cy.pod.preferred_node_affinity.is_empty();
        self.balanced_active = cy.pod.requests.milli_cpu != 0 || cy.pod.requests.memory != 0;
        self.prescore_spread(cy, feasible);
        self.prescore_interpod(cy);
    }

    fn prescore_spread(&mut self, cy: &Cycle<'_>, feasible: &[u32]) {
        let pod = cy.pod;
        self.soft.clear();
        self.soft_domains.clear();
        self.soft_host_counts.clear();
        self.spread_ignored.clear();
        self.spread_active = false;
        for (i, c) in pod.spread.iter().enumerate() {
            if !c.hard {
                self.soft.push(SoftSpread {
                    idx: u32::try_from(i).unwrap_or(u32::MAX),
                    weight: 0.0,
                });
            }
        }
        if self.soft.is_empty() {
            return;
        }
        self.spread_active = true;
        let soft_cs = || pod.spread.iter().filter(|c| !c.hard);
        // `requireAllTopologies`: system-defaulted constraints keep nodes that
        // lack a topology key (their domain is the `""` value).
        let require_all = !pod.spread_system_defaulted;
        let mut ignored = 0usize;
        let Self {
            spread_ignored,
            soft,
            soft_host_counts,
            soft_domains,
            ..
        } = self;
        for &n in feasible {
            let info = cy.snap.nodes.get(n as usize).and_then(|s| s.info.as_ref());
            let keep = info.is_some_and(|i| !require_all || has_all_keys(i, soft_cs()));
            spread_ignored.push(!keep);
            let Some(info) = info.filter(|_| keep) else {
                ignored += 1;
                continue;
            };
            for s in soft.iter() {
                let Some(c) = pod.spread.get(s.idx as usize) else {
                    continue;
                };
                if c.topology_key == Sym::LABEL_HOSTNAME {
                    soft_host_counts.push(((s.idx, n), 0));
                    continue;
                }
                let v = info.labels.get(c.topology_key).unwrap_or(Sym::EMPTY);
                soft_domains.push(((s.idx, v), 0));
            }
        }
        coalesce(&mut self.soft_domains);
        coalesce(&mut self.soft_host_counts);
        let host_size = feasible.len().saturating_sub(ignored);
        for s in &mut self.soft {
            let is_host = pod
                .spread
                .get(s.idx as usize)
                .is_some_and(|c| c.topology_key == Sym::LABEL_HOSTNAME);
            let size = if is_host {
                host_size
            } else {
                self.soft_domains.iter().filter(|e| e.0.0 == s.idx).count()
            };
            s.weight = to_f64(i64::try_from(size).unwrap_or(i64::MAX).saturating_add(2)).ln();
        }
        self.count_soft_domains(cy);
    }

    fn count_soft_domains(&mut self, cy: &Cycle<'_>) {
        let pod = cy.pod;
        let ns_pods = cy.snap.pods_in_namespace(pod.namespace);
        if ns_pods.is_empty() {
            return;
        }
        let has_non_host = !self.soft_domains.is_empty();
        let has_host = !self.soft_host_counts.is_empty();
        if !has_non_host && !has_host {
            return;
        }
        let require_all = !pod.spread_system_defaulted;
        if has_non_host {
            self.soft_node_mask.clear();
            self.soft_node_mask.resize(cy.snap.nodes.len(), 0);
        }
        for &ps in ns_pods {
            let Some(pslot) = cy.snap.pods.get(ps as usize) else {
                continue;
            };
            let Some(p) = pslot.info.as_deref() else {
                continue;
            };
            if p.terminating {
                continue;
            }
            let node_idx = pslot.node;
            let Some(node_info) = cy
                .snap
                .nodes
                .get(node_idx as usize)
                .and_then(|n| n.info.as_ref())
            else {
                continue;
            };
            let node_mask = if has_non_host {
                self.soft_node_inclusion_mask(cy, node_idx, node_info, require_all)
            } else {
                0
            };
            self.record_soft_spread_pod(
                cy,
                p,
                node_idx,
                node_info,
                node_mask,
                has_non_host,
                has_host,
                require_all,
            );
        }
    }

    fn soft_node_inclusion_mask(
        &mut self,
        cy: &Cycle<'_>,
        node_idx: u32,
        node_info: &NodeInfo,
        require_all: bool,
    ) -> u64 {
        const SEEN_BIT: u64 = 1u64 << 63;
        let cached = self
            .soft_node_mask
            .get(node_idx as usize)
            .copied()
            .unwrap_or(0);
        if (cached & SEEN_BIT) != 0 {
            return cached;
        }
        let pod = cy.pod;
        let mut mask = SEEN_BIT;
        if !require_all || has_all_keys(node_info, pod.spread.iter().filter(|c| !c.hard)) {
            for (s_pos, s) in self.soft.iter().enumerate().take(63) {
                let Some(c) = pod.spread.get(s.idx as usize) else {
                    continue;
                };
                if c.topology_key == Sym::LABEL_HOSTNAME {
                    continue;
                }
                let v = node_info.labels.get(c.topology_key).unwrap_or(Sym::EMPTY);
                if self
                    .soft_domains
                    .binary_search_by_key(&(s.idx, v), |e| e.0)
                    .is_ok()
                    && cy.included(c, node_info)
                {
                    mask |= 1u64 << s_pos;
                }
            }
        }
        if let Some(slot_mask) = self.soft_node_mask.get_mut(node_idx as usize) {
            *slot_mask = mask;
        }
        mask
    }

    #[allow(clippy::too_many_arguments)]
    fn record_soft_spread_pod(
        &mut self,
        cy: &Cycle<'_>,
        p: &PodInfo,
        node_idx: u32,
        node_info: &NodeInfo,
        node_mask: u64,
        has_non_host: bool,
        has_host: bool,
        require_all: bool,
    ) {
        let pod = cy.pod;
        let Self {
            soft,
            soft_host_counts,
            soft_domains,
            ..
        } = self;
        for (s_pos, s) in soft.iter().enumerate() {
            let Some(c) = pod.spread.get(s.idx as usize) else {
                continue;
            };
            if c.topology_key == Sym::LABEL_HOSTNAME {
                if !has_host {
                    continue;
                }
                if let Ok(i) = soft_host_counts.binary_search_by_key(&(s.idx, node_idx), |e| e.0) {
                    if c.selector.matches(&p.labels, cy.interner) {
                        if let Some(e) = soft_host_counts.get_mut(i) {
                            e.1 = e.1.saturating_add(1);
                        }
                    }
                }
                continue;
            }
            if !has_non_host {
                continue;
            }
            if s_pos < 63 {
                if (node_mask & (1u64 << s_pos)) == 0 {
                    continue;
                }
            } else {
                if require_all && !has_all_keys(node_info, pod.spread.iter().filter(|c| !c.hard)) {
                    continue;
                }
                let v = node_info.labels.get(c.topology_key).unwrap_or(Sym::EMPTY);
                if soft_domains
                    .binary_search_by_key(&(s.idx, v), |e| e.0)
                    .is_err()
                    || !cy.included(c, node_info)
                {
                    continue;
                }
            }
            if !c.selector.matches(&p.labels, cy.interner) {
                continue;
            }
            let v = node_info.labels.get(c.topology_key).unwrap_or(Sym::EMPTY);
            if let Ok(i) = soft_domains.binary_search_by_key(&(s.idx, v), |e| e.0) {
                if let Some(e) = soft_domains.get_mut(i) {
                    e.1 = e.1.saturating_add(1);
                }
            }
        }
    }

    fn prescore_interpod(&mut self, cy: &Cycle<'_>) {
        self.ipa.clear();
        let pod = cy.pod;
        let mut any = false;
        // Part 1: existing pods' own affinity/anti-affinity rules against the
        // incoming pod (`O(#affinity_pods)` regardless of cluster size).
        for &ps in &cy.snap.affinity_pods {
            let Some(pslot) = cy.snap.pods.get(ps as usize) else {
                continue;
            };
            let Some(p) = pslot.info.as_deref() else {
                continue;
            };
            let Some(info) = cy
                .snap
                .nodes
                .get(pslot.node as usize)
                .and_then(|n| n.info.as_ref())
            else {
                continue;
            };
            any |= process_existing_affinity(&mut self.ipa, cy, p, info);
        }
        // Part 2: incoming pod's preferred affinity/anti-affinity rules.
        let has_constraints =
            !pod.preferred_affinity.is_empty() || !pod.preferred_anti_affinity.is_empty();
        if has_constraints {
            let all_narrow = pod
                .preferred_affinity
                .iter()
                .chain(pod.preferred_anti_affinity.iter())
                .all(|wt| matches!(wt.term.ns_selector, LabelSelector::Nothing));
            if all_narrow {
                self.target_ns.clear();
                for wt in pod
                    .preferred_affinity
                    .iter()
                    .chain(pod.preferred_anti_affinity.iter())
                {
                    self.target_ns.extend_from_slice(&wt.term.namespaces);
                }
                self.target_ns.sort_unstable();
                self.target_ns.dedup();
                for &ns in &self.target_ns {
                    for &ps in cy.snap.pods_in_namespace(ns) {
                        let Some(pslot) = cy.snap.pods.get(ps as usize) else {
                            continue;
                        };
                        let Some(p) = pslot.info.as_deref() else {
                            continue;
                        };
                        let Some(info) = cy
                            .snap
                            .nodes
                            .get(pslot.node as usize)
                            .and_then(|n| n.info.as_ref())
                        else {
                            continue;
                        };
                        any |= process_incoming_preferred(&mut self.ipa, cy, p, info);
                    }
                }
            } else {
                for (slot, info) in cy.live_nodes() {
                    for p in cy.pod_infos_on(slot) {
                        any |= process_incoming_preferred(&mut self.ipa, cy, p, info);
                    }
                }
            }
        }
        coalesce(&mut self.ipa);
        self.ipa_active = any;
    }

    /// Raw `[TaintToleration, NodeAffinity, NodeResourcesFit,
    /// PodTopologySpread, InterPodAffinity, NodeResourcesBalancedAllocation]`
    /// scores for one feasible node.
    pub(crate) fn raw_scores(
        &self,
        cy: &Cycle<'_>,
        slot_idx: u32,
        slot: &NodeSlot,
        node: &NodeInfo,
        feasible_pos: usize,
        extra: Option<&ResourceVec>,
    ) -> [i64; NUM_SCORE_PLUGINS] {
        let pod = cy.pod;
        let mut out = [0i64; NUM_SCORE_PLUGINS];
        out[0] = taint_score(pod, node);
        if self.node_affinity_active {
            out[1] = node_affinity_score(pod, node, cy.interner);
        }
        let extra = extra.map_or([0, 0], |e| [e.milli_cpu, e.memory]);
        out[2] = fit_score(cy.strategy, pod, extra, slot, node);
        if self.spread_active {
            let ignored = self
                .spread_ignored
                .get(feasible_pos)
                .copied()
                .unwrap_or(true);
            out[3] = if ignored {
                -1
            } else {
                self.spread_score(cy, slot_idx, node)
            };
        }
        if self.ipa_active {
            out[4] = ipa_score(&self.ipa, &node.labels);
        }
        if self.balanced_active {
            out[5] = balanced_score(pod, extra, slot, node);
        }
        out
    }

    fn spread_score(&self, cy: &Cycle<'_>, slot_idx: u32, node: &NodeInfo) -> i64 {
        let mut score = 0.0f64;
        for s in &self.soft {
            let Some(c) = cy.pod.spread.get(s.idx as usize) else {
                continue;
            };
            let Some(v) = node.labels.get(c.topology_key) else {
                continue;
            };
            let cnt = if c.topology_key == Sym::LABEL_HOSTNAME {
                lookup(&self.soft_host_counts, (s.idx, slot_idx)).unwrap_or(0)
            } else {
                lookup(&self.soft_domains, (s.idx, v)).unwrap_or(0)
            };
            score += to_f64(cnt) * s.weight + to_f64(i64::from(c.max_skew) - 1);
        }
        round_f64(score)
    }
}

#[inline]
fn record_ipa(ipa: &mut Vec<((Sym, Sym), i64)>, node: &NodeInfo, key: Sym, weight: i64) {
    if let Some(v) = node.labels.get(key) {
        ipa.push(((key, v), weight));
    }
}

/// Incoming pod's preferred affinity/anti-affinity terms vs existing pod `p`.
fn process_incoming_preferred(
    ipa: &mut Vec<((Sym, Sym), i64)>,
    cy: &Cycle<'_>,
    p: &PodInfo,
    node: &NodeInfo,
) -> bool {
    if node.labels.is_empty() {
        return false;
    }
    let before = ipa.len();
    let pod = cy.pod;
    for wt in &pod.preferred_affinity {
        if cy.incoming_term_matches(&wt.term, p) {
            record_ipa(ipa, node, wt.term.topology_key, i64::from(wt.weight));
        }
    }
    for wt in &pod.preferred_anti_affinity {
        if cy.incoming_term_matches(&wt.term, p) {
            record_ipa(ipa, node, wt.term.topology_key, -i64::from(wt.weight));
        }
    }
    ipa.len() > before
}

/// Existing pod `p`'s own affinity/anti-affinity terms vs the incoming pod.
fn process_existing_affinity(
    ipa: &mut Vec<((Sym, Sym), i64)>,
    cy: &Cycle<'_>,
    p: &PodInfo,
    node: &NodeInfo,
) -> bool {
    if node.labels.is_empty() {
        return false;
    }
    let before = ipa.len();
    if cy.hard_pod_affinity_weight > 0 {
        for t in &p.required_affinity {
            if cy.existing_term_matches(t) {
                record_ipa(
                    ipa,
                    node,
                    t.topology_key,
                    i64::from(cy.hard_pod_affinity_weight),
                );
            }
        }
    }
    for wt in &p.preferred_affinity {
        if cy.existing_term_matches(&wt.term) {
            record_ipa(ipa, node, wt.term.topology_key, i64::from(wt.weight));
        }
    }
    for wt in &p.preferred_anti_affinity {
        if cy.existing_term_matches(&wt.term) {
            record_ipa(ipa, node, wt.term.topology_key, -i64::from(wt.weight));
        }
    }
    ipa.len() > before
}

/// `InterPodAffinity` Score of one node: saturating sum of the coalesced
/// `(topologyKey, value)` weights whose pair is one of the node's labels.
///
/// Probes from the smaller side: each node label binary-searched in `ipa`
/// when `ipa` is longer (hostname-keyed terms make it `O(#nodes)`, which
/// made Score `O(feasible x nodes)`), else each `ipa` pair binary-searched
/// in the labels. Label keys are unique and `ipa` is sorted by
/// `(key, value)` with unique pairs, so both sides visit exactly the same
/// matching entries in ascending key order and the saturating sum is
/// bit-identical.
#[inline]
pub(crate) fn ipa_score(ipa: &[((Sym, Sym), i64)], labels: &Labels) -> i64 {
    let pairs = labels.pairs();
    if ipa.len() > pairs.len() {
        pairs
            .iter()
            .filter_map(|&kv| {
                #[cfg(test)]
                crate::work::bump(crate::work::IPA_SCORE_PROBES);
                lookup(ipa, kv)
            })
            .fold(0i64, i64::saturating_add)
    } else {
        ipa.iter()
            .filter(|&&((k, v), _)| {
                #[cfg(test)]
                crate::work::bump(crate::work::IPA_SCORE_PROBES);
                labels.get(k) == Some(v)
            })
            .map(|e| e.1)
            .fold(0i64, i64::saturating_add)
    }
}

/// `TaintToleration` Score: untolerated `PreferNoSchedule` taints.
#[inline]
fn taint_score(pod: &PodInfo, node: &NodeInfo) -> i64 {
    let mut n = 0i64;
    for t in &node.taints {
        if t.effect != Sym::PREFER_NO_SCHEDULE {
            continue;
        }
        let tolerated = pod.tolerations.iter().any(|tol| {
            (tol.effect.is_empty() || tol.effect == Sym::PREFER_NO_SCHEDULE) && tol.tolerates(t)
        });
        if !tolerated {
            n += 1;
        }
    }
    n
}

/// `NodeAffinity` Score: sum of matching preferred term weights.
#[inline]
fn node_affinity_score(pod: &PodInfo, node: &NodeInfo, interner: &Interner) -> i64 {
    pod.preferred_node_affinity
        .iter()
        .filter(|(_, t)| t.matches(&node.labels, node.name, interner))
        .map(|&(w, _)| i64::from(w))
        .fold(0i64, i64::saturating_add)
}

/// Clamps an `i128` score-domain value into `i64`.
#[inline]
fn to_i64(v: i128) -> i64 {
    i64::try_from(v).unwrap_or(if v < 0 { i64::MIN } else { i64::MAX })
}

/// `leastRequestedScore` in `i128`: `(capacity - requested) * 100` cannot
/// overflow for any representable input (amounts are `<= i64::MAX`).
#[inline]
fn least_requested(requested: i128, capacity: i128) -> i64 {
    if capacity <= 0 || requested > capacity {
        return 0;
    }
    to_i64((capacity - requested) * i128::from(MAX_NODE_SCORE) / capacity)
}

/// `mostRequestedScore` in `i128`.
#[inline]
fn most_requested(requested: i128, capacity: i128) -> i64 {
    if capacity <= 0 {
        return 0;
    }
    let requested = requested.clamp(0, capacity);
    to_i64(requested * i128::from(MAX_NODE_SCORE) / capacity)
}

/// `NodeResourcesFit` Score (`LeastAllocated` / `MostAllocated`) over `cpu` +
/// `memory` (weight 1 each), using non-zero requests plus the node allocatable
/// resources (`extra`) of the pod's DRA devices.
fn fit_score(
    strategy: ResourceScoringStrategy,
    pod: &PodInfo,
    [extra_cpu, extra_mem]: [i128; 2],
    slot: &NodeSlot,
    node: &NodeInfo,
) -> i64 {
    let pod_cpu = pod.non_zero_cpu.saturating_add(extra_cpu);
    let pod_mem = pod.non_zero_mem.saturating_add(extra_mem);
    let resources = [
        (
            slot.non_zero_cpu.saturating_add(pod_cpu),
            node.allocatable.milli_cpu,
        ),
        (
            slot.non_zero_mem.saturating_add(pod_mem),
            node.allocatable.memory,
        ),
    ];
    let mut score = 0i64;
    let mut weight = 0i64;
    for (requested, allocatable) in resources {
        if allocatable == 0 {
            continue;
        }
        score += match strategy {
            ResourceScoringStrategy::LeastAllocated => least_requested(requested, allocatable),
            ResourceScoringStrategy::MostAllocated => most_requested(requested, allocatable),
        };
        weight += 1;
    }
    if weight == 0 { 0 } else { score / weight }
}

/// `NodeResourcesBalancedAllocation` Score (upstream `v1.37.3`
/// `balancedResourceScorer`, `balanced_allocation.go:204`) over `cpu` +
/// `memory` using exact (not non-zero) requests. It scores the *change* in
/// balance caused by the pod:
/// `MaxNodeScore/2 + (MaxNodeScore/2 + scoreWithPod - scoreWithoutPod) / 2`,
/// where each `score* = int64((1 - std(fractions)) * 100)` (fractions capped
/// at 1). E.g. a `+20% cpu / 0% memory` pod scores `70` on an empty node and
/// `80` on a node at `0% cpu / 80% memory`.
#[inline]
fn balanced_score(
    pod: &PodInfo,
    [extra_cpu, extra_mem]: [i128; 2],
    slot: &NodeSlot,
    node: &NodeInfo,
) -> i64 {
    let allocated = [slot.requested.milli_cpu, slot.requested.memory];
    let requested = [
        allocated[0]
            .saturating_add(pod.requests.milli_cpu)
            .saturating_add(extra_cpu),
        allocated[1]
            .saturating_add(pod.requests.memory)
            .saturating_add(extra_mem),
    ];
    let allocatable = [node.allocatable.milli_cpu, node.allocatable.memory];
    let with_pod = balanced_resource_score(requested, allocatable);
    let without_pod = balanced_resource_score(allocated, allocatable);
    // Go integer division truncates toward zero; the numerator is in
    // `0..=MaxNodeScore` because both scores are in `[50, 100]`.
    MAX_NODE_SCORE / 2 + (MAX_NODE_SCORE / 2 + with_pod - without_pod) / 2
}

/// Upstream `balancedResourceScore`: `int64((1 - std) * MaxNodeScore)` over
/// the resources with non-zero allocatable.
#[inline]
fn balanced_resource_score(requested: [i128; 2], allocatable: [i128; 2]) -> i64 {
    let mut fractions = [0.0f64; 2];
    let mut n = 0usize;
    for (&req, &alloc) in requested.iter().zip(allocatable.iter()) {
        if alloc == 0 {
            continue;
        }
        let f = (i128_to_f64(req) / i128_to_f64(alloc)).min(1.0);
        if let Some(slot) = fractions.get_mut(n) {
            *slot = f;
        }
        n += 1;
    }
    let std = if n == 2 {
        let [a, b] = fractions;
        ((a - b) / 2.0).abs()
    } else {
        0.0
    };
    trunc_f64((1.0 - std) * to_f64(MAX_NODE_SCORE))
}

/// `helper.DefaultNormalizeScore` over one score column.
pub(crate) fn default_normalize(col: &mut [[i64; NUM_SCORE_PLUGINS]], idx: usize, reverse: bool) {
    let max = col
        .iter()
        .filter_map(|r| r.get(idx).copied())
        .max()
        .unwrap_or(0)
        .max(0);
    for row in col.iter_mut() {
        let Some(s) = row.get_mut(idx) else { continue };
        if max == 0 {
            if reverse {
                *s = MAX_NODE_SCORE;
            }
            continue;
        }
        let mut v = to_i64(i128::from(MAX_NODE_SCORE) * i128::from(*s) / i128::from(max));
        if reverse {
            v = MAX_NODE_SCORE - v;
        }
        *s = v;
    }
}

/// `PodTopologySpread.NormalizeScore` (`-1` marks ignored nodes).
pub(crate) fn spread_normalize(col: &mut [[i64; NUM_SCORE_PLUGINS]], idx: usize) {
    let mut min = i64::MAX;
    let mut max = 0i64;
    for row in col.iter() {
        let Some(&s) = row.get(idx) else { continue };
        if s < 0 {
            continue;
        }
        min = min.min(s);
        max = max.max(s);
    }
    for row in col.iter_mut() {
        let Some(s) = row.get_mut(idx) else { continue };
        if *s < 0 {
            *s = 0;
        } else if max == 0 {
            *s = MAX_NODE_SCORE;
        } else {
            let num = i128::from(max) + i128::from(min) - i128::from(*s);
            *s = to_i64(i128::from(MAX_NODE_SCORE) * num / i128::from(max));
        }
    }
}

/// `InterPodAffinity.NormalizeScore` (float, truncating like Go `int64(f)`).
pub(crate) fn interpod_normalize(col: &mut [[i64; NUM_SCORE_PLUGINS]], idx: usize) {
    let mut min = i64::MAX;
    let mut max = i64::MIN;
    for row in col.iter() {
        if let Some(&s) = row.get(idx) {
            min = min.min(s);
            max = max.max(s);
        }
    }
    let diff = max.saturating_sub(min);
    for row in col.iter_mut() {
        let Some(s) = row.get_mut(idx) else { continue };
        *s = if diff > 0 {
            trunc_f64(to_f64(MAX_NODE_SCORE) * (to_f64(s.saturating_sub(min)) / to_f64(diff)))
        } else {
            0
        };
    }
}

#[inline]
#[allow(clippy::cast_precision_loss)]
fn to_f64(v: i64) -> f64 {
    v as f64
}

#[inline]
#[allow(clippy::cast_precision_loss)]
fn i128_to_f64(v: i128) -> f64 {
    v as f64
}

/// Go `int64(math.Round(x))`.
#[inline]
#[allow(clippy::cast_possible_truncation)] // saturating float->int `as` mirrors Go conversion for in-range scores
fn round_f64(x: f64) -> i64 {
    x.round() as i64
}

/// Go `int64(x)` (truncation toward zero).
#[inline]
#[allow(clippy::cast_possible_truncation)] // saturating float->int `as` mirrors Go conversion for in-range scores
fn trunc_f64(x: f64) -> i64 {
    x as i64
}

/// Clears a scratch vector and drops its allocation when it retains more
/// than `max_bytes` (`capacity * size_of::<T>()`; AGENTS.md template 4).
pub(crate) fn trim_vec<T>(v: &mut Vec<T>, max_bytes: usize) {
    v.clear();
    if v.capacity().saturating_mul(core::mem::size_of::<T>()) > max_bytes {
        *v = Vec::new();
    }
}
