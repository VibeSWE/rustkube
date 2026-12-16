//! Incremental, interned [`ClusterSnapshot`] (upstream scheduler cache +
//! `NodeInfo` aggregates) with optimistic `assume_pod` / `forget_pod` and a
//! full-scan oracle ([`ClusterSnapshot::full_scan_digest`]).
//!
//! # Incremental indexes (all verified against the oracle)
//!
//! * per-node `requested` / non-zero requested / pod count / host-port
//!   multiset / pod list (`NodeResourcesFit`, `NodePorts`, spread counts);
//! * cluster-wide lists of pods with required anti-affinity
//!   (`InterPodAffinity` existing-anti-affinity PreFilter in
//!   `O(#anti-affinity pods)`) and pods with any (anti-)affinity
//!   (`InterPodAffinity` PreScore);
//! * topology domain node counts per `(labelKey, labelValue)`;
//! * a dense `live` node list (round-robin evaluation order);
//! * pods nominated onto nodes (`status.nominatedNodeName`) tracked **by UID**
//!   with a per-node index (two-pass nominated Filter).
//!
//! Pods bound to a node whose `Node` object is unknown keep a *phantom* node
//! slot (upstream "ghost" `NodeInfo`) until the pods leave, so pod/node event
//! ordering never loses accounting.

use std::sync::{Arc, Weak};

use crate::error::{Error, ErrorKind, err_cold, err_drift, err_pod};
use crate::info::{HostPort, NodeInfo, PdbInfo, PodInfo, ResourceVec};
use crate::input::{NodeInput, PdbInput, PodInput};
use crate::intern::{FxHashMap, Interner, SHRINK_MIN_CAP, Sym, SymMarks, shrink_map, shrink_vec};
use crate::selector::Labels;

/// Dense node slot handle.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NodeId(pub(crate) u32);

const _: () = assert!(core::mem::size_of::<NodeId>() == 4);

impl NodeId {
    /// Raw slot index.
    #[inline]
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0
    }

    /// Handle for a raw slot index (as passed to
    /// [`crate::NodeExtension::prepare_score`]).
    #[inline]
    #[must_use]
    pub const fn from_index(index: u32) -> Self {
        Self(index)
    }
}

const NOT_LIVE: u32 = u32::MAX;

#[derive(Debug, Default)]
pub(crate) struct NodeSlot {
    pub(crate) name: Sym,
    pub(crate) info: Option<NodeInfo>,
    pub(crate) pods: Vec<u32>,
    pub(crate) requested: ResourceVec,
    pub(crate) non_zero_cpu: i128,
    pub(crate) non_zero_mem: i128,
    pub(crate) ports: Vec<(HostPort, u32)>,
    pub(crate) generation: u64,
    live_pos: u32,
    in_use: bool,
}

#[derive(Debug)]
pub(crate) struct PodSlot {
    pub(crate) info: Option<Arc<PodInfo>>,
    pub(crate) node: u32,
    node_pos: u32,
    anti_pos: u32,
    aff_pos: u32,
    ns_pos: u32,
    assumed: bool,
}

impl Default for PodSlot {
    fn default() -> Self {
        Self {
            info: None,
            node: 0,
            node_pos: NOT_LIVE,
            anti_pos: NOT_LIVE,
            aff_pos: NOT_LIVE,
            ns_pos: NOT_LIVE,
            assumed: false,
        }
    }
}

const _: () = assert!(core::mem::size_of::<PodSlot>() <= 64);

/// A pending pod nominated onto `node` (by preemption).
#[derive(Debug, Default)]
struct NominatedSlot {
    info: Option<Arc<PodInfo>>,
    node: Sym,
}

/// Pre-reserved per-node pod-list capacity cap (pods beyond `allowedPods`
/// never fit, so assume/forget on a node never grows its pod list).
const NODE_POD_RESERVE_CAP: usize = 1024;
/// Pre-reserved distinct host-port entries per node.
const NODE_PORT_RESERVE: usize = 16;
/// Minimum interner symbol/slot count before automatic GC triggers.
const INTERNER_GC_MIN_LEN: usize = 1024;
/// Minimum removals between automatic interner GC checks.
const INTERNER_GC_MIN_REMOVALS: usize = 256;
/// Maximum removals between automatic interner GC checks.
const INTERNER_GC_MAX_REMOVALS: usize = 4096;

/// Incremental cluster state consumed by [`crate::GenericScheduler`].
#[derive(Debug)]
pub struct ClusterSnapshot {
    pub(crate) interner: Interner,
    pub(crate) nodes: Vec<NodeSlot>,
    node_index: FxHashMap<Sym, u32>,
    free_nodes: Vec<u32>,
    pub(crate) live: Vec<u32>,
    pub(crate) pods: Vec<PodSlot>,
    pod_index: FxHashMap<Arc<str>, u32>,
    free_pods: Vec<u32>,
    pub(crate) anti_affinity_pods: Vec<u32>,
    pub(crate) affinity_pods: Vec<u32>,
    pub(crate) pods_by_ns: FxHashMap<Sym, Vec<u32>>,
    domains: FxHashMap<(Sym, Sym), u32>,
    namespaces: FxHashMap<Sym, Labels>,
    nominated: Vec<NominatedSlot>,
    nominated_index: FxHashMap<Box<str>, u32>,
    free_nominated: Vec<u32>,
    nominated_by_node: FxHashMap<Sym, Vec<u32>>,
    pdbs: FxHashMap<Arc<str>, PdbInfo>,
    pub(crate) empty_labels: Labels,
    /// Weak handles to `PodInfo`s returned by [`Self::compile_pod`] so
    /// mark-and-sweep GC keeps symbols referenced by external caches (e.g.
    /// `rk-scheduler`'s pending-pod compile cache) alive until dropped.
    external_pods: Vec<Weak<PodInfo>>,
    removals_since_gc: u32,
    last_gc_live: usize,
    generation: u64,
}

impl Default for ClusterSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterSnapshot {
    /// Empty snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self {
            interner: Interner::new(),
            nodes: Vec::new(),
            node_index: FxHashMap::default(),
            free_nodes: Vec::new(),
            live: Vec::new(),
            pods: Vec::new(),
            pod_index: FxHashMap::default(),
            free_pods: Vec::new(),
            anti_affinity_pods: Vec::new(),
            affinity_pods: Vec::new(),
            pods_by_ns: FxHashMap::default(),
            domains: FxHashMap::default(),
            namespaces: FxHashMap::default(),
            nominated: Vec::new(),
            nominated_index: FxHashMap::default(),
            free_nominated: Vec::new(),
            nominated_by_node: FxHashMap::default(),
            pdbs: FxHashMap::default(),
            empty_labels: Labels::default(),
            external_pods: Vec::new(),
            removals_since_gc: 0,
            last_gc_live: 0,
            generation: 0,
        }
    }

    /// Pre-reserves capacity for `nodes` nodes and `pods` pods.
    pub fn reserve(&mut self, nodes: usize, pods: usize) {
        self.nodes.reserve(nodes);
        self.live.reserve(nodes);
        self.node_index.reserve(nodes);
        self.pods.reserve(pods);
        self.free_pods.reserve(pods);
        self.pod_index.reserve(pods);
        self.anti_affinity_pods.reserve(pods);
        self.affinity_pods.reserve(pods);
    }

    /// Shared interner.
    #[inline]
    #[must_use]
    pub fn interner(&self) -> &Interner {
        &self.interner
    }

    /// Monotonic mutation counter.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of schedulable (`Node`-backed) nodes.
    #[inline]
    #[must_use]
    pub fn num_nodes(&self) -> usize {
        self.live.len()
    }

    /// Number of pods (bound + assumed).
    #[inline]
    #[must_use]
    pub fn num_pods(&self) -> usize {
        self.pod_index.len()
    }

    // ---------------------------------------------------------------------
    // Namespaces
    // ---------------------------------------------------------------------

    /// Adds or replaces a namespace's labels (for `namespaceSelector`).
    pub fn upsert_namespace(&mut self, name: &str, labels: &[(String, String)]) {
        let ns = self.interner.intern(name);
        let labels = Labels::compile(&mut self.interner, labels);
        self.namespaces.insert(ns, labels);
        self.generation += 1;
    }

    /// Removes a namespace.
    pub fn remove_namespace(&mut self, name: &str) -> bool {
        let Some(ns) = self.interner.get(name) else {
            return false;
        };
        let removed = self.namespaces.remove(&ns).is_some();
        if removed {
            self.generation += 1;
            shrink_map(&mut self.namespaces);
            self.on_removal(None);
        }
        removed
    }

    /// Labels of namespace `ns`, if known.
    #[inline]
    #[must_use]
    pub fn namespace_labels(&self, ns: Sym) -> Option<&Labels> {
        #[cfg(test)]
        crate::work::bump(crate::work::NS_LABEL_LOOKUPS);
        self.namespaces.get(&ns)
    }

    /// Pod slots belonging to namespace `ns` (bound + assumed; may include
    /// pods on phantom nodes, which callers filter via `nodes[slot.node].info`).
    #[inline]
    pub(crate) fn pods_in_namespace(&self, ns: Sym) -> &[u32] {
        self.pods_by_ns.get(&ns).map_or(&[], Vec::as_slice)
    }

    // ---------------------------------------------------------------------
    // PodDisruptionBudgets (policy/v1, used by DefaultPreemption)
    // ---------------------------------------------------------------------

    /// Adds or replaces a `PodDisruptionBudget`.
    pub fn upsert_pdb(&mut self, pdb: &PdbInput) {
        let info = PdbInfo::compile(&mut self.interner, pdb);
        self.pdbs.insert(Arc::clone(&info.key), info);
        self.generation += 1;
    }

    /// Removes a `PodDisruptionBudget` by `namespace/name` key.
    pub fn remove_pdb_key(&mut self, key: &str) -> bool {
        let removed = self.pdbs.remove(key).is_some();
        if removed {
            self.generation += 1;
            shrink_map(&mut self.pdbs);
            self.on_removal(None);
        }
        removed
    }

    /// Removes a `PodDisruptionBudget`.
    pub fn remove_pdb(&mut self, namespace: &str, name: &str) -> bool {
        self.remove_pdb_key(&format!("{namespace}/{name}"))
    }

    /// Number of tracked `PodDisruptionBudget`s.
    #[inline]
    #[must_use]
    pub fn num_pdbs(&self) -> usize {
        self.pdbs.len()
    }

    /// Iterates all compiled `PodDisruptionBudget`s.
    pub fn pdbs(&self) -> impl Iterator<Item = &PdbInfo> + '_ {
        self.pdbs.values()
    }

    // ---------------------------------------------------------------------
    // Nodes
    // ---------------------------------------------------------------------

    /// Node handle by name (live or phantom).
    #[must_use]
    pub fn node_id(&self, name: &str) -> Option<NodeId> {
        let sym = self.interner.get(name)?;
        self.node_index.get(&sym).map(|&i| NodeId(i))
    }

    /// Node name.
    #[must_use]
    pub fn node_name(&self, id: NodeId) -> Option<&str> {
        self.nodes
            .get(id.0 as usize)
            .filter(|s| s.in_use)
            .map(|s| self.interner.resolve(s.name))
    }

    /// Compiled node object (`None` for phantom / unknown slots).
    #[must_use]
    pub fn node_info(&self, id: NodeId) -> Option<&NodeInfo> {
        self.nodes.get(id.0 as usize).and_then(|s| s.info.as_ref())
    }

    /// `(requested, pod count)` aggregates of a node.
    #[must_use]
    pub fn node_requested(&self, id: NodeId) -> Option<(&ResourceVec, usize)> {
        self.nodes
            .get(id.0 as usize)
            .filter(|s| s.in_use)
            .map(|s| (&s.requested, s.pods.len()))
    }

    /// Per-node generation (bumped on every change to the node or its pods).
    #[must_use]
    pub fn node_generation(&self, id: NodeId) -> Option<u64> {
        self.nodes.get(id.0 as usize).map(|s| s.generation)
    }

    /// Live node handles in evaluation order.
    pub fn live_nodes(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.live.iter().map(|&i| NodeId(i))
    }

    /// Adds or replaces a node. Negative capacities are rejected
    /// ([`ErrorKind::InvalidInput`]) and leave the snapshot unchanged.
    ///
    /// The slot's pod list, host-port multiset and scalar `requested` keys are
    /// pre-sized from the node's allocatable so optimistic assume / forget of
    /// pods that fit never allocates.
    pub fn upsert_node(&mut self, node: &NodeInput) -> Result<NodeId, Error> {
        let info = NodeInfo::compile(&mut self.interner, node)?;
        self.generation += 1;
        let generation = self.generation;
        let slot = self.ensure_node_slot(info.name);
        let old = self
            .nodes
            .get_mut(slot as usize)
            .and_then(|s| s.info.take());
        if let Some(old) = &old {
            adjust_domains(&mut self.domains, &old.labels, -1);
            shrink_map(&mut self.domains);
        }
        adjust_domains(&mut self.domains, &info.labels, 1);
        let live_len = u32::try_from(self.live.len()).unwrap_or(NOT_LIVE);
        let mut push_live = false;
        if let Some(s) = self.nodes.get_mut(slot as usize) {
            s.requested.ensure_scalar_keys(&info.allocatable);
            let want_pods = usize::try_from(info.allowed_pods.max(0))
                .unwrap_or(usize::MAX)
                .min(NODE_POD_RESERVE_CAP);
            s.pods.reserve(want_pods.saturating_sub(s.pods.len()));
            s.ports
                .reserve(NODE_PORT_RESERVE.saturating_sub(s.ports.len()));
            s.info = Some(info);
            s.generation = generation;
            if s.live_pos == NOT_LIVE {
                s.live_pos = live_len;
                push_live = true;
            }
        }
        if push_live {
            self.live.push(slot);
        }
        Ok(NodeId(slot))
    }

    /// Removes a node object. Pods still bound to it keep a phantom slot.
    pub fn remove_node(&mut self, name: &str) -> bool {
        let Some(sym) = self.interner.get(name) else {
            return false;
        };
        let Some(&slot) = self.node_index.get(&sym) else {
            return false;
        };
        let Some(old) = self
            .nodes
            .get_mut(slot as usize)
            .and_then(|s| s.info.take())
        else {
            return false;
        };
        self.generation += 1;
        adjust_domains(&mut self.domains, &old.labels, -1);
        shrink_map(&mut self.domains);
        self.unlink_live(slot);
        self.maybe_free_node(slot);
        shrink_map(&mut self.node_index);
        self.on_removal(None);
        true
    }

    fn unlink_live(&mut self, slot: u32) {
        let Some(pos) = self.nodes.get(slot as usize).map(|s| s.live_pos) else {
            return;
        };
        if pos == NOT_LIVE {
            return;
        }
        let pos_usize = pos as usize;
        if pos_usize < self.live.len() {
            self.live.swap_remove(pos_usize);
            if let Some(&moved) = self.live.get(pos_usize) {
                if let Some(m) = self.nodes.get_mut(moved as usize) {
                    m.live_pos = pos;
                }
            }
        }
        if let Some(s) = self.nodes.get_mut(slot as usize) {
            s.live_pos = NOT_LIVE;
        }
    }

    fn ensure_node_slot(&mut self, name: Sym) -> u32 {
        if let Some(&slot) = self.node_index.get(&name) {
            return slot;
        }
        let slot = if let Some(slot) = self.free_nodes.pop() {
            slot
        } else {
            self.nodes.push(NodeSlot::default());
            u32::try_from(self.nodes.len().saturating_sub(1)).unwrap_or(u32::MAX)
        };
        if let Some(s) = self.nodes.get_mut(slot as usize) {
            s.name = name;
            s.info = None;
            s.pods.clear();
            s.requested.milli_cpu = 0;
            s.requested.memory = 0;
            s.requested.ephemeral_storage = 0;
            s.requested.scalars.clear();
            s.non_zero_cpu = 0;
            s.non_zero_mem = 0;
            s.ports.clear();
            s.live_pos = NOT_LIVE;
            s.in_use = true;
        }
        self.node_index.insert(name, slot);
        slot
    }

    fn maybe_free_node(&mut self, slot: u32) {
        let Some(s) = self.nodes.get_mut(slot as usize) else {
            return;
        };
        if s.info.is_some() || !s.pods.is_empty() || !s.in_use {
            return;
        }
        s.in_use = false;
        s.pods = Vec::new();
        s.ports = Vec::new();
        s.requested.scalars = Vec::new();
        let name = core::mem::replace(&mut s.name, Sym::EMPTY);
        self.node_index.remove(&name);
        self.free_nodes.push(slot);
    }

    // ---------------------------------------------------------------------
    // Pods
    // ---------------------------------------------------------------------

    /// Compiles a pod against this snapshot's interner (cold path; do this
    /// once per pod, outside the scheduling cycle). Negative resource amounts
    /// are rejected ([`ErrorKind::InvalidInput`]).
    pub fn compile_pod(&mut self, pod: &PodInput) -> Result<Arc<PodInfo>, Error> {
        let info = Arc::new(PodInfo::compile(&mut self.interner, pod)?);
        self.track_external_pod(&info);
        Ok(info)
    }

    fn track_external_pod(&mut self, info: &Arc<PodInfo>) {
        if self.external_pods.len() >= SHRINK_MIN_CAP
            && self.external_pods.len() == self.external_pods.capacity()
        {
            self.external_pods.retain(|w| w.strong_count() > 0);
            shrink_vec(&mut self.external_pods);
        }
        self.external_pods.push(Arc::downgrade(info));
    }

    /// Adds or replaces a **bound** pod (`spec.nodeName` set) from the
    /// informer. Confirms (replaces) a matching assumed pod.
    pub fn upsert_pod(&mut self, pod: &PodInput) -> Result<(), Error> {
        if pod.node_name.is_empty() {
            return Err(err_cold(
                ErrorKind::InvalidInput,
                "upsert_pod requires a bound pod (spec.nodeName)",
            ));
        }
        let info = Arc::new(PodInfo::compile(&mut self.interner, pod)?);
        self.add_bound_pod(info);
        Ok(())
    }

    /// Adds or replaces a bound, pre-compiled pod on `info.node_name` (and
    /// drops any nomination of the same UID: a bound pod is no longer a
    /// nominee). Ignores unbound pods (`info.node_name.is_empty()`) rather than
    /// creating a phantom `""` node slot.
    pub fn add_bound_pod(&mut self, info: Arc<PodInfo>) {
        self.remove_nominated(&info.uid);
        if let Some(&old) = self.pod_index.get(info.key.as_ref()) {
            self.release_pod_slot(old);
        }
        if info.node_name.is_empty() {
            return;
        }
        let node = self.ensure_node_slot(info.node_name);
        self.insert_pod_slot(info, node, false);
    }

    // ---------------------------------------------------------------------
    // Nominated pods (status.nominatedNodeName), keyed by UID
    // ---------------------------------------------------------------------

    /// Tracks (or updates / clears) the nomination of a **pending** pod by
    /// UID: `info.nominated_node` empty removes it.
    pub fn upsert_nominated(&mut self, info: Arc<PodInfo>) {
        self.remove_nominated(&info.uid);
        if info.nominated_node.is_empty() {
            return;
        }
        self.generation += 1;
        let node = info.nominated_node;
        let slot = if let Some(slot) = self.free_nominated.pop() {
            slot
        } else {
            self.nominated.push(NominatedSlot::default());
            u32::try_from(self.nominated.len().saturating_sub(1)).unwrap_or(u32::MAX)
        };
        self.nominated_index.insert(info.uid.clone(), slot);
        self.nominated_by_node.entry(node).or_default().push(slot);
        if let Some(n) = self.nominated.get_mut(slot as usize) {
            n.info = Some(info);
            n.node = node;
        }
    }

    /// Drops the nomination of pod `uid` (deleted, bound, assumed, or
    /// nomination cleared). Returns `true` when one existed.
    pub fn remove_nominated(&mut self, uid: &str) -> bool {
        let Some(slot) = self.nominated_index.remove(uid) else {
            return false;
        };
        self.generation += 1;
        let node = self.nominated.get_mut(slot as usize).map(|n| {
            n.info = None;
            core::mem::replace(&mut n.node, Sym::EMPTY)
        });
        if let Some(node) = node {
            let empty = self.nominated_by_node.get_mut(&node).is_some_and(|v| {
                remove_value(v, slot);
                v.is_empty()
            });
            if empty {
                self.nominated_by_node.remove(&node);
            }
        }
        self.free_nominated.push(slot);
        true
    }

    /// Number of nominated pods.
    #[must_use]
    pub fn num_nominated(&self) -> usize {
        self.nominated_index.len()
    }

    /// Node name pod `uid` is nominated onto.
    #[must_use]
    pub fn nominated_node(&self, uid: &str) -> Option<&str> {
        let slot = *self.nominated_index.get(uid)?;
        let n = self.nominated.get(slot as usize)?;
        Some(self.interner.resolve(n.node))
    }

    /// Nominee slots on node `name` (`None` when there are none; the common
    /// case is a single empty-map probe).
    #[inline]
    pub(crate) fn nominated_on(&self, name: Sym) -> Option<&[u32]> {
        if self.nominated_by_node.is_empty() {
            return None;
        }
        self.nominated_by_node.get(&name).map(Vec::as_slice)
    }

    #[inline]
    pub(crate) fn nominated_info(&self, slot: u32) -> Option<&PodInfo> {
        self.nominated.get(slot as usize)?.info.as_deref()
    }

    /// Removes a pod (bound or assumed) by `namespace/name` key.
    pub fn remove_pod_key(&mut self, key: &str) -> Option<Arc<PodInfo>> {
        let slot = self.pod_index.get(key).copied()?;
        let removed = self.release_pod_slot(slot)?;
        shrink_map(&mut self.pod_index);
        self.on_removal(Some(&removed));
        Some(removed)
    }

    /// Removes a pod (bound or assumed).
    pub fn remove_pod(&mut self, namespace: &str, name: &str) -> bool {
        let key = format!("{namespace}/{name}");
        let Some(slot) = self.pod_index.get(key.as_str()).copied() else {
            return false;
        };
        let Some(removed) = self.release_pod_slot(slot) else {
            return false;
        };
        drop(removed);
        shrink_map(&mut self.pod_index);
        self.on_removal(None);
        true
    }

    /// Optimistically reserves `info` on `node` while the async bind runs.
    pub fn assume_pod(&mut self, info: Arc<PodInfo>, node: NodeId) -> Result<(), Error> {
        let live = self
            .nodes
            .get(node.0 as usize)
            .is_some_and(|s| s.in_use && s.info.is_some());
        if !live {
            return Err(err_cold(
                ErrorKind::NodeNotFound,
                "assume_pod: unknown node",
            ));
        }
        if self.pod_index.contains_key(info.key.as_ref()) {
            return Err(err_pod(ErrorKind::PodExists, "assume_pod", &info.key));
        }
        // Upstream `DeleteNominatedPodIfExists(assumedPod)`.
        if !self.nominated_index.is_empty() {
            self.remove_nominated(&info.uid);
        }
        self.insert_pod_slot(info, node.0, true);
        Ok(())
    }

    /// Like [`Self::assume_pod`], but verifies that `node`'s current slot
    /// generation still matches `expected_generation` (obtained via
    /// [`Self::node_generation`]), preventing a stale [`NodeId`] handle from
    /// silently binding to a recycled slot.
    pub fn assume_pod_for_generation(
        &mut self,
        info: Arc<PodInfo>,
        node: NodeId,
        expected_generation: u64,
    ) -> Result<(), Error> {
        if self.node_generation(node) != Some(expected_generation) {
            return Err(err_cold(
                ErrorKind::NodeNotFound,
                "assume_pod_for_generation: stale or unknown node handle",
            ));
        }
        self.assume_pod(info, node)
    }

    /// Rolls back an assumed pod (bind failure). Confirmed pods are refused.
    pub fn forget_pod(&mut self, key: &str) -> Result<Arc<PodInfo>, Error> {
        let Some(&slot) = self.pod_index.get(key) else {
            return Err(err_pod(ErrorKind::PodNotFound, "forget_pod", key));
        };
        if !self.pods.get(slot as usize).is_some_and(|p| p.assumed) {
            return Err(err_pod(ErrorKind::NotAssumed, "forget_pod", key));
        }
        self.release_pod_slot(slot)
            .ok_or_else(|| err_pod(ErrorKind::PodNotFound, "forget_pod", key))
    }

    /// Rolls back the assumed pod `key` only if it is still the incarnation
    /// `uid` (a late bind failure for a deleted-and-recreated pod must never
    /// release the replacement's reservation).
    pub fn forget_assumed(&mut self, key: &str, uid: &str) -> Result<Arc<PodInfo>, Error> {
        let same = self.pod_info(key).is_some_and(|i| &*i.uid == uid);
        if !same {
            return Err(err_pod(ErrorKind::PodNotFound, "forget_assumed", key));
        }
        self.forget_pod(key)
    }

    /// `true` when `key` is assumed (bind in flight, not yet confirmed).
    #[must_use]
    pub fn is_assumed(&self, key: &str) -> bool {
        self.pod_index
            .get(key)
            .and_then(|&s| self.pods.get(s as usize))
            .is_some_and(|p| p.assumed)
    }

    /// Node currently holding pod `key`.
    #[must_use]
    pub fn pod_node(&self, key: &str) -> Option<NodeId> {
        self.pod_index
            .get(key)
            .and_then(|&s| self.pods.get(s as usize))
            .map(|p| NodeId(p.node))
    }

    /// Compiled pod by key.
    #[must_use]
    pub fn pod_info(&self, key: &str) -> Option<&Arc<PodInfo>> {
        self.pod_index
            .get(key)
            .and_then(|&s| self.pods.get(s as usize))
            .and_then(|p| p.info.as_ref())
    }

    fn insert_pod_slot(&mut self, info: Arc<PodInfo>, node: u32, assumed: bool) {
        self.generation += 1;
        let generation = self.generation;
        let slot = if let Some(slot) = self.free_pods.pop() {
            slot
        } else {
            self.pods.push(PodSlot::default());
            u32::try_from(self.pods.len().saturating_sub(1)).unwrap_or(u32::MAX)
        };
        let anti_pos = if info.has_required_anti_affinity() {
            let pos = u32::try_from(self.anti_affinity_pods.len()).unwrap_or(NOT_LIVE);
            self.anti_affinity_pods.push(slot);
            pos
        } else {
            NOT_LIVE
        };
        let aff_pos = if info.has_affinity() {
            let pos = u32::try_from(self.affinity_pods.len()).unwrap_or(NOT_LIVE);
            self.affinity_pods.push(slot);
            pos
        } else {
            NOT_LIVE
        };
        let ns_vec = self.pods_by_ns.entry(info.namespace).or_default();
        let ns_pos = u32::try_from(ns_vec.len()).unwrap_or(NOT_LIVE);
        ns_vec.push(slot);
        let mut node_pos = NOT_LIVE;
        if let Some(n) = self.nodes.get_mut(node as usize) {
            n.requested.accumulate(&info.requests, 1);
            n.non_zero_cpu = n.non_zero_cpu.saturating_add(info.non_zero_cpu);
            n.non_zero_mem = n.non_zero_mem.saturating_add(info.non_zero_mem);
            for &hp in &info.host_ports {
                if let Some(e) = n.ports.iter_mut().find(|(p, _)| *p == hp) {
                    e.1 += 1;
                } else {
                    n.ports.push((hp, 1));
                }
            }
            node_pos = u32::try_from(n.pods.len()).unwrap_or(NOT_LIVE);
            n.pods.push(slot);
            n.generation = generation;
        }
        self.pod_index.insert(Arc::clone(&info.key), slot);
        if let Some(p) = self.pods.get_mut(slot as usize) {
            p.info = Some(info);
            p.node = node;
            p.node_pos = node_pos;
            p.anti_pos = anti_pos;
            p.aff_pos = aff_pos;
            p.ns_pos = ns_pos;
            p.assumed = assumed;
        }
    }

    fn release_pod_slot(&mut self, slot: u32) -> Option<Arc<PodInfo>> {
        let (info, node, node_pos, anti_pos, aff_pos, ns_pos) = {
            let p = self.pods.get_mut(slot as usize)?;
            let info = p.info.take()?;
            p.assumed = false;
            let node = p.node;
            let node_pos = core::mem::replace(&mut p.node_pos, NOT_LIVE);
            let anti_pos = core::mem::replace(&mut p.anti_pos, NOT_LIVE);
            let aff_pos = core::mem::replace(&mut p.aff_pos, NOT_LIVE);
            let ns_pos = core::mem::replace(&mut p.ns_pos, NOT_LIVE);
            (info, node, node_pos, anti_pos, aff_pos, ns_pos)
        };
        self.generation += 1;
        let generation = self.generation;
        self.pod_index.remove(info.key.as_ref());
        self.free_pods.push(slot);
        if info.has_required_anti_affinity() && anti_pos != NOT_LIVE {
            let pos = anti_pos as usize;
            if pos < self.anti_affinity_pods.len() {
                self.anti_affinity_pods.swap_remove(pos);
                if let Some(&moved) = self.anti_affinity_pods.get(pos) {
                    if let Some(m) = self.pods.get_mut(moved as usize) {
                        m.anti_pos = anti_pos;
                    }
                }
            }
        }
        if info.has_affinity() && aff_pos != NOT_LIVE {
            let pos = aff_pos as usize;
            if pos < self.affinity_pods.len() {
                self.affinity_pods.swap_remove(pos);
                if let Some(&moved) = self.affinity_pods.get(pos) {
                    if let Some(m) = self.pods.get_mut(moved as usize) {
                        m.aff_pos = aff_pos;
                    }
                }
            }
        }
        // Keep empty `Vec` buckets warm across steady-state assume/forget so
        // `insert_pod_slot` never allocates; `compact_interner_keeping` prunes
        // empty buckets on cold GC paths.
        if ns_pos != NOT_LIVE {
            let pos = ns_pos as usize;
            let moved = self.pods_by_ns.get_mut(&info.namespace).and_then(|v| {
                if pos < v.len() {
                    v.swap_remove(pos);
                    v.get(pos).copied()
                } else {
                    None
                }
            });
            if let Some(moved) = moved {
                if let Some(m) = self.pods.get_mut(moved as usize) {
                    m.ns_pos = ns_pos;
                }
            }
        }
        let moved_node_pod = if let Some(n) = self.nodes.get_mut(node as usize) {
            n.requested.accumulate(&info.requests, -1);
            n.non_zero_cpu = n.non_zero_cpu.saturating_sub(info.non_zero_cpu);
            n.non_zero_mem = n.non_zero_mem.saturating_sub(info.non_zero_mem);
            for &hp in &info.host_ports {
                if let Some(i) = n.ports.iter().position(|(p, _)| *p == hp) {
                    let drop_entry = n.ports.get_mut(i).is_some_and(|e| {
                        e.1 = e.1.saturating_sub(1);
                        e.1 == 0
                    });
                    if drop_entry {
                        n.ports.swap_remove(i);
                    }
                }
            }
            let moved = if node_pos != NOT_LIVE {
                let pos = node_pos as usize;
                if pos < n.pods.len() {
                    n.pods.swap_remove(pos);
                    n.pods.get(pos).copied()
                } else {
                    None
                }
            } else {
                None
            };
            n.generation = generation;
            moved
        } else {
            None
        };
        if let Some(moved) = moved_node_pod {
            if let Some(m) = self.pods.get_mut(moved as usize) {
                m.node_pos = node_pos;
            }
        }
        self.maybe_free_node(node);
        Some(info)
    }

    // ---------------------------------------------------------------------
    // Interner GC and scale-down maintenance (cold path, never in schedule_pod)
    // ---------------------------------------------------------------------

    /// Estimates the number of symbols currently referenced by live snapshot
    /// objects so automatic GC avoids futile scans on large steady clusters.
    fn live_symbol_estimate(&self) -> usize {
        12usize
            .saturating_add(self.node_index.len().saturating_mul(16))
            .saturating_add(self.pod_index.len().saturating_mul(8))
            .saturating_add(self.nominated_index.len().saturating_mul(8))
            .saturating_add(self.namespaces.len().saturating_mul(8))
            .saturating_add(self.pdbs.len().saturating_mul(8))
            .saturating_add(self.domains.len().saturating_mul(2))
    }

    fn should_compact_interner(&self) -> bool {
        let len = self.interner.len();
        let slots = self.interner.slot_count();
        (len > INTERNER_GC_MIN_LEN && len > self.live_symbol_estimate().saturating_mul(2))
            || (slots > INTERNER_GC_MIN_LEN && slots > len.saturating_mul(4))
    }

    fn on_removal(&mut self, keep_pod: Option<&PodInfo>) {
        self.removals_since_gc = self.removals_since_gc.saturating_add(1);
        let interval = u32::try_from(
            (self.last_gc_live / 4).clamp(INTERNER_GC_MIN_REMOVALS, INTERNER_GC_MAX_REMOVALS),
        )
        .unwrap_or(u32::MAX);
        if self.removals_since_gc >= interval && self.should_compact_interner() {
            self.compact_interner_keeping(keep_pod);
        }
    }

    /// Runs [`Self::compact_interner`] when the interner appears bloated
    /// relative to live cluster state (`len > 1024 && len > live_estimate * 2`
    /// or fragmented slot table). Returns `true` if compaction ran.
    pub fn maybe_compact_interner(&mut self) -> bool {
        if self.should_compact_interner() {
            self.compact_interner();
            true
        } else {
            false
        }
    }

    /// Reclaims unreferenced symbols from the snapshot's [`Interner`] via
    /// mark-and-sweep (preserving all live [`Sym`] values and any symbols
    /// referenced by live external `Arc<PodInfo>` handles returned from
    /// [`Self::compile_pod`]) and shrinks oversized snapshot tables.
    ///
    /// Returns the number of reclaimed symbols.
    pub fn compact_interner(&mut self) -> usize {
        self.compact_interner_keeping(None)
    }

    fn compact_interner_keeping(&mut self, keep_pod: Option<&PodInfo>) -> usize {
        for s in &mut self.nodes {
            if s.in_use {
                let keep_keys = s.info.as_ref().map(|i| &i.allocatable);
                s.requested.prune_unused_zero_scalars(keep_keys);
            }
        }
        let mut marks = SymMarks::new(self.interner.slot_count());
        for s in &self.nodes {
            if !s.in_use {
                continue;
            }
            marks.mark(s.name);
            if let Some(info) = &s.info {
                info.mark_syms(&mut marks);
            }
            s.requested.mark_syms(&mut marks);
            for &(hp, _) in &s.ports {
                marks.mark(hp.ip);
                marks.mark(hp.protocol);
            }
        }
        for &sym in self.node_index.keys() {
            marks.mark(sym);
        }
        for p in &self.pods {
            if let Some(info) = &p.info {
                info.mark_syms(&mut marks);
            }
        }
        self.pods_by_ns.retain(|_, v| !v.is_empty());
        for &ns in self.pods_by_ns.keys() {
            marks.mark(ns);
        }
        for &(k, v) in self.domains.keys() {
            marks.mark(k);
            marks.mark(v);
        }
        for (&ns, labels) in &self.namespaces {
            marks.mark(ns);
            labels.mark_syms(&mut marks);
        }
        for n in &self.nominated {
            if let Some(info) = &n.info {
                marks.mark(n.node);
                info.mark_syms(&mut marks);
            }
        }
        for &node in self.nominated_by_node.keys() {
            marks.mark(node);
        }
        for pdb in self.pdbs.values() {
            pdb.mark_syms(&mut marks);
        }
        if let Some(info) = keep_pod {
            info.mark_syms(&mut marks);
        }
        self.external_pods.retain(|w| {
            if let Some(info) = w.upgrade() {
                info.mark_syms(&mut marks);
                true
            } else {
                false
            }
        });
        let freed = self.interner.sweep(&marks);
        self.last_gc_live = self.interner.len();
        self.removals_since_gc = 0;
        self.shrink_oversized();
        freed
    }

    fn shrink_oversized(&mut self) {
        let mut trimmed_nodes = false;
        while self.nodes.last().is_some_and(|s| !s.in_use) {
            self.nodes.pop();
            trimmed_nodes = true;
        }
        if trimmed_nodes {
            let limit = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
            self.free_nodes.retain(|&id| id < limit);
        }
        shrink_vec(&mut self.nodes);
        shrink_vec(&mut self.free_nodes);
        shrink_vec(&mut self.live);
        shrink_map(&mut self.node_index);

        let mut trimmed_pods = false;
        while self.pods.last().is_some_and(|p| p.info.is_none()) {
            self.pods.pop();
            trimmed_pods = true;
        }
        if trimmed_pods {
            let limit = u32::try_from(self.pods.len()).unwrap_or(u32::MAX);
            self.free_pods.retain(|&id| id < limit);
        }
        shrink_vec(&mut self.pods);
        shrink_vec(&mut self.free_pods);
        shrink_map(&mut self.pod_index);
        shrink_vec(&mut self.anti_affinity_pods);
        shrink_vec(&mut self.affinity_pods);
        for v in self.pods_by_ns.values_mut() {
            shrink_vec(v);
        }
        shrink_map(&mut self.pods_by_ns);

        shrink_map(&mut self.domains);
        shrink_map(&mut self.namespaces);
        shrink_map(&mut self.pdbs);

        let mut trimmed_nom = false;
        while self.nominated.last().is_some_and(|n| n.info.is_none()) {
            self.nominated.pop();
            trimmed_nom = true;
        }
        if trimmed_nom {
            let limit = u32::try_from(self.nominated.len()).unwrap_or(u32::MAX);
            self.free_nominated.retain(|&id| id < limit);
        }
        shrink_vec(&mut self.nominated);
        shrink_vec(&mut self.free_nominated);
        shrink_map(&mut self.nominated_index);
        shrink_map(&mut self.nominated_by_node);
        shrink_vec(&mut self.external_pods);
    }

    // ---------------------------------------------------------------------
    // Oracle
    // ---------------------------------------------------------------------

    /// Digest of the incrementally maintained index state.
    #[must_use]
    pub fn digest(&self) -> IndexDigest {
        let mut d = IndexDigest::default();
        // PERF-ALLOW(hot-loop-alloc): cold oracle/diagnostic digest path, never on the scheduling hot path.
        for s in self.nodes.iter().filter(|s| s.in_use) {
            let mut pods: Vec<String> = s.pods.iter().filter_map(|&p| self.pod_key(p)).collect();
            pods.sort();
            d.nodes.push(NodeDigest {
                name: self.interner.resolve(s.name).to_owned(),
                has_node: s.info.is_some(),
                requested: self.resource_digest(&s.requested),
                non_zero_cpu: s.non_zero_cpu,
                non_zero_mem: s.non_zero_mem,
                pods,
                ports: self.ports_digest(s.ports.iter().copied()),
            });
        }
        d.live_nodes = self
            .live
            .iter()
            .filter_map(|&n| self.nodes.get(n as usize))
            .map(|s| self.interner.resolve(s.name).to_owned())
            .collect();
        d.anti_affinity_pods = self
            .anti_affinity_pods
            .iter()
            .filter_map(|&p| self.pod_key(p))
            .collect();
        d.affinity_pods = self
            .affinity_pods
            .iter()
            .filter_map(|&p| self.pod_key(p))
            .collect();
        d.pods_by_ns = self
            .pods_by_ns
            .iter()
            .filter(|(_, slots)| !slots.is_empty())
            .map(|(&ns, slots)| {
                let mut keys: Vec<String> = slots.iter().filter_map(|&p| self.pod_key(p)).collect();
                keys.sort();
                (self.resolve(ns), keys)
            })
            .collect();
        d.assumed = self
            .pod_index
            .iter()
            .filter(|&(_, &s)| self.pods.get(s as usize).is_some_and(|p| p.assumed))
            .map(|(k, _)| k.to_string())
            .collect();
        d.topology_domains = self
            .domains
            .iter()
            .filter(|&(_, &c)| c > 0)
            .map(|(&(k, v), &c)| (self.resolve(k), self.resolve(v), c))
            .collect();
        d.namespaces = self.namespaces_digest();
        d.nominated = self
            .nominated_by_node
            .iter()
            .flat_map(|(&node, slots)| {
                slots.iter().filter_map(move |&s| {
                    let info = self.nominated.get(s as usize)?.info.as_ref()?;
                    Some((info.uid.to_string(), self.resolve(node)))
                })
            })
            .collect();
        d.normalize();
        d
    }

    /// From-scratch recomputation of every index by scanning all pod and node
    /// records (the oracle the incremental state must always equal).
    #[must_use]
    pub fn full_scan_digest(&self) -> IndexDigest {
        let mut d = IndexDigest::default();
        let mut by_node: std::collections::BTreeMap<Sym, NodeAgg> =
            std::collections::BTreeMap::new();
        for s in &self.nodes {
            if s.in_use && s.info.is_some() {
                by_node.entry(s.name).or_default().has_node = true;
            }
        }
        let mut by_ns: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        // PERF-ALLOW(hot-loop-alloc): cold oracle/diagnostic digest path, never on the scheduling hot path.
        for p in &self.pods {
            let Some(info) = &p.info else { continue };
            let Some(node) = self.nodes.get(p.node as usize) else {
                continue;
            };
            by_ns
                .entry(self.resolve(info.namespace))
                .or_default()
                .push(info.key.to_string());
            let agg = by_node.entry(node.name).or_default();
            agg.requested.accumulate(&info.requests, 1);
            agg.non_zero_cpu += info.non_zero_cpu;
            agg.non_zero_mem += info.non_zero_mem;
            agg.pods.push(info.key.to_string());
            agg.ports.extend(info.host_ports.iter().copied());
            if info.has_required_anti_affinity() {
                d.anti_affinity_pods.push(info.key.to_string());
            }
            if info.has_affinity() {
                d.affinity_pods.push(info.key.to_string());
            }
            if p.assumed {
                d.assumed.push(info.key.to_string());
            }
        }
        let mut domains: std::collections::BTreeMap<(String, String), u32> =
            std::collections::BTreeMap::new();
        for s in &self.nodes {
            let Some(info) = s.info.as_ref().filter(|_| s.in_use) else {
                continue;
            };
            d.live_nodes.push(self.resolve(info.name));
            for &(k, v) in info.labels.pairs() {
                *domains
                    .entry((self.resolve(k), self.resolve(v)))
                    .or_default() += 1;
            }
        }
        d.pods_by_ns = by_ns
            .into_iter()
            .map(|(ns, mut keys)| {
                keys.sort();
                (ns, keys)
            })
            .collect();
        d.topology_domains = domains.into_iter().map(|((k, v), c)| (k, v, c)).collect();
        // PERF-ALLOW(hot-loop-alloc): cold oracle/diagnostic digest path, never on the scheduling hot path.
        for (name, mut agg) in by_node {
            agg.pods.sort();
            let mut ports: Vec<(HostPort, u32)> = Vec::new();
            for hp in agg.ports {
                if let Some(e) = ports.iter_mut().find(|(p, _)| *p == hp) {
                    e.1 += 1;
                } else {
                    ports.push((hp, 1));
                }
            }
            d.nodes.push(NodeDigest {
                name: self.resolve(name),
                has_node: agg.has_node,
                requested: self.resource_digest(&agg.requested),
                non_zero_cpu: agg.non_zero_cpu,
                non_zero_mem: agg.non_zero_mem,
                pods: agg.pods,
                ports: self.ports_digest(ports.into_iter()),
            });
        }
        d.namespaces = self.namespaces_digest();
        d.nominated = self
            .nominated
            .iter()
            .filter_map(|n| {
                let info = n.info.as_ref()?;
                Some((info.uid.to_string(), self.resolve(info.nominated_node)))
            })
            .collect();
        d.normalize();
        d
    }

    /// Verifies incremental indexes against [`Self::full_scan_digest`] plus
    /// internal handle-table consistency.
    pub fn verify_indexes(&self) -> Result<(), Error> {
        let inc = self.digest();
        let full = self.full_scan_digest();
        if inc != full {
            return Err(err_drift(&inc, &full));
        }
        for (pos, &slot) in self.live.iter().enumerate() {
            let ok = self
                .nodes
                .get(slot as usize)
                .is_some_and(|s| s.in_use && s.info.is_some() && s.live_pos as usize == pos);
            if !ok {
                return Err(err_cold(ErrorKind::IndexDrift, "live list position drift"));
            }
        }
        for (sym, &slot) in &self.node_index {
            if !self
                .nodes
                .get(slot as usize)
                .is_some_and(|s| s.in_use && s.name == *sym)
            {
                return Err(err_cold(ErrorKind::IndexDrift, "node index drift"));
            }
        }
        for (uid, &slot) in &self.nominated_index {
            let ok = self
                .nominated
                .get(slot as usize)
                .and_then(|n| n.info.as_ref())
                .is_some_and(|i| i.uid == *uid);
            if !ok {
                return Err(err_cold(ErrorKind::IndexDrift, "nominated index drift"));
            }
        }
        for (key, &slot) in &self.pod_index {
            let ok = self
                .pods
                .get(slot as usize)
                .and_then(|p| p.info.as_ref())
                .is_some_and(|i| i.key == *key);
            if !ok {
                return Err(err_cold(ErrorKind::IndexDrift, "pod index drift"));
            }
        }
        for (pos, &slot) in self.anti_affinity_pods.iter().enumerate() {
            let ok = self.pods.get(slot as usize).is_some_and(|p| {
                p.anti_pos as usize == pos
                    && p.info
                        .as_ref()
                        .is_some_and(|i| i.has_required_anti_affinity())
            });
            if !ok {
                return Err(err_cold(
                    ErrorKind::IndexDrift,
                    "anti_affinity_pods position drift",
                ));
            }
        }
        for (pos, &slot) in self.affinity_pods.iter().enumerate() {
            let ok = self.pods.get(slot as usize).is_some_and(|p| {
                p.aff_pos as usize == pos && p.info.as_ref().is_some_and(|i| i.has_affinity())
            });
            if !ok {
                return Err(err_cold(
                    ErrorKind::IndexDrift,
                    "affinity_pods position drift",
                ));
            }
        }
        for (&ns, slots) in &self.pods_by_ns {
            for (pos, &slot) in slots.iter().enumerate() {
                let ok = self.pods.get(slot as usize).is_some_and(|p| {
                    p.ns_pos as usize == pos && p.info.as_ref().is_some_and(|i| i.namespace == ns)
                });
                if !ok {
                    return Err(err_cold(ErrorKind::IndexDrift, "pods_by_ns position drift"));
                }
            }
        }
        for (node_idx, s) in self.nodes.iter().enumerate() {
            if !s.in_use {
                continue;
            }
            for (pos, &slot) in s.pods.iter().enumerate() {
                let ok = self.pods.get(slot as usize).is_some_and(|p| {
                    p.info.is_some() && p.node as usize == node_idx && p.node_pos as usize == pos
                });
                if !ok {
                    return Err(err_cold(ErrorKind::IndexDrift, "node pods position drift"));
                }
            }
        }
        for p in &self.pods {
            let Some(info) = p.info.as_ref() else {
                continue;
            };
            if info.has_required_anti_affinity() != (p.anti_pos != NOT_LIVE) {
                return Err(err_cold(ErrorKind::IndexDrift, "pod anti_pos flag drift"));
            }
            if info.has_affinity() != (p.aff_pos != NOT_LIVE) {
                return Err(err_cold(ErrorKind::IndexDrift, "pod aff_pos flag drift"));
            }
            if p.node_pos == NOT_LIVE || p.ns_pos == NOT_LIVE {
                return Err(err_cold(ErrorKind::IndexDrift, "pod slot position unset"));
            }
        }
        if self.domains.values().any(|&c| c == 0) {
            return Err(err_cold(ErrorKind::IndexDrift, "zero-count domain entry"));
        }
        Ok(())
    }

    fn resolve(&self, s: Sym) -> String {
        self.interner.resolve(s).to_owned()
    }

    fn pod_key(&self, slot: u32) -> Option<String> {
        self.pods
            .get(slot as usize)
            .and_then(|p| p.info.as_ref())
            .map(|i| i.key.to_string())
    }

    fn resource_digest(&self, r: &ResourceVec) -> ResourceDigest {
        let mut scalars: Vec<(String, i128)> = r
            .scalars
            .iter()
            .filter(|&&(_, v)| v != 0)
            .map(|&(k, v)| (self.resolve(k), v))
            .collect();
        scalars.sort();
        ResourceDigest {
            milli_cpu: r.milli_cpu,
            memory: r.memory,
            ephemeral_storage: r.ephemeral_storage,
            scalars,
        }
    }

    fn ports_digest(
        &self,
        ports: impl Iterator<Item = (HostPort, u32)>,
    ) -> Vec<(String, String, i32, u32)> {
        let mut v: Vec<(String, String, i32, u32)> = ports
            .filter(|&(_, c)| c > 0)
            .map(|(p, c)| (self.resolve(p.ip), self.resolve(p.protocol), p.port, c))
            .collect();
        v.sort();
        v
    }

    fn namespaces_digest(&self) -> Vec<(String, Vec<(String, String)>)> {
        self.namespaces
            .iter()
            .map(|(&ns, labels)| {
                let pairs = labels
                    .pairs()
                    .iter()
                    .map(|&(k, v)| (self.resolve(k), self.resolve(v)))
                    .collect();
                (self.resolve(ns), pairs)
            })
            .collect()
    }
}

#[derive(Default)]
struct NodeAgg {
    has_node: bool,
    requested: ResourceVec,
    non_zero_cpu: i128,
    non_zero_mem: i128,
    pods: Vec<String>,
    ports: Vec<HostPort>,
}

fn adjust_domains(domains: &mut FxHashMap<(Sym, Sym), u32>, labels: &Labels, delta: i32) {
    if delta > 0 {
        let add = delta.unsigned_abs();
        for &(k, v) in labels.pairs() {
            let e = domains.entry((k, v)).or_insert(0);
            *e = e.saturating_add(add);
        }
    } else if delta < 0 {
        let sub = delta.unsigned_abs();
        for &(k, v) in labels.pairs() {
            if let std::collections::hash_map::Entry::Occupied(mut e) = domains.entry((k, v)) {
                let next = e.get().saturating_sub(sub);
                if next == 0 {
                    e.remove();
                } else {
                    *e.get_mut() = next;
                }
            }
        }
    }
}

fn remove_value(v: &mut Vec<u32>, value: u32) {
    if let Some(i) = v.iter().position(|&x| x == value) {
        v.swap_remove(i);
    }
}

/// Resource aggregate digest (zero scalars dropped).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceDigest {
    /// Milli-CPU.
    pub milli_cpu: i128,
    /// Memory bytes.
    pub memory: i128,
    /// Ephemeral storage bytes.
    pub ephemeral_storage: i128,
    /// Non-zero scalar resources, sorted.
    pub scalars: Vec<(String, i128)>,
}

/// Per-node digest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeDigest {
    /// Node name.
    pub name: String,
    /// `Node` object present (vs phantom).
    pub has_node: bool,
    /// Requested resources.
    pub requested: ResourceDigest,
    /// Non-zero CPU.
    pub non_zero_cpu: i128,
    /// Non-zero memory.
    pub non_zero_mem: i128,
    /// Pod keys, sorted.
    pub pods: Vec<String>,
    /// `(ip, protocol, port, refcount)`, sorted.
    pub ports: Vec<(String, String, i32, u32)>,
}

/// Name-keyed, order-insensitive digest of every snapshot index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexDigest {
    /// Node digests sorted by name.
    pub nodes: Vec<NodeDigest>,
    /// Live node names, sorted.
    pub live_nodes: Vec<String>,
    /// Assumed pod keys, sorted.
    pub assumed: Vec<String>,
    /// Pods with required anti-affinity, sorted.
    pub anti_affinity_pods: Vec<String>,
    /// Pods with any (anti-)affinity, sorted.
    pub affinity_pods: Vec<String>,
    /// Pods grouped by namespace (`(namespace, sorted pod keys)`), sorted.
    pub pods_by_ns: Vec<(String, Vec<String>)>,
    /// `(key, value, node count)`, sorted.
    pub topology_domains: Vec<(String, String, u32)>,
    /// Namespaces with labels, sorted.
    pub namespaces: Vec<(String, Vec<(String, String)>)>,
    /// `(uid, nominated node)` pairs, sorted.
    pub nominated: Vec<(String, String)>,
}

impl IndexDigest {
    fn normalize(&mut self) {
        self.nodes.sort_by(|a, b| a.name.cmp(&b.name));
        self.live_nodes.sort();
        self.assumed.sort();
        self.anti_affinity_pods.sort();
        self.affinity_pods.sort();
        self.pods_by_ns.sort();
        self.topology_domains.sort();
        self.namespaces.sort();
        self.nominated.sort();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::cycle::{GenericScheduler, ScheduleOutcome, ScheduleScratch, SchedulerConfig};
    use crate::input::{
        LabelSelectorInput, NodeSelectorTermInput, PdbInput, PodAffinityTermInput, units,
    };

    const GI: i64 = 1 << 30;
    const ZONE: &str = "topology.kubernetes.io/zone";
    const HOST: &str = "kubernetes.io/hostname";

    #[test]
    fn adjust_domains_removes_zero_count_entries_and_shrinks_on_node_deletion() {
        let mut snap = ClusterSnapshot::new();
        for i in 0..400 {
            let name = format!("node-{i:04}");
            let n = NodeInput::new(&name, 4_000, 16 * GI, 110)
                .label(HOST, &name)
                .label(ZONE, &format!("zone-{}", i % 4))
                .label("ephemeral-node-id", &format!("nid-{i}"));
            snap.upsert_node(&n).unwrap();
        }
        assert!(snap.domains.len() >= 804);
        snap.verify_indexes().unwrap();

        // Replacing labels on an existing node drops the old unique domain immediately.
        let replaced = NodeInput::new("node-0000", 4_000, 16 * GI, 110)
            .label(HOST, "node-0000")
            .label(ZONE, "zone-0")
            .label("ephemeral-node-id", "nid-replaced");
        snap.upsert_node(&replaced).unwrap();
        let old_k = snap.interner.get("ephemeral-node-id").unwrap();
        let old_v = snap.interner.get("nid-0").unwrap();
        assert!(!snap.domains.contains_key(&(old_k, old_v)));
        snap.verify_indexes().unwrap();

        // Deleting every node leaves zero entries in `domains` and shrinks capacity.
        for i in 0..400 {
            assert!(snap.remove_node(&format!("node-{i:04}")));
        }
        assert!(snap.domains.is_empty());
        assert!(
            snap.domains.capacity() <= SHRINK_MIN_CAP,
            "domains capacity should shrink after full scale-down, got {}",
            snap.domains.capacity()
        );
        snap.verify_indexes().unwrap();
    }

    fn seed_steady_cluster(snap: &mut ClusterSnapshot) {
        snap.upsert_namespace("prod", &[("env".into(), "prod".into())]);
        snap.upsert_namespace("batch", &[("env".into(), "batch".into())]);
        for i in 0..6 {
            let name = format!("steady-node-{i}");
            let mut n = NodeInput::new(&name, 32_000, 128 * GI, 110)
                .label(HOST, &name)
                .label(ZONE, &format!("zone-{}", i % 3))
                .label("tier", if i % 2 == 0 { "compute" } else { "general" })
                .label("gen", &(i + 1).to_string());
            if i == 0 {
                n = n
                    .allocatable("example.com/gpu", units(4))
                    .taint("gpu", "true", "NoSchedule");
            }
            snap.upsert_node(&n).unwrap();
        }
        for i in 0..6 {
            let mut p = PodInput::new("prod", &format!("steady-pod-{i}"))
                .label("app", "web")
                .label("instance", &format!("web-{i}"))
                .request(500, GI)
                .on_node(&format!("steady-node-{i}"));
            if i == 1 {
                p.pod_anti_affinity.required.push(PodAffinityTermInput::new(
                    HOST,
                    LabelSelectorInput::labels(&[("app", "singleton")]),
                ));
            }
            if i == 2 {
                p = p.host_port("10.0.0.1", "TCP", 8080);
            }
            snap.upsert_pod(&p).unwrap();
        }
        let pdb = PdbInput::new(
            "prod",
            "web-pdb",
            LabelSelectorInput::labels(&[("app", "web")]),
            1,
        );
        snap.upsert_pdb(&pdb);
        let nom = snap
            .compile_pod(
                &PodInput::new("prod", "nominee")
                    .label("app", "nom")
                    .request(200, GI / 2)
                    .nominated_on("steady-node-3"),
            )
            .unwrap();
        snap.upsert_nominated(nom);
    }

    #[test]
    fn interner_compaction_reclaims_churned_job_pods_and_preserves_scheduling_and_oracle() {
        let mut snap = ClusterSnapshot::new();
        let mut control = ClusterSnapshot::new();
        seed_steady_cluster(&mut snap);
        seed_steady_cluster(&mut control);

        let baseline_syms = snap.interner().len();
        let baseline_digest = snap.full_scan_digest();
        assert_eq!(snap.digest(), baseline_digest);

        // Simulate `rk-scheduler`'s `compiled` cache holding a pending `Arc<PodInfo>`
        // across 10k deleted Job pods.
        let mut pending_input = PodInput::new("prod", "cached-pending")
            .label("app", "cached-pending-app")
            .label("pending-only-key", "pending-only-val")
            .request(1_000, GI)
            .toleration("gpu", "Equal", "true", "NoSchedule");
        pending_input.required_node_affinity = Some(vec![
            NodeSelectorTermInput::expr("tier", "In", &["compute"]),
            NodeSelectorTermInput::expr("gen", "Gt", &["2"]),
        ]);
        pending_input.pod_affinity.preferred.push((
            50,
            PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "web")])),
        ));
        let cached_pending = snap.compile_pod(&pending_input).unwrap();
        let control_pending = control.compile_pod(&pending_input).unwrap();

        // Churn 10,000 Job pods with unique label values (`job-name`, `controller-uid`,
        // `pod-template-hash`).
        let mut peak_syms = 0usize;
        for i in 0..10_000usize {
            let name = format!("job-pod-{i}");
            let node = format!("steady-node-{}", i % 6);
            let p = PodInput::new("batch", &name)
                .label("job-name", &format!("nightly-job-{i}"))
                .label("controller-uid", &format!("uid-{i:08x}-deadbeef"))
                .label("pod-template-hash", &format!("hash-{i:06x}"))
                .request(100, 64 * 1024 * 1024)
                .on_node(&node);
            snap.upsert_pod(&p).unwrap();
            assert!(snap.remove_pod("batch", &name));
            peak_syms = peak_syms.max(snap.interner().len());
        }

        // Automatic GC must keep interner size bounded far below 30,000 unique labels.
        assert!(
            peak_syms < 4_000,
            "automatic interner GC should bound churned symbols, peaked at {peak_syms}"
        );

        // Explicit compaction reclaims any remaining dead symbols while keeping
        // the externally cached `Arc<PodInfo>` valid.
        snap.compact_interner();
        let after_compact_with_cached = snap.interner().len();
        assert!(
            after_compact_with_cached <= baseline_syms + 16,
            "expected near-baseline symbols with cached pending pod, got {after_compact_with_cached} vs baseline {baseline_syms}"
        );
        assert_eq!(
            snap.interner().get("pending-only-val"),
            Some(
                cached_pending
                    .labels
                    .get(snap.interner().get("pending-only-key").unwrap())
                    .unwrap()
            )
        );
        assert_eq!(snap.interner().get("nightly-job-42"), None);
        assert_eq!(snap.interner().get("uid-00001000-deadbeef"), None);

        // Oracle equivalence and identical scheduling outcome vs clean control snapshot.
        snap.verify_indexes().unwrap();
        assert_eq!(snap.digest(), baseline_digest);
        assert_eq!(snap.full_scan_digest(), control.full_scan_digest());

        let mut sched_a = GenericScheduler::new(SchedulerConfig::default());
        let mut sched_b = GenericScheduler::new(SchedulerConfig::default());
        let mut scratch_a = ScheduleScratch::default();
        let mut scratch_b = ScheduleScratch::default();
        let out_a = sched_a.schedule_pod(&snap, &cached_pending, &mut scratch_a);
        let out_b = sched_b.schedule_pod(&control, &control_pending, &mut scratch_b);
        match (out_a, out_b) {
            (ScheduleOutcome::Scheduled(a), ScheduleOutcome::Scheduled(b)) => {
                assert_eq!(snap.node_name(a.node), control.node_name(b.node));
                assert_eq!(a.score, b.score);
            }
            (a, b) => panic!("expected matching scheduled outcome, got {a:?} vs {b:?}"),
        }

        // Dropping the external `Arc<PodInfo>` allows its unique labels to be reclaimed too.
        drop(cached_pending);
        let freed_external = snap.compact_interner();
        assert!(
            freed_external >= 3,
            "expected external pod labels reclaimed, freed {freed_external}"
        );
        assert_eq!(snap.interner().get("pending-only-key"), None);
        assert_eq!(snap.interner().get("pending-only-val"), None);
        assert_eq!(snap.interner().len(), baseline_syms);
        assert!(snap.pods.capacity() <= SHRINK_MIN_CAP);
        assert!(snap.pod_index.capacity() <= SHRINK_MIN_CAP);
        snap.verify_indexes().unwrap();
    }

    #[test]
    fn pods_by_ns_scales_spread_and_interpod_to_namespace_pods_and_keeps_cross_ns_existing_affinity()
     {
        let mut snap = ClusterSnapshot::new();
        for i in 0..8 {
            let name = format!("n-{i}");
            let n = NodeInput::new(&name, 16_000, 64 * GI, 110)
                .label(HOST, &name)
                .label(ZONE, &format!("zone-{}", i % 4))
                .label("rack", &format!("rack-{}", i % 2));
            snap.upsert_node(&n).unwrap();
        }
        // Populate 500 pods in unrelated namespaces.
        for i in 0..500 {
            let ns = format!("noise-{}", i % 25);
            let p = PodInput::new(&ns, &format!("bg-{i}"))
                .label("app", "web")
                .request(50, 32 * 1024 * 1024)
                .on_node(&format!("n-{}", i % 8));
            snap.upsert_pod(&p).unwrap();
        }
        // One existing pod in an unrelated namespace with cluster-wide
        // (`namespaceSelector: {}`) preferred affinity targeting our incoming
        // pod's label: must STILL contribute to InterPodAffinity PreScore!
        let mut cross_ns = PodInput::new("cross-ns", "watcher")
            .label("role", "watcher")
            .request(50, 32 * 1024 * 1024)
            .on_node("n-7");
        let mut cross_term =
            PodAffinityTermInput::new(HOST, LabelSelectorInput::labels(&[("app", "target-web")]));
        cross_term.namespace_selector = Some(LabelSelectorInput::default());
        cross_ns.pod_affinity.preferred.push((100, cross_term));
        snap.upsert_pod(&cross_ns).unwrap();

        // Only 3 pods in the target namespace on n-0..n-2.
        for i in 0..3 {
            let p = PodInput::new("target", &format!("t-{i}"))
                .label("app", "target-web")
                .request(50, 32 * 1024 * 1024)
                .on_node(&format!("n-{i}"));
            snap.upsert_pod(&p).unwrap();
        }
        snap.verify_indexes().unwrap();

        // Incoming pod in "target" with 2 hard spread constraints, 2 soft
        // spread constraints (zone + hostname), required anti-affinity, and
        // preferred affinity all scoped to "target".
        let mut pod_in = PodInput::new("target", "incoming")
            .label("app", "target-web")
            .request(50, 32 * 1024 * 1024)
            .spread(
                1,
                ZONE,
                "DoNotSchedule",
                LabelSelectorInput::labels(&[("app", "target-web")]),
            )
            .spread(
                2,
                "rack",
                "DoNotSchedule",
                LabelSelectorInput::labels(&[("app", "target-web")]),
            )
            .spread(
                1,
                ZONE,
                "ScheduleAnyway",
                LabelSelectorInput::labels(&[("app", "target-web")]),
            )
            .spread(
                1,
                HOST,
                "ScheduleAnyway",
                LabelSelectorInput::labels(&[("app", "target-web")]),
            );
        pod_in
            .pod_anti_affinity
            .required
            .push(PodAffinityTermInput::new(
                HOST,
                LabelSelectorInput::labels(&[("app", "target-web")]),
            ));
        pod_in.pod_affinity.preferred.push((
            10,
            PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "target-web")])),
        ));
        let pod = snap.compile_pod(&pod_in).unwrap();

        let mut sched = GenericScheduler::new(SchedulerConfig::default());
        let mut scratch = ScheduleScratch::new();
        crate::work::take();
        let out = sched.schedule_pod(&snap, &pod, &mut scratch);
        let counts = crate::work::take();

        assert!(
            matches!(out, ScheduleOutcome::Scheduled(_)),
            "expected scheduled, got {out:?}"
        );
        // Must have evaluated far fewer selectors than the 500 unrelated pods!
        let sel_evals = counts[crate::work::SELECTOR_EVALS];
        assert!(
            sel_evals < 64,
            "selector evals should scale with O(P_ns=3), not O(P_cluster=504), got {sel_evals}"
        );
        // Cross-namespace existing pod on n-7 with weight 100 must give n-7
        // the maximum InterPodAffinity normalized score (100).
        let n7 = snap.node_id("n-7").unwrap();
        assert_eq!(
            scratch.plugin_score(n7, crate::ScorePlugin::InterPodAffinity),
            Some(100),
            "cross-namespace existing pod affinity must still score n-7"
        );
    }

    #[test]
    fn intrusive_o1_pod_slot_removals_preserve_all_indexes() {
        let mut snap = ClusterSnapshot::new();
        for i in 0..3 {
            snap.upsert_node(&NodeInput::new(&format!("n-{i}"), 8_000, 32 * GI, 110))
                .unwrap();
        }
        let mut keys = Vec::new();
        for i in 0..30 {
            let ns = format!("ns-{}", i % 3);
            let name = format!("p-{i}");
            let mut p = PodInput::new(&ns, &name)
                .label("app", "x")
                .request(100, GI / 8)
                .on_node(&format!("n-{}", i % 3));
            if i % 2 == 0 {
                p.pod_anti_affinity.required.push(PodAffinityTermInput::new(
                    HOST,
                    LabelSelectorInput::labels(&[("app", "other")]),
                ));
            }
            if i % 3 == 0 {
                p.pod_affinity.preferred.push((
                    10,
                    PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "x")])),
                ));
            }
            snap.upsert_pod(&p).unwrap();
            keys.push((ns, name));
            snap.verify_indexes().unwrap();
        }
        // Assume and forget a few pods interleaved with deleting first, middle,
        // and last entries across every intrusive list.
        let assumed = snap
            .compile_pod(&PodInput::new("ns-1", "assumed-a").label("app", "a"))
            .unwrap();
        let n0 = snap.node_id("n-0").unwrap();
        snap.assume_pod(Arc::clone(&assumed), n0).unwrap();
        snap.verify_indexes().unwrap();

        for idx in [0usize, 15, 29, 1, 14, 28, 7, 22, 3, 19] {
            let (ns, name) = &keys[idx];
            assert!(snap.remove_pod(ns, name));
            snap.verify_indexes().unwrap();
        }
        snap.forget_pod(&assumed.key).unwrap();
        snap.verify_indexes().unwrap();

        for (ns, name) in &keys {
            snap.remove_pod(ns, name);
            snap.verify_indexes().unwrap();
        }
        assert_eq!(snap.num_pods(), 0);
        assert!(snap.anti_affinity_pods.is_empty());
        assert!(snap.affinity_pods.is_empty());
        snap.compact_interner();
        assert!(snap.pods_by_ns.is_empty());
        snap.verify_indexes().unwrap();
    }

    #[test]
    fn add_bound_pod_ignores_empty_node_and_assume_checks_generation() {
        let mut snap = ClusterSnapshot::new();
        let n1 = snap
            .upsert_node(&NodeInput::new("node-a", 1000, 1024, 10))
            .unwrap();
        let gen1 = snap.node_generation(n1).unwrap();
        let unbound = snap
            .compile_pod(&PodInput::new("default", "unbound-p"))
            .unwrap();
        snap.add_bound_pod(Arc::clone(&unbound));
        assert!(
            snap.node_id("").is_none(),
            "must not create phantom \"\" node"
        );
        assert_eq!(snap.num_pods(), 0);

        // Remove and recycle slot with a new node; stale generation must be rejected.
        assert!(snap.remove_node("node-a"));
        let n2 = snap
            .upsert_node(&NodeInput::new("node-b", 1000, 1024, 10))
            .unwrap();
        let gen2 = snap.node_generation(n2).unwrap();
        assert_ne!(gen1, gen2);
        assert!(
            snap.assume_pod_for_generation(Arc::clone(&unbound), n1, gen1)
                .is_err()
        );
        snap.assume_pod_for_generation(unbound, n2, gen2).unwrap();
    }
}
