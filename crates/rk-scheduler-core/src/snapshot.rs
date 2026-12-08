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

use std::sync::Arc;

use crate::error::{Error, ErrorKind, err_cold, err_drift, err_pod};
use crate::info::{HostPort, NodeInfo, PdbInfo, PodInfo, ResourceVec};
use crate::input::{NodeInput, PdbInput, PodInput};
use crate::intern::{FxHashMap, Interner, Sym};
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

#[derive(Debug, Default)]
pub(crate) struct PodSlot {
    pub(crate) info: Option<Arc<PodInfo>>,
    pub(crate) node: u32,
    assumed: bool,
}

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
    domains: FxHashMap<(Sym, Sym), u32>,
    namespaces: FxHashMap<Sym, Labels>,
    nominated: Vec<NominatedSlot>,
    nominated_index: FxHashMap<Box<str>, u32>,
    free_nominated: Vec<u32>,
    nominated_by_node: FxHashMap<Sym, Vec<u32>>,
    pdbs: FxHashMap<Arc<str>, PdbInfo>,
    pub(crate) empty_labels: Labels,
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
            domains: FxHashMap::default(),
            namespaces: FxHashMap::default(),
            nominated: Vec::new(),
            nominated_index: FxHashMap::default(),
            free_nominated: Vec::new(),
            nominated_by_node: FxHashMap::default(),
            pdbs: FxHashMap::default(),
            empty_labels: Labels::default(),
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
        self.unlink_live(slot);
        self.maybe_free_node(slot);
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
        let name = s.name;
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
        PodInfo::compile(&mut self.interner, pod).map(Arc::new)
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
        let info = self.compile_pod(pod)?;
        self.add_bound_pod(info);
        Ok(())
    }

    /// Adds or replaces a bound, pre-compiled pod on `info.node_name` (and
    /// drops any nomination of the same UID: a bound pod is no longer a
    /// nominee).
    pub fn add_bound_pod(&mut self, info: Arc<PodInfo>) {
        self.remove_nominated(&info.uid);
        if let Some(&old) = self.pod_index.get(info.key.as_ref()) {
            self.release_pod_slot(old);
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
            n.node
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
        self.release_pod_slot(slot)
    }

    /// Removes a pod (bound or assumed).
    pub fn remove_pod(&mut self, namespace: &str, name: &str) -> bool {
        self.remove_pod_key(&format!("{namespace}/{name}"))
            .is_some()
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
        if info.has_required_anti_affinity() {
            self.anti_affinity_pods.push(slot);
        }
        if info.has_affinity() {
            self.affinity_pods.push(slot);
        }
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
            n.pods.push(slot);
            n.generation = generation;
        }
        self.pod_index.insert(Arc::clone(&info.key), slot);
        if let Some(p) = self.pods.get_mut(slot as usize) {
            p.info = Some(info);
            p.node = node;
            p.assumed = assumed;
        }
    }

    fn release_pod_slot(&mut self, slot: u32) -> Option<Arc<PodInfo>> {
        let (info, node) = {
            let p = self.pods.get_mut(slot as usize)?;
            let info = p.info.take()?;
            p.assumed = false;
            (info, p.node)
        };
        self.generation += 1;
        let generation = self.generation;
        self.pod_index.remove(info.key.as_ref());
        self.free_pods.push(slot);
        remove_value(&mut self.anti_affinity_pods, slot);
        remove_value(&mut self.affinity_pods, slot);
        if let Some(n) = self.nodes.get_mut(node as usize) {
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
            remove_value(&mut n.pods, slot);
            n.generation = generation;
        }
        self.maybe_free_node(node);
        Some(info)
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
        // PERF-ALLOW(hot-loop-alloc): cold oracle/diagnostic digest path, never on the scheduling hot path.
        for p in &self.pods {
            let Some(info) = &p.info else { continue };
            let Some(node) = self.nodes.get(p.node as usize) else {
                continue;
            };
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
    for &(k, v) in labels.pairs() {
        let e = domains.entry((k, v)).or_insert(0);
        *e = e.saturating_add_signed(delta);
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
        self.topology_domains.sort();
        self.namespaces.sort();
        self.nominated.sort();
    }
}
