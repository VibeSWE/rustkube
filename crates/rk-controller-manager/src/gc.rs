//! Event-driven, cycle-safe garbage collector (upstream
//! `pkg/controller/garbagecollector/`).
//!
//! * **[`DependencyGraph`]:** incremental UID-indexed owner → dependents graph
//!   fed inline by every registered kind's shared informer (upstream
//!   `GraphBuilder.processGraphChanges`), with *virtual* nodes for owners that
//!   have not been observed yet.
//! * **Propagation policies:** `Background` (dependents of absent /
//!   UID-mismatched owners are deleted), `Foreground` (`foregroundDeletion`
//!   finalizer is removed only once every `blockOwnerDeletion: true` dependent
//!   is gone), and `Orphan` (owner references are stripped from all
//!   dependents before the `orphan` finalizer is removed).
//! * **Quorum checks:** owner existence is always confirmed with a live `GET`
//!   (UID equality), so a recreated same-name owner never adopts stale
//!   dependents.
//! * **Cycle safety:** every traversal is iterative with a `visited` set;
//!   cyclic `blockOwnerDeletion` chains (`A -> B -> A`, `A -> A`) are detected,
//!   counted in [`GcStats::cycles_detected`], and broken by unblocking the
//!   cyclic owner references exactly like upstream's
//!   `unblockOwnerReferencesStrategicMergePatch`.
//! * All metadata mutations use upstream-shaped JSON merge patches
//!   (`ownerReferences` + `uid` precondition, `finalizers` + `resourceVersion`
//!   precondition) through the fenced [`WriteSink`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use rk_api_meta::{DeleteOptions, ObjectMeta, OwnerReference, Preconditions, write_json_string};
use rk_client_api::{GetOptions, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, SharedIndexInformer};

use crate::registry::{ResourceInfo, ResourceRegistry};
use crate::resource::{ApiKind, Kube, decode_object_meta};
use crate::util::{ControllerContext, client_err, is_conflict, is_not_found};

/// `foregroundDeletion` finalizer.
pub const FINALIZER_FOREGROUND: &str = "foregroundDeletion";
/// `orphan` finalizer.
pub const FINALIZER_ORPHAN: &str = "orphan";

/// Garbage-collector work item.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum GcKey {
    /// Upstream `attemptToDelete` queue item (node UID).
    Delete(Arc<str>),
    /// Upstream `attemptToOrphan` queue item (owner UID).
    Orphan(Arc<str>),
}

/// One node of the [`DependencyGraph`].
#[derive(Clone, Debug, Default)]
pub struct GcNode {
    /// Object UID.
    pub uid: Arc<str>,
    /// `apiVersion` (from the object or from the referencing ownerRef).
    pub api_version: String,
    /// Kind.
    pub kind: String,
    /// Namespace (`""` for cluster-scoped).
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Owner references as last observed.
    pub owners: Vec<OwnerReference>,
    /// UIDs of nodes referencing this node as an owner.
    pub dependents: BTreeSet<Arc<str>>,
    /// `false` for virtual (not yet observed) owner nodes.
    pub observed: bool,
    /// `deletionTimestamp != nil`.
    pub being_deleted: bool,
    /// Being deleted with the `foregroundDeletion` finalizer.
    pub deleting_dependents: bool,
    /// Being deleted with the `orphan` finalizer.
    pub orphaning: bool,
}

fn has_finalizer(meta: &ObjectMeta, f: &str) -> bool {
    meta.finalizers.iter().any(|x| x == f)
}

fn deletion_starts_with(old: Option<&ObjectMeta>, new: &ObjectMeta, finalizer: &str) -> bool {
    if new.deletion_timestamp.is_none() || !has_finalizer(new, finalizer) {
        return false;
    }
    old.is_none_or(|o| o.deletion_timestamp.is_none() || !has_finalizer(o, finalizer))
}

fn blocks(r: &OwnerReference) -> bool {
    r.block_owner_deletion == Some(true)
}

/// Incremental owner/dependents graph keyed by UID.
#[derive(Debug, Default)]
pub struct DependencyGraph {
    nodes: HashMap<Arc<str>, GcNode>,
}

impl DependencyGraph {
    /// Empty graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of nodes (observed + virtual).
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Clones the node for `uid`.
    #[must_use]
    pub fn node(&self, uid: &str) -> Option<GcNode> {
        self.nodes.get(uid).cloned()
    }

    /// Upstream `addDependentToOwners` (v1.37 `graph_builder.go`): wires
    /// `dep` under each owner, creating (and enqueuing) virtual owners.
    ///
    /// Scope rules (upstream `operations.go` / `graph_builder.go`):
    /// * a namespaced owner that has been OBSERVED in a different namespace is
    ///   never wired (the reference is definitely invalid); the dependent is
    ///   enqueued so the collector verifies its remaining references;
    /// * a virtual owner whose (guessed) namespace differs from `dep`'s keeps
    ///   the edge but the dependent is still enqueued for verification.
    fn add_dependent_to_owners(
        &mut self,
        dep: &GcNode,
        owners: &[OwnerReference],
        out: &mut Vec<GcKey>,
    ) {
        let mut verify = false;
        for owner in owners {
            let ouid: Arc<str> = Arc::from(owner.uid.as_str());
            match self.nodes.get_mut(owner.uid.as_str()) {
                Some(o) => {
                    if o.observed && !o.namespace.is_empty() && o.namespace != dep.namespace {
                        verify = true;
                        continue;
                    }
                    if !o.observed && o.namespace != dep.namespace {
                        verify = true;
                    }
                    o.dependents.insert(Arc::clone(&dep.uid));
                }
                None => {
                    out.push(GcKey::Delete(Arc::clone(&ouid)));
                    let mut virt = GcNode {
                        uid: Arc::clone(&ouid),
                        api_version: owner.api_version.clone(),
                        kind: owner.kind.clone(),
                        namespace: dep.namespace.clone(),
                        name: owner.name.clone(),
                        ..GcNode::default()
                    };
                    virt.dependents.insert(Arc::clone(&dep.uid));
                    self.nodes.insert(ouid, virt);
                }
            }
        }
        if verify {
            out.push(GcKey::Delete(Arc::clone(&dep.uid)));
        }
    }

    fn remove_dependent_from_owners(&mut self, dep_uid: &str, owners: &[OwnerReference]) {
        for owner in owners {
            let remove_virtual = match self.nodes.get_mut(owner.uid.as_str()) {
                Some(n) => {
                    n.dependents.remove(dep_uid);
                    !n.observed && n.dependents.is_empty()
                }
                None => false,
            };
            if remove_virtual {
                self.nodes.remove(owner.uid.as_str());
            }
        }
    }

    /// Upstream add/update event processing; returns work items to enqueue.
    pub fn observe(
        &mut self,
        meta: &ObjectMeta,
        old: Option<&ObjectMeta>,
        api_version: &str,
        kind: &str,
    ) -> Vec<GcKey> {
        let mut out = Vec::new();
        if meta.uid.is_empty() {
            return out;
        }
        let uid: Arc<str> = Arc::from(meta.uid.as_str());
        let being_deleted = meta.deletion_timestamp.is_some();
        let prev = self.nodes.get(meta.uid.as_str()).cloned();
        let prev_owners = prev.as_ref().map(|p| p.owners.clone()).unwrap_or_default();
        let mut dependents = prev
            .as_ref()
            .map(|p| p.dependents.clone())
            .unwrap_or_default();
        if prev.as_ref().is_some_and(|p| !p.observed) && !meta.namespace.is_empty() {
            // Virtual owner observed for real (upstream "bad child -> good
            // parent" sequence): dependents in another namespace referenced a
            // namespaced owner across namespaces — drop those edges and let the
            // collector verify (and collect) them.
            let invalid: Vec<Arc<str>> = dependents
                .iter()
                .filter(|d| {
                    self.nodes
                        .get(d.as_ref())
                        .is_some_and(|dn| dn.namespace != meta.namespace)
                })
                .cloned()
                .collect();
            for d in invalid {
                dependents.remove(&d);
                out.push(GcKey::Delete(d));
            }
        }
        let node = GcNode {
            uid: Arc::clone(&uid),
            api_version: api_version.to_owned(),
            kind: kind.to_owned(),
            namespace: meta.namespace.clone(),
            name: meta.name.clone(),
            owners: meta.owner_references.clone(),
            dependents,
            observed: true,
            being_deleted,
            deleting_dependents: prev.as_ref().is_some_and(|p| p.deleting_dependents)
                || (being_deleted && has_finalizer(meta, FINALIZER_FOREGROUND)),
            orphaning: being_deleted && has_finalizer(meta, FINALIZER_ORPHAN),
        };
        // ownerReference diffs (upstream `referencesDiffs` + `addUnblockedOwnersToDeleteQueue`).
        let added: Vec<OwnerReference> = meta
            .owner_references
            .iter()
            .filter(|r| !prev_owners.iter().any(|p| p.uid == r.uid))
            .cloned()
            .collect();
        let removed: Vec<OwnerReference> = prev_owners
            .iter()
            .filter(|p| !meta.owner_references.iter().any(|r| r.uid == p.uid))
            .cloned()
            .collect();
        for r in &removed {
            if blocks(r)
                && self
                    .nodes
                    .get(r.uid.as_str())
                    .is_some_and(|n| n.deleting_dependents)
            {
                out.push(GcKey::Delete(Arc::from(r.uid.as_str())));
            }
        }
        for r in &meta.owner_references {
            let unblocked = prev_owners
                .iter()
                .any(|p| p.uid == r.uid && blocks(p) && !blocks(r));
            if unblocked
                && self
                    .nodes
                    .get(r.uid.as_str())
                    .is_some_and(|n| n.deleting_dependents)
            {
                out.push(GcKey::Delete(Arc::from(r.uid.as_str())));
            }
        }
        self.nodes.insert(Arc::clone(&uid), node.clone());
        self.add_dependent_to_owners(&node, &added, &mut out);
        self.remove_dependent_from_owners(&uid, &removed);
        // processTransitions.
        if deletion_starts_with(old, meta, FINALIZER_ORPHAN) {
            out.push(GcKey::Orphan(Arc::clone(&uid)));
        }
        if deletion_starts_with(old, meta, FINALIZER_FOREGROUND) {
            if let Some(n) = self.nodes.get_mut(meta.uid.as_str()) {
                n.deleting_dependents = true;
                out.extend(n.dependents.iter().map(|d| GcKey::Delete(Arc::clone(d))));
            }
            out.push(GcKey::Delete(Arc::clone(&uid)));
        }
        out
    }

    fn remove_node(&mut self, uid: &str) -> Vec<GcKey> {
        let Some(node) = self.nodes.remove(uid) else {
            return Vec::new();
        };
        self.remove_dependent_from_owners(uid, &node.owners);
        let mut out: Vec<GcKey> = node
            .dependents
            .iter()
            .filter(|d| d.as_ref() != uid)
            .map(|d| GcKey::Delete(Arc::clone(d)))
            .collect();
        for owner in &node.owners {
            if self
                .nodes
                .get(owner.uid.as_str())
                .is_some_and(|o| o.deleting_dependents)
            {
                out.push(GcKey::Delete(Arc::from(owner.uid.as_str())));
            }
        }
        if !node.dependents.is_empty() {
            // Keep a virtual tombstone so dependents can still be resolved.
            let mut tomb = node;
            tomb.observed = false;
            tomb.owners.clear();
            tomb.being_deleted = false;
            tomb.deleting_dependents = false;
            tomb.orphaning = false;
            tomb.dependents.remove(uid);
            if !tomb.dependents.is_empty() {
                self.nodes.insert(Arc::clone(&tomb.uid), tomb);
            }
        }
        out
    }

    /// Upstream delete event processing for an observed object.
    pub fn observe_deleted(&mut self, meta: &ObjectMeta) -> Vec<GcKey> {
        self.remove_node(meta.uid.as_str())
    }

    /// Upstream *virtual* delete event: a live lookup proved `uid` absent
    /// (or recreated under a different UID). Returns one work item per
    /// dependent (never `uid` itself, so an absent self-referencing node can
    /// not re-enqueue itself forever); the caller enqueues each one
    /// independently so a transient failure on one dependent never loses the
    /// others.
    pub fn remove_virtual(&mut self, uid: &str) -> Vec<GcKey> {
        let Some(n) = self.nodes.get(uid) else {
            return Vec::new();
        };
        let observed = n.observed;
        let deps: Vec<GcKey> = n
            .dependents
            .iter()
            .filter(|d| d.as_ref() != uid)
            .map(|d| GcKey::Delete(Arc::clone(d)))
            .collect();
        if !observed {
            let owners = self.nodes.remove(uid).map(|n| n.owners).unwrap_or_default();
            self.remove_dependent_from_owners(uid, &owners);
        }
        deps
    }

    /// Dependents of `uid` whose reference to `uid` has `blockOwnerDeletion:
    /// true` (excluding `uid` itself, which would be a trivial self-cycle).
    #[must_use]
    pub fn blocking_dependents(&self, uid: &str) -> Vec<GcNode> {
        let Some(node) = self.nodes.get(uid) else {
            return Vec::new();
        };
        node.dependents
            .iter()
            .filter(|d| d.as_ref() != uid)
            .filter_map(|d| self.nodes.get(d.as_ref()))
            .filter(|d| {
                node.namespace.is_empty() || !node.observed || d.namespace == node.namespace
            })
            .filter(|d| d.owners.iter().any(|r| r.uid == uid && blocks(r)))
            .cloned()
            .collect()
    }

    /// `true` when processing `node` must break the ownership cycle through
    /// its dependent `dep` (upstream `attemptToDeleteItem` cycle breaking,
    /// tightened to TRUE cycles only): `dep` blocks `node` AND `node` is
    /// (transitively) a blocking dependent of `dep`, i.e. a directed blocking
    /// path `dep -> ... -> node` closes the loop. An acyclic chain
    /// `A -> B -> C` where `C` is merely being foreground-deleted is NOT a
    /// cycle, and `C`'s reference to `B` must be left untouched.
    #[must_use]
    pub fn is_true_cycle(&self, node: &str, dep: &str) -> bool {
        let dep_blocks_node = self
            .nodes
            .get(dep)
            .is_some_and(|d| d.owners.iter().any(|r| r.uid == node && blocks(r)));
        dep_blocks_node && self.blocking_path_exists(dep, node)
    }

    /// Dependents of `uid` (cloned).
    #[must_use]
    pub fn dependents(&self, uid: &str) -> Vec<GcNode> {
        self.nodes.get(uid).map_or_else(Vec::new, |n| {
            n.dependents
                .iter()
                .filter_map(|d| self.nodes.get(d.as_ref()))
                .cloned()
                .collect()
        })
    }

    /// `true` if `target` is reachable from `from` along blocking
    /// owner → dependent edges (iterative DFS with a `visited` set, so it
    /// always terminates even on arbitrary cycles).
    #[must_use]
    pub fn blocking_path_exists(&self, from: &str, target: &str) -> bool {
        let mut visited: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = vec![from];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            let Some(node) = self.nodes.get(cur) else {
                continue;
            };
            for dep in &node.dependents {
                let Some(dn) = self.nodes.get(dep.as_ref()) else {
                    continue;
                };
                if !dn.owners.iter().any(|r| r.uid == cur && blocks(r)) {
                    continue;
                }
                if dep.as_ref() == target {
                    return true;
                }
                stack.push(dep.as_ref());
            }
        }
        false
    }

    /// Detects every ownership cycle (including self-references) with an
    /// iterative three-colour DFS over owner edges; returns one UID path per
    /// cycle found.
    #[must_use]
    pub fn detect_cycles(&self) -> Vec<Vec<Arc<str>>> {
        #[derive(Copy, Clone, Eq, PartialEq)]
        enum Color {
            Grey,
            Black,
        }
        let mut color: HashMap<&str, Color> = HashMap::new();
        let mut cycles = Vec::new();
        let mut roots: Vec<&Arc<str>> = self.nodes.keys().collect();
        roots.sort();
        for root in roots {
            if color.contains_key(root.as_ref()) {
                continue;
            }
            // Stack of (node, next owner index); `path` mirrors grey nodes.
            let mut stack: Vec<(&str, usize)> = vec![(root.as_ref(), 0)];
            let mut path: Vec<&str> = vec![root.as_ref()];
            color.insert(root.as_ref(), Color::Grey);
            while let Some((cur, idx)) = stack.last_mut() {
                let owners = self
                    .nodes
                    .get(*cur)
                    .map_or(&[][..], |n| n.owners.as_slice());
                let Some(owner) = owners.get(*idx) else {
                    color.insert(*cur, Color::Black);
                    stack.pop();
                    path.pop();
                    continue;
                };
                *idx += 1;
                let next = owner.uid.as_str();
                let Some((key, _)) = self.nodes.get_key_value(next) else {
                    continue;
                };
                match color.get(next) {
                    Some(Color::Grey) => {
                        let start = path.iter().position(|p| *p == next).unwrap_or(0);
                        cycles.push(path.iter().skip(start).map(|p| Arc::from(*p)).collect());
                    }
                    Some(Color::Black) => {}
                    None => {
                        color.insert(key.as_ref(), Color::Grey);
                        stack.push((key.as_ref(), 0));
                        path.push(key.as_ref());
                    }
                }
            }
        }
        cycles
    }
}

/// Garbage-collector counters.
#[derive(Debug, Default)]
pub struct GcStats {
    /// Ownership cycles detected and broken.
    pub cycles_detected: AtomicU64,
    /// Deletions issued (any propagation policy).
    pub deletes_issued: AtomicU64,
    /// Dependents orphaned.
    pub orphaned: AtomicU64,
    /// GC finalizers removed (`orphan` / `foregroundDeletion`).
    pub finalizers_removed: AtomicU64,
}

/// Callback enqueuing a work item onto the collector's active workqueue.
pub type GcEnqueue = Arc<dyn Fn(GcKey) + Send + Sync>;

/// Shared GC state handle (graph + counters).
#[derive(Clone, Default)]
pub struct GcState {
    /// Dependency graph.
    pub graph: Arc<Mutex<DependencyGraph>>,
    /// Counters.
    pub stats: Arc<GcStats>,
    /// Metadata monitors started but not yet through their first LIST; the
    /// collector defers all work until the graph covers every monitored kind
    /// (upstream `GraphBuilder.IsSynced`).
    pending_monitors: Arc<AtomicUsize>,
    enqueue: Arc<OnceLock<GcEnqueue>>,
}

impl core::fmt::Debug for GcState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GcState")
            .field("stats", &self.stats)
            .field(
                "pending_monitors",
                &self.pending_monitors.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl GcState {
    pub(crate) fn with_graph<R>(&self, f: impl FnOnce(&mut DependencyGraph) -> R) -> R {
        f(&mut self.graph.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Runs cycle detection over the current graph and returns the cycles.
    #[must_use]
    pub fn detect_cycles(&self) -> Vec<Vec<Arc<str>>> {
        self.with_graph(|g| g.detect_cycles())
    }

    /// `true` once every started metadata monitor completed its first LIST.
    #[must_use]
    pub fn monitors_synced(&self) -> bool {
        self.pending_monitors.load(Ordering::Acquire) == 0
    }

    pub(crate) fn monitor_started(&self) {
        self.pending_monitors.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn monitor_synced(&self) {
        let mut cur = self.pending_monitors.load(Ordering::Acquire);
        while let Some(next) = cur.checked_sub(1) {
            match self.pending_monitors.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Installs the workqueue callback (done once by [`GarbageCollector::into_controller`]).
    pub fn set_enqueue(&self, f: GcEnqueue) {
        // A second install is ignored: the first collector keeps the queue.
        drop(self.enqueue.set(f));
    }

    /// Enqueues every key independently onto the collector's workqueue.
    pub fn enqueue_all(&self, keys: impl IntoIterator<Item = GcKey>) {
        if let Some(f) = self.enqueue.get() {
            for k in keys {
                f(k);
            }
        }
    }

    /// Work items that must be (re)processed when a new leadership term
    /// starts (items queued in a previous term were discarded with its queue):
    /// every virtual owner, every node being deleted with a GC finalizer, and
    /// every dependent whose owner is being foreground-deleted.
    #[must_use]
    pub fn reseed_keys(&self) -> Vec<GcKey> {
        self.with_graph(|g| {
            let mut out = Vec::new();
            for n in g.nodes.values() {
                if !n.observed || n.deleting_dependents {
                    out.push(GcKey::Delete(Arc::clone(&n.uid)));
                }
                if n.orphaning {
                    out.push(GcKey::Orphan(Arc::clone(&n.uid)));
                }
            }
            out
        })
    }
}

/// Outcome of a live owner lookup.
enum Lookup {
    Present(Box<ObjectMeta>),
    Absent,
    UnknownKind,
}

/// Upstream `classifyReferences` result.
#[derive(Default)]
struct Classified {
    solid: Vec<OwnerReference>,
    dangling: Vec<OwnerReference>,
    waiting: Vec<OwnerReference>,
    /// A cluster-scoped dependent references a namespaced owner: invalid and
    /// uncollectable (upstream `namespacedOwnerOfClusterScopedObjectErr`).
    namespaced_owner_of_cluster_scoped: bool,
}

/// Delay before re-checking work deferred until monitors sync.
const MONITOR_SYNC_REQUEUE: Duration = Duration::from_millis(100);
/// Conflict retries for read-modify-patch helpers.
const PATCH_RETRIES: usize = 5;

/// Garbage-collector reconciler.
pub struct GarbageCollector<C, S> {
    ctx: ControllerContext<C, S>,
    registry: ResourceRegistry,
    state: GcState,
}

impl<C, S> core::fmt::Debug for GarbageCollector<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GarbageCollector").finish_non_exhaustive()
    }
}

fn owner_refs_json(refs: &[OwnerReference]) -> Vec<u8> {
    let mut out = Vec::from(&b"["[..]);
    for (i, r) in refs.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        if rk_wire::encode_json(r, &mut out).is_err() {
            out.extend_from_slice(b"{}");
        }
    }
    out.push(b']');
    out
}

/// `{"metadata":{"ownerReferences":[...],"uid":"<uid>","resourceVersion":"<rv>"}}`
/// (upstream `deleteOwnerRefJSONMergePatch` /
/// `unblockOwnerReferencesJSONMergePatch`): BOTH the `uid` and the
/// `resourceVersion` the references were computed from are carried as
/// optimistic-concurrency preconditions, so a concurrently added owner
/// reference (or a recreated object) yields `409 Conflict` instead of being
/// silently overwritten.
fn owner_refs_patch(refs: &[OwnerReference], uid: &str, rv: &str) -> Vec<u8> {
    let mut out = Vec::from(&b"{\"metadata\":{\"ownerReferences\":"[..]);
    out.extend_from_slice(&owner_refs_json(refs));
    out.extend_from_slice(b",\"uid\":");
    write_json_string(uid, &mut out);
    out.extend_from_slice(b",\"resourceVersion\":");
    write_json_string(rv, &mut out);
    out.extend_from_slice(b"}}");
    out
}

/// `{"metadata":{"resourceVersion":"<rv>","finalizers":[...]}}` (upstream
/// `objectForFinalizersPatch`).
fn finalizers_patch(finalizers: &[String], rv: &str) -> Vec<u8> {
    let mut out = Vec::from(&b"{\"metadata\":{\"resourceVersion\":"[..]);
    write_json_string(rv, &mut out);
    out.extend_from_slice(b",\"finalizers\":[");
    for (i, f) in finalizers.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_json_string(f, &mut out);
    }
    out.extend_from_slice(b"]}}");
    out
}

impl<C, S> GarbageCollector<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the collector.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, registry: ResourceRegistry) -> Self {
        Self {
            ctx,
            registry,
            state: GcState::default(),
        }
    }

    /// Shared graph + counters handle.
    #[must_use]
    pub fn state(&self) -> GcState {
        self.state.clone()
    }

    /// Builds the [`Controller`] and wires the collector's own workqueue
    /// callback (dependents / owners are enqueued as independent work items);
    /// register kinds with [`watch_kind`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
    ) -> Result<Arc<Controller<GcKey, Self>>, ControllerError> {
        let state = self.state.clone();
        let ctrl = Arc::new(Controller::new(self, config)?);
        let weak = Arc::downgrade(&ctrl);
        state.set_enqueue(Arc::new(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        }));
        Ok(ctrl)
    }

    fn resolve(&self, api_version: &str, kind: &str) -> Option<ResourceInfo> {
        self.registry.lookup_kind(api_version, kind)
    }

    fn object_ref(info: &ResourceInfo, namespace: &str, name: &str) -> ObjectRef {
        let scope = if info.namespaced {
            NamespaceScope::namespaced(namespace.to_owned())
        } else {
            NamespaceScope::Cluster
        };
        ObjectRef::new(info.gvr.clone(), scope, name)
    }

    /// Live quorum metadata lookup.
    ///
    /// A namespaced kind addressed without a namespace (a cluster-scoped
    /// dependent's virtual owner) is reported `Absent` WITHOUT issuing an
    /// empty-namespace `GET`.
    async fn lookup(
        &self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Result<Lookup, ControllerError> {
        let Some(info) = self.resolve(api_version, kind) else {
            return Ok(Lookup::UnknownKind);
        };
        if info.namespaced && namespace.is_empty() {
            return Ok(Lookup::Absent);
        }
        let target = Self::object_ref(&info, namespace, name);
        match self
            .ctx
            .client
            .get(&self.ctx.request, &target, &GetOptions::default())
            .await
        {
            Ok(raw) => Ok(Lookup::Present(Box::new(
                decode_object_meta(&raw.body).map_err(client_err)?,
            ))),
            Err(e) if e.is_not_found() => Ok(Lookup::Absent),
            Err(e) => Err(client_err(e)),
        }
    }

    /// Fresh metadata for `node` (same UID only).
    async fn fetch_same_uid(
        &self,
        node: &GcNode,
    ) -> Result<Option<Box<ObjectMeta>>, ControllerError> {
        Ok(
            match self
                .lookup(&node.api_version, &node.kind, &node.namespace, &node.name)
                .await?
            {
                Lookup::Present(m) if m.uid == *node.uid => Some(m),
                _ => None,
            },
        )
    }

    async fn patch_meta(&self, node: &GcNode, body: Vec<u8>) -> Result<(), ControllerError> {
        let Some(info) = self.resolve(&node.api_version, &node.kind) else {
            return Ok(());
        };
        let target = Self::object_ref(&info, &node.namespace, &node.name);
        match self
            .ctx
            .sink
            .patch(
                &self.ctx.request,
                &target,
                PatchBody::merge_patch(body),
                &PatchOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Upstream `deleteObject` (v1.37 `operations.go`): deletes with BOTH
    /// `uid` and `resourceVersion` preconditions taken from the metadata the
    /// decision was made on. On `409 Conflict` the object is re-fetched: gone
    /// or recreated → success; owner references changed (e.g. newly adopted)
    /// → the conflict is returned so the item is requeued and reclassified;
    /// otherwise (unrelated update) the delete is retried with only the `uid`
    /// precondition.
    async fn delete_node(
        &self,
        node: &GcNode,
        latest: &ObjectMeta,
        policy: &str,
    ) -> Result<(), ControllerError> {
        let Some(info) = self.resolve(&node.api_version, &node.kind) else {
            return Ok(());
        };
        let target = Self::object_ref(&info, &node.namespace, &node.name);
        let rv = (!latest.resource_version.is_empty()).then(|| latest.resource_version.clone());
        let mut opts = DeleteOptions {
            propagation_policy: Some(policy.to_owned()),
            preconditions: Some(Box::new(Preconditions {
                uid: Some(node.uid.to_string()),
                resource_version: rv.clone(),
            })),
            ..DeleteOptions::default()
        };
        self.state
            .stats
            .deletes_issued
            .fetch_add(1, Ordering::Relaxed);
        let first = self
            .ctx
            .sink
            .delete(&self.ctx.request, &target, &opts)
            .await;
        let err = match first {
            Ok(_) => return Ok(()),
            Err(e) if is_not_found(&e) => return Ok(()),
            Err(e) if is_conflict(&e) && rv.is_some() => e,
            Err(e) => return Err(e),
        };
        let Some(live) = self.fetch_same_uid(node).await? else {
            return Ok(());
        };
        if live.owner_references != latest.owner_references {
            return Err(err);
        }
        if let Some(p) = opts.preconditions.as_deref_mut() {
            p.resource_version = None;
        }
        match self
            .ctx
            .sink
            .delete(&self.ctx.request, &target, &opts)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Upstream `removeFinalizer` (retry on conflict).
    async fn remove_finalizer(
        &self,
        node: &GcNode,
        finalizer: &str,
    ) -> Result<(), ControllerError> {
        for _ in 0..PATCH_RETRIES {
            let Some(meta) = self.fetch_same_uid(node).await? else {
                return Ok(());
            };
            if !has_finalizer(&meta, finalizer) {
                return Ok(());
            }
            let rest: Vec<String> = meta
                .finalizers
                .iter()
                .filter(|f| f.as_str() != finalizer)
                .cloned()
                .collect();
            match self
                .patch_meta(node, finalizers_patch(&rest, &meta.resource_version))
                .await
            {
                Ok(()) => {
                    self.state
                        .stats
                        .finalizers_removed
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Err(e) if is_conflict(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(ControllerError::reconcile(format!(
            "conflict removing finalizer {finalizer} from {}/{}",
            node.namespace, node.name
        )))
    }

    /// Rewrites `node`'s owner references with `edit` against freshly read
    /// metadata, carrying `uid` + `resourceVersion` preconditions; retries on
    /// conflict by re-reading. `edit` returns `None` when nothing changes.
    async fn edit_owner_refs(
        &self,
        node: &GcNode,
        edit: impl Fn(&[OwnerReference]) -> Option<Vec<OwnerReference>>,
    ) -> Result<bool, ControllerError> {
        for _ in 0..PATCH_RETRIES {
            let Some(meta) = self.fetch_same_uid(node).await? else {
                return Ok(false);
            };
            let Some(refs) = edit(&meta.owner_references) else {
                return Ok(false);
            };
            match self
                .patch_meta(
                    node,
                    owner_refs_patch(&refs, &node.uid, &meta.resource_version),
                )
                .await
            {
                Ok(()) => return Ok(true),
                Err(e) if is_conflict(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(ControllerError::reconcile(format!(
            "conflict patching ownerReferences of {}/{}",
            node.namespace, node.name
        )))
    }

    /// Unblocks `dep`'s owner references pointing at `owner_uid`.
    async fn unblock(&self, dep: &GcNode, owner_uid: &str) -> Result<(), ControllerError> {
        self.edit_owner_refs(dep, |refs| {
            if !refs.iter().any(|r| r.uid == owner_uid && blocks(r)) {
                return None;
            }
            Some(
                refs.iter()
                    .map(|r| {
                        let mut r = r.clone();
                        if r.uid == owner_uid {
                            r.block_owner_deletion = Some(false);
                        }
                        r
                    })
                    .collect(),
            )
        })
        .await
        .map(|_| ())
    }

    /// Upstream `processDeletingDependentsItem`: removes `foregroundDeletion`
    /// once no blocking dependent remains; otherwise enqueues every blocking
    /// dependent that is not itself deleting its dependents (each as an
    /// independent work item) and waits for their graph events.
    async fn process_deleting_dependents(
        &self,
        node: &GcNode,
    ) -> Result<ReconcileAction, ControllerError> {
        let blocking = self.state.with_graph(|g| g.blocking_dependents(&node.uid));
        if blocking.is_empty() {
            self.remove_finalizer(node, FINALIZER_FOREGROUND).await?;
            return Ok(ReconcileAction::Done);
        }
        let mut requeue = Vec::new();
        for dep in blocking {
            if !dep.deleting_dependents {
                requeue.push(GcKey::Delete(Arc::clone(&dep.uid)));
                continue;
            }
            let cyclic = self
                .state
                .with_graph(|g| g.is_true_cycle(&node.uid, &dep.uid));
            if cyclic {
                self.state
                    .stats
                    .cycles_detected
                    .fetch_add(1, Ordering::Relaxed);
                self.unblock(&dep, &node.uid).await?;
            }
        }
        self.state.enqueue_all(requeue);
        Ok(ReconcileAction::Done)
    }

    /// Upstream `classifyReferences` + `isDangling` (live `GET` per owner,
    /// always in the DEPENDENT's namespace, so a cross-namespace reference to
    /// a namespaced owner resolves as dangling).
    async fn classify(
        &self,
        dep: &GcNode,
        refs: &[OwnerReference],
    ) -> Result<Classified, ControllerError> {
        let mut c = Classified::default();
        for r in refs {
            if dep.namespace.is_empty()
                && self
                    .resolve(&r.api_version, &r.kind)
                    .is_some_and(|i| i.namespaced)
            {
                c.namespaced_owner_of_cluster_scoped = true;
                return Ok(c);
            }
            match self
                .lookup(&r.api_version, &r.kind, &dep.namespace, &r.name)
                .await?
            {
                Lookup::Absent => c.dangling.push(r.clone()),
                Lookup::Present(m) if m.uid != r.uid => c.dangling.push(r.clone()),
                Lookup::Present(m)
                    if m.deletion_timestamp.is_some()
                        && has_finalizer(&m, FINALIZER_FOREGROUND) =>
                {
                    c.waiting.push(r.clone());
                }
                Lookup::Present(_) | Lookup::UnknownKind => c.solid.push(r.clone()),
            }
        }
        Ok(c)
    }

    /// Upstream `attemptToDeleteItem`.
    async fn attempt_to_delete(&self, uid: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(node) = self.state.with_graph(|g| g.node(uid)) else {
            return Ok(ReconcileAction::Done);
        };
        if node.being_deleted && !node.deleting_dependents {
            return Ok(ReconcileAction::Done);
        }
        let latest = self
            .lookup(&node.api_version, &node.kind, &node.namespace, &node.name)
            .await?;
        let meta = match latest {
            Lookup::UnknownKind => return Ok(ReconcileAction::Done),
            Lookup::Present(m) if m.uid == *node.uid => m,
            Lookup::Absent | Lookup::Present(_) => {
                // Absent or recreated under another UID: virtual delete event.
                // Every dependent becomes an independent work item.
                let keys = self.state.with_graph(|g| g.remove_virtual(uid));
                self.state.enqueue_all(keys);
                return Ok(ReconcileAction::Done);
            }
        };
        if !node.observed {
            return Ok(ReconcileAction::Done);
        }
        let deleting_dependents =
            meta.deletion_timestamp.is_some() && has_finalizer(&meta, FINALIZER_FOREGROUND);
        if meta.deletion_timestamp.is_some() && !deleting_dependents {
            return Ok(ReconcileAction::Done);
        }
        if deleting_dependents {
            return self.process_deleting_dependents(&node).await;
        }
        if meta.owner_references.is_empty() {
            return Ok(ReconcileAction::Done);
        }
        let c = self.classify(&node, &meta.owner_references).await?;
        if c.namespaced_owner_of_cluster_scoped {
            // Invalid and uncollectable; retrying can never resolve it.
            return Ok(ReconcileAction::Done);
        }
        if !c.solid.is_empty() {
            if c.dangling.is_empty() && c.waiting.is_empty() {
                return Ok(ReconcileAction::Done);
            }
            let drop: Vec<&str> = c
                .dangling
                .iter()
                .chain(c.waiting.iter())
                .map(|r| r.uid.as_str())
                .collect();
            let keep: Vec<OwnerReference> = meta
                .owner_references
                .iter()
                .filter(|r| !drop.contains(&r.uid.as_str()))
                .cloned()
                .collect();
            // Computed from `meta`: the `resourceVersion` precondition makes a
            // concurrent ownerReference change fail with 409 → requeue and
            // reclassify against fresh state.
            self.patch_meta(
                &node,
                owner_refs_patch(&keep, &node.uid, &meta.resource_version),
            )
            .await?;
            return Ok(ReconcileAction::Done);
        }
        if !c.waiting.is_empty() && !node.dependents.is_empty() {
            let cyclic: Vec<GcNode> = self.state.with_graph(|g| {
                g.dependents(&node.uid)
                    .into_iter()
                    .filter(|d| d.deleting_dependents && g.is_true_cycle(&node.uid, &d.uid))
                    .collect()
            });
            for dep in &cyclic {
                self.state
                    .stats
                    .cycles_detected
                    .fetch_add(1, Ordering::Relaxed);
                self.unblock(dep, &node.uid).await?;
            }
            self.delete_node(&node, &meta, "Foreground").await?;
            return Ok(ReconcileAction::Done);
        }
        let policy = if has_finalizer(&meta, FINALIZER_ORPHAN) {
            "Orphan"
        } else if has_finalizer(&meta, FINALIZER_FOREGROUND) || !c.waiting.is_empty() {
            "Foreground"
        } else {
            "Background"
        };
        self.delete_node(&node, &meta, policy).await?;
        Ok(ReconcileAction::Done)
    }

    /// Upstream `attemptToOrphanWorker` / `orphanDependents`.
    async fn attempt_to_orphan(&self, uid: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(owner) = self.state.with_graph(|g| g.node(uid)) else {
            return Ok(ReconcileAction::Done);
        };
        let deps = self.state.with_graph(|g| g.dependents(uid));
        for dep in deps.iter().filter(|d| d.uid.as_ref() != uid) {
            let changed = self
                .edit_owner_refs(dep, |refs| {
                    refs.iter()
                        .any(|r| r.uid == uid)
                        .then(|| refs.iter().filter(|r| r.uid != uid).cloned().collect())
                })
                .await?;
            if changed {
                self.state.stats.orphaned.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.remove_finalizer(&owner, FINALIZER_ORPHAN).await?;
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<GcKey> for GarbageCollector<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: GcKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        if !self.state.monitors_synced() {
            return Ok(ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE));
        }
        match key {
            GcKey::Delete(uid) => self.attempt_to_delete(&uid).await,
            GcKey::Orphan(uid) => self.attempt_to_orphan(&uid).await,
        }
    }
}

/// Registers kind `T` with the garbage collector: its informer feeds the
/// [`DependencyGraph`] inline and enqueues resulting work items.
pub fn watch_kind<T, C, S>(
    ctrl: &Controller<GcKey, GarbageCollector<C, S>>,
    informer: &SharedIndexInformer<Kube<T>>,
) where
    T: ApiKind,
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    let state = ctrl.reconciler().state();
    ctrl.watch_informer_many(informer, move |ev| {
        state.with_graph(|g| match ev {
            InformerEvent::Added(o) | InformerEvent::Resync(o) => {
                g.observe(o.meta(), None, T::API_VERSION, T::KIND)
            }
            InformerEvent::Modified { old, new } => {
                g.observe(new.meta(), Some(old.meta()), T::API_VERSION, T::KIND)
            }
            InformerEvent::Deleted(o) => g.observe_deleted(o.meta()),
        })
    });
}

/// Summary of the dependency graph for diagnostics: `kind -> node count`.
#[must_use]
pub fn graph_summary(state: &GcState) -> BTreeMap<String, usize> {
    state.with_graph(|g| {
        let mut out = BTreeMap::new();
        for n in g.nodes.values() {
            *out.entry(n.kind.clone()).or_insert(0) += 1;
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::Time;

    fn meta(uid: &str, owners: &[(&str, bool)]) -> ObjectMeta {
        ObjectMeta {
            uid: uid.to_owned(),
            name: uid.to_owned(),
            namespace: "ns".to_owned(),
            owner_references: owners
                .iter()
                .map(|(o, block)| OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    name: (*o).to_owned(),
                    uid: (*o).to_owned(),
                    controller: None,
                    block_owner_deletion: Some(*block),
                })
                .collect(),
            ..ObjectMeta::default()
        }
    }

    #[test]
    fn virtual_owner_is_created_and_enqueued() {
        let mut g = DependencyGraph::new();
        let keys = g.observe(&meta("child", &[("parent", true)]), None, "v1", "ConfigMap");
        assert_eq!(keys, vec![GcKey::Delete(Arc::from("parent"))]);
        assert!(g.node("parent").is_some_and(|n| !n.observed));
        let keys = g.remove_virtual("parent");
        assert_eq!(keys, vec![GcKey::Delete(Arc::from("child"))]);
        assert!(g.node("parent").is_none());
    }

    #[test]
    fn cycles_are_detected_without_hanging() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("a", &[("b", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("b", &[("a", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("s", &[("s", true)]), None, "v1", "ConfigMap");
        let cycles = g.detect_cycles();
        assert_eq!(cycles.len(), 2, "{cycles:?}");
        assert!(g.blocking_path_exists("a", "b"));
        assert!(g.blocking_path_exists("b", "a"));
        assert!(g.blocking_dependents("s").is_empty());
        assert_eq!(g.blocking_dependents("a").len(), 1);
    }

    #[test]
    fn foreground_transition_enqueues_dependents_and_owner() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        g.observe(&meta("dep", &[("owner", true)]), None, "v1", "ConfigMap");
        let mut deleting = meta("owner", &[]);
        deleting.deletion_timestamp = Some(Time::from_unix_seconds(1));
        deleting.finalizers = vec![FINALIZER_FOREGROUND.to_owned()];
        let keys = g.observe(&deleting, Some(&meta("owner", &[])), "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))));
        assert!(keys.contains(&GcKey::Delete(Arc::from("owner"))));
        assert!(g.node("owner").is_some_and(|n| n.deleting_dependents));
        let keys = g.observe_deleted(&meta("dep", &[("owner", true)]));
        assert!(keys.contains(&GcKey::Delete(Arc::from("owner"))));
        assert!(g.blocking_dependents("owner").is_empty());
    }

    #[test]
    fn only_true_cycles_are_broken_never_acyclic_chains() {
        // a <- b <- c (c owned by b, b owned by a), all blocking.
        let mut g = DependencyGraph::new();
        g.observe(&meta("a", &[]), None, "v1", "ConfigMap");
        g.observe(&meta("b", &[("a", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("c", &[("b", true)]), None, "v1", "ConfigMap");
        assert!(!g.is_true_cycle("a", "b"));
        assert!(!g.is_true_cycle("b", "c"));
        // x <-> y is a real loop.
        g.observe(&meta("x", &[("y", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("y", &[("x", true)]), None, "v1", "ConfigMap");
        assert!(g.is_true_cycle("x", "y"));
        assert!(g.is_true_cycle("y", "x"));
        // A non-blocking back reference does not close a blocking loop.
        g.observe(&meta("p", &[("q", false)]), None, "v1", "ConfigMap");
        g.observe(&meta("q", &[("p", true)]), None, "v1", "ConfigMap");
        assert!(!g.is_true_cycle("p", "q"));
    }

    #[test]
    fn remove_virtual_excludes_self_and_yields_each_dependent() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("d1", &[("v", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("d2", &[("v", false)]), None, "v1", "ConfigMap");
        let mut keys = g.remove_virtual("v");
        keys.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
        assert_eq!(
            keys,
            vec![
                GcKey::Delete(Arc::from("d1")),
                GcKey::Delete(Arc::from("d2"))
            ]
        );
        // A self-referencing node never re-enqueues itself.
        g.observe(&meta("s", &[("s", true)]), None, "v1", "ConfigMap");
        assert!(g.remove_virtual("s").is_empty());
    }

    #[test]
    fn observed_owner_in_other_namespace_is_never_wired() {
        let mut g = DependencyGraph::new();
        let mut owner = meta("owner", &[]);
        owner.namespace = "other".to_owned();
        g.observe(&owner, None, "v1", "ConfigMap");
        let keys = g.observe(&meta("dep", &[("owner", true)]), None, "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))), "{keys:?}");
        assert!(g.dependents("owner").is_empty());
        assert!(g.blocking_dependents("owner").is_empty());
        // A virtual owner later observed in another namespace drops the edge.
        let mut g = DependencyGraph::new();
        g.observe(&meta("dep", &[("late", true)]), None, "v1", "ConfigMap");
        let mut late = meta("late", &[]);
        late.namespace = "elsewhere".to_owned();
        let keys = g.observe(&late, None, "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))), "{keys:?}");
        assert!(g.dependents("late").is_empty());
    }

    #[test]
    fn patches_are_upstream_shaped() {
        let p = finalizers_patch(&[], "7");
        assert_eq!(
            p,
            br#"{"metadata":{"resourceVersion":"7","finalizers":[]}}"#
        );
        let p = owner_refs_patch(&[], "u", "9");
        assert_eq!(
            p,
            br#"{"metadata":{"ownerReferences":[],"uid":"u","resourceVersion":"9"}}"#
        );
    }
}
