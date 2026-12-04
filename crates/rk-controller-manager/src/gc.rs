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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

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

    fn add_dependent_to_owners(
        &mut self,
        dep: &GcNode,
        owners: &[OwnerReference],
        out: &mut Vec<GcKey>,
    ) {
        for owner in owners {
            let ouid: Arc<str> = Arc::from(owner.uid.as_str());
            let entry = self.nodes.entry(Arc::clone(&ouid)).or_insert_with(|| {
                out.push(GcKey::Delete(Arc::clone(&ouid)));
                GcNode {
                    uid: Arc::clone(&ouid),
                    api_version: owner.api_version.clone(),
                    kind: owner.kind.clone(),
                    namespace: dep.namespace.clone(),
                    name: owner.name.clone(),
                    ..GcNode::default()
                }
            });
            entry.dependents.insert(Arc::clone(&dep.uid));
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
        let node = GcNode {
            uid: Arc::clone(&uid),
            api_version: api_version.to_owned(),
            kind: kind.to_owned(),
            namespace: meta.namespace.clone(),
            name: meta.name.clone(),
            owners: meta.owner_references.clone(),
            dependents: prev
                .as_ref()
                .map(|p| p.dependents.clone())
                .unwrap_or_default(),
            observed: true,
            being_deleted,
            deleting_dependents: prev.as_ref().is_some_and(|p| p.deleting_dependents)
                || (being_deleted && has_finalizer(meta, FINALIZER_FOREGROUND)),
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
    /// (or recreated under a different UID).
    pub fn remove_virtual(&mut self, uid: &str) -> Vec<GcKey> {
        match self.nodes.get(uid) {
            Some(n) if !n.observed => {
                let deps: Vec<GcKey> = n
                    .dependents
                    .iter()
                    .map(|d| GcKey::Delete(Arc::clone(d)))
                    .collect();
                self.nodes.remove(uid);
                deps
            }
            Some(n) => n
                .dependents
                .iter()
                .map(|d| GcKey::Delete(Arc::clone(d)))
                .collect(),
            None => Vec::new(),
        }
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
            .filter(|d| d.owners.iter().any(|r| r.uid == uid && blocks(r)))
            .cloned()
            .collect()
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

/// Shared GC state handle (graph + counters).
#[derive(Clone, Debug, Default)]
pub struct GcState {
    /// Dependency graph.
    pub graph: Arc<Mutex<DependencyGraph>>,
    /// Counters.
    pub stats: Arc<GcStats>,
}

impl GcState {
    fn with_graph<R>(&self, f: impl FnOnce(&mut DependencyGraph) -> R) -> R {
        f(&mut self.graph.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Runs cycle detection over the current graph and returns the cycles.
    #[must_use]
    pub fn detect_cycles(&self) -> Vec<Vec<Arc<str>>> {
        self.with_graph(|g| g.detect_cycles())
    }
}

/// Outcome of a live owner lookup.
enum Lookup {
    Present(Box<ObjectMeta>),
    Absent,
    UnknownKind,
}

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

/// `{"metadata":{"ownerReferences":[...],"uid":"<uid>"}}` (upstream
/// `deleteOwnerRefJSONMergePatch` / `unblockOwnerReferences`).
fn owner_refs_patch(refs: &[OwnerReference], uid: &str) -> Vec<u8> {
    let mut out = Vec::from(&b"{\"metadata\":{\"ownerReferences\":"[..]);
    out.extend_from_slice(&owner_refs_json(refs));
    out.extend_from_slice(b",\"uid\":");
    write_json_string(uid, &mut out);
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

    /// Builds the [`Controller`]; register kinds with [`watch_kind`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
    ) -> Result<Controller<GcKey, Self>, ControllerError> {
        Controller::new(self, config)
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

    async fn delete_node(&self, node: &GcNode, policy: &str) -> Result<(), ControllerError> {
        let Some(info) = self.resolve(&node.api_version, &node.kind) else {
            return Ok(());
        };
        let target = Self::object_ref(&info, &node.namespace, &node.name);
        let opts = DeleteOptions {
            propagation_policy: Some(policy.to_owned()),
            preconditions: Some(Box::new(Preconditions {
                uid: Some(node.uid.to_string()),
                resource_version: None,
            })),
            ..DeleteOptions::default()
        };
        self.state
            .stats
            .deletes_issued
            .fetch_add(1, Ordering::Relaxed);
        match self
            .ctx
            .sink
            .delete(&self.ctx.request, &target, &opts)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) || is_conflict(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Upstream `removeFinalizer` (retry on conflict).
    async fn remove_finalizer(
        &self,
        node: &GcNode,
        finalizer: &str,
    ) -> Result<(), ControllerError> {
        for _ in 0..5 {
            let meta = match self
                .lookup(&node.api_version, &node.kind, &node.namespace, &node.name)
                .await?
            {
                Lookup::Present(m) if m.uid == *node.uid => m,
                _ => return Ok(()),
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

    /// Unblocks `dep`'s owner references pointing at `owner_uid`.
    async fn unblock(&self, dep: &GcNode, owner_uid: &str) -> Result<(), ControllerError> {
        let meta = match self
            .lookup(&dep.api_version, &dep.kind, &dep.namespace, &dep.name)
            .await?
        {
            Lookup::Present(m) if m.uid == *dep.uid => m,
            _ => return Ok(()),
        };
        if !meta
            .owner_references
            .iter()
            .any(|r| r.uid == owner_uid && blocks(r))
        {
            return Ok(());
        }
        let refs: Vec<OwnerReference> = meta
            .owner_references
            .iter()
            .map(|r| {
                let mut r = r.clone();
                if r.uid == owner_uid {
                    r.block_owner_deletion = Some(false);
                }
                r
            })
            .collect();
        self.patch_meta(dep, owner_refs_patch(&refs, &dep.uid))
            .await
    }

    /// Upstream `processDeletingDependentsItem`.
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
                .with_graph(|g| g.blocking_path_exists(&dep.uid, &node.uid));
            if cyclic {
                self.state
                    .stats
                    .cycles_detected
                    .fetch_add(1, Ordering::Relaxed);
                self.unblock(&dep, &node.uid).await?;
            }
        }
        // Dependents are enqueued by the caller's queue handle through the
        // graph events they trigger; process them now as well.
        for key in requeue {
            if let GcKey::Delete(uid) = key {
                Box::pin(self.attempt_to_delete(&uid)).await?;
            }
        }
        Ok(ReconcileAction::Done)
    }

    /// Upstream `classifyReferences` (live `GET` per owner).
    async fn classify(
        &self,
        dep: &GcNode,
        refs: &[OwnerReference],
    ) -> Result<
        (
            Vec<OwnerReference>,
            Vec<OwnerReference>,
            Vec<OwnerReference>,
        ),
        ControllerError,
    > {
        let (mut solid, mut dangling, mut waiting) = (Vec::new(), Vec::new(), Vec::new());
        for r in refs {
            match self
                .lookup(&r.api_version, &r.kind, &dep.namespace, &r.name)
                .await?
            {
                Lookup::Absent => dangling.push(r.clone()),
                Lookup::Present(m) if m.uid != r.uid => dangling.push(r.clone()),
                Lookup::Present(m)
                    if m.deletion_timestamp.is_some()
                        && has_finalizer(&m, FINALIZER_FOREGROUND) =>
                {
                    waiting.push(r.clone());
                }
                Lookup::Present(_) | Lookup::UnknownKind => solid.push(r.clone()),
            }
        }
        Ok((solid, dangling, waiting))
    }

    /// Upstream `attemptToDeleteItem`.
    async fn attempt_to_delete(&self, uid: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(node) = self.state.with_graph(|g| g.node(uid)) else {
            return Ok(ReconcileAction::Done);
        };
        let latest = self
            .lookup(&node.api_version, &node.kind, &node.namespace, &node.name)
            .await?;
        let meta = match latest {
            Lookup::UnknownKind => return Ok(ReconcileAction::Done),
            Lookup::Present(m) if m.uid == *node.uid => m,
            Lookup::Absent | Lookup::Present(_) => {
                // Absent or recreated under another UID: virtual delete event.
                let keys = self.state.with_graph(|g| g.remove_virtual(uid));
                for key in keys {
                    if let GcKey::Delete(d) = key {
                        Box::pin(self.attempt_to_delete(&d)).await?;
                    }
                }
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
        let (solid, dangling, waiting) = self.classify(&node, &meta.owner_references).await?;
        if !solid.is_empty() {
            if dangling.is_empty() && waiting.is_empty() {
                return Ok(ReconcileAction::Done);
            }
            let keep: Vec<OwnerReference> = meta
                .owner_references
                .iter()
                .filter(|r| {
                    !dangling
                        .iter()
                        .chain(waiting.iter())
                        .any(|x| x.uid == r.uid)
                })
                .cloned()
                .collect();
            self.patch_meta(&node, owner_refs_patch(&keep, &node.uid))
                .await?;
            return Ok(ReconcileAction::Done);
        }
        if !waiting.is_empty() && !node.dependents.is_empty() {
            let deps = self.state.with_graph(|g| g.dependents(&node.uid));
            for dep in deps.iter().filter(|d| d.deleting_dependents) {
                self.state
                    .stats
                    .cycles_detected
                    .fetch_add(1, Ordering::Relaxed);
                self.unblock(dep, &node.uid).await?;
            }
            self.delete_node(&node, "Foreground").await?;
            return Ok(ReconcileAction::Done);
        }
        let policy = if has_finalizer(&meta, FINALIZER_ORPHAN) {
            "Orphan"
        } else if has_finalizer(&meta, FINALIZER_FOREGROUND) || !waiting.is_empty() {
            "Foreground"
        } else {
            "Background"
        };
        self.delete_node(&node, policy).await?;
        Ok(ReconcileAction::Done)
    }

    /// Upstream `attemptToOrphanWorker` / `orphanDependents`.
    async fn attempt_to_orphan(&self, uid: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(owner) = self.state.with_graph(|g| g.node(uid)) else {
            return Ok(ReconcileAction::Done);
        };
        let deps = self.state.with_graph(|g| g.dependents(uid));
        for dep in deps {
            let meta = match self
                .lookup(&dep.api_version, &dep.kind, &dep.namespace, &dep.name)
                .await?
            {
                Lookup::Present(m) if m.uid == *dep.uid => m,
                _ => continue,
            };
            if !meta.owner_references.iter().any(|r| r.uid == uid) {
                continue;
            }
            let keep: Vec<OwnerReference> = meta
                .owner_references
                .iter()
                .filter(|r| r.uid != uid)
                .cloned()
                .collect();
            self.patch_meta(&dep, owner_refs_patch(&keep, &dep.uid))
                .await?;
            self.state.stats.orphaned.fetch_add(1, Ordering::Relaxed);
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
    fn patches_are_upstream_shaped() {
        let p = finalizers_patch(&[], "7");
        assert_eq!(
            p,
            br#"{"metadata":{"resourceVersion":"7","finalizers":[]}}"#
        );
        let p = owner_refs_patch(&[], "u");
        assert_eq!(p, br#"{"metadata":{"ownerReferences":[],"uid":"u"}}"#);
    }
}
