//! External CSI drivers → this node's `storage.k8s.io/v1` `CSINode` (the
//! kubelet's `nodeInfoManager.InstallCSIDriver` / `UninstallCSIDriver`).
//!
//! Every driver the `rk-csi-node` [`PluginWatcher`](rk_csi_node::PluginWatcher)
//! registers (stock `node-driver-registrar`) is published as a
//! `CSINode.spec.drivers[]` entry (`name`, `nodeID`, `topologyKeys`,
//! `allocatable.count`), its topology segments become `Node` labels and its
//! node id an entry of the `csi.volume.kubernetes.io/nodeid` `Node`
//! annotation. A deregistered driver is removed from both again (topology
//! labels stay, like upstream).
//!
//! * **Ownership.** Built-in drivers ([`BUILTIN_DRIVERS`], written by
//!   [`crate::csi_provisioner`]) are never added, changed or removed here; an
//!   external plugin claiming a built-in name is refused. Every write is a
//!   `GET` + merge of only the entry being changed + `PUT` carrying the read
//!   `resourceVersion`, retried (bounded) on `409 Conflict`, so concurrent
//!   writers (the built-in provisioner, the kubelet's own `Node` updates,
//!   another driver's registration) are never clobbered. Unrelated
//!   `nodeid` annotation keys (whatever their JSON value) and unrelated
//!   `ownerReferences` are preserved; a `CSINode` missing its `Node` owner
//!   reference gets it on the next write.
//! * **Validate first, then write, undo on failure.** A candidate is fully
//!   validated (`ValidateCSINode` of its entry: driver name, `nodeID` length,
//!   topology keys, `allocatable`; `Node` label syntax; bounded topology
//!   size) before anything is written. `nodeID` / `topologyKeys` of a kept
//!   entry are immutable (`ValidateCSINodeUpdate`), so a re-registration with
//!   a new node id or topology is a removal then an add; if the add fails the
//!   previous entry is restored (best effort), and the `Node` labels /
//!   annotation entry this install added are reverted.
//! * **Accurate acknowledgement.** The [`RegistrationHook`] runs on the
//!   *candidate* before the watcher commits it into the registry and answers
//!   `NotifyRegistrationStatus`: a driver that cannot be published is never
//!   committed (a working registration it would replace stays in place) and
//!   the plugin is told `plugin_registered: false` with the error.
//! * **Convergence.** A background loop re-applies the registry on every
//!   registry change and every [`RESYNC`] (a deleted or edited `CSINode` is
//!   healed). While the watcher is *settled* (initial scan done, no socket
//!   awaiting a transient retry, see
//!   [`PluginWatcher::settled`](rk_csi_node::PluginWatcher::settled)) it also
//!   prunes external entries (and `nodeid` keys) of drivers that are not
//!   registered, e.g. left over from a previous run; otherwise only drivers
//!   seen deregistering are removed, so a driver that is recovering (and
//!   whose attach limit the attach/detach controller reads) is never
//!   unpublished. Candidates being published by the hook are never removed.
//!   Failures are logged (once per distinct error) and retried with capped
//!   backoff.
//! * **Least privilege.** Writes use the node's own `system:node:<node>`
//!   identity through the in-process loopback (the only transport that takes
//!   the caller identity from the request context, hence the only public
//!   constructor, [`CsiNodeSync::for_loopback`]), so the Node authorizer and
//!   `NodeRestriction` confine them to this node's `CSINode` / `Node` and
//!   refuse forbidden label keys (a driver cannot label the node
//!   `node-role.kubernetes.io/*` through its topology).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_core::Node;
use rk_api_meta::validation::{FieldPath, validate_annotations, validate_labels};
use rk_api_meta::{ObjectMeta, OwnerReference, TypeMeta};
use rk_api_storage::validation::validate_csi_node;
use rk_api_storage::{CSINode, CSINodeDriver, CSINodeSpec};
use rk_client_api::{
    ClientError, CreateOptions, GetOptions, Identity, NamespaceScope, RequestContext, RkClient,
    UpdateOptions,
};
use rk_controller_manager::Kube;
use rk_csi_node::{
    Code, CsiPluginRegistry, HookFuture, RegisteredCsiDriver, RegistrationHook, RegistryEvent,
    Status,
};
use rk_store_api::KvStore;
use serde_json::{Map, Value};
use tokio::sync::{Mutex as AsyncMutex, broadcast, watch};

use crate::audit::AuditingLoopback;
use crate::log;

/// Drivers whose `CSINode` entries are owned by in-process components (see
/// [`crate::csi_provisioner::csi_node_with_driver`]); never touched here.
pub const BUILTIN_DRIVERS: [&str; 1] = [rk_csi_local::DRIVER_NAME];

/// `Node` annotation mapping driver name → node id (upstream
/// `annotationKeyNodeID`).
pub const ANN_NODE_ID: &str = "csi.volume.kubernetes.io/nodeid";

/// Periodic re-application of the registry (heals deleted / edited objects).
pub const RESYNC: Duration = Duration::from_secs(15);

/// Most topology segments (→ `Node` labels) one driver may publish.
pub const MAX_TOPOLOGY_SEGMENTS: usize = 32;
/// Most bytes (keys + values) of one driver's topology segments.
pub const MAX_TOPOLOGY_BYTES: usize = 8 * 1024;

/// Read-modify-write attempts per object (conflicts and transient errors).
const WRITE_ATTEMPTS: u32 = 6;
/// Successful `CSINode` writes one operation may need (an immutable change
/// is a removal plus an add); more means another writer keeps undoing it.
const MAX_CSI_NODE_STEPS: u32 = 4;
const WRITE_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
const WRITE_BACKOFF_MAX: Duration = Duration::from_millis(800);
/// Backoff of the convergence loop after a failed pass.
const PASS_RETRY_INITIAL: Duration = Duration::from_secs(1);
const PASS_RETRY_MAX: Duration = Duration::from_secs(30);
/// How long a candidate published by the hook is protected from removal
/// while the watcher has not committed it (normally microseconds: the
/// protection ends when its `Registered` event arrives).
const PENDING_GRACE: Duration = Duration::from_secs(120);

const _: () = assert!(WRITE_BACKOFF_INITIAL.as_millis() < WRITE_BACKOFF_MAX.as_millis());
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < PASS_RETRY_MAX.as_millis());
const _: () = assert!(PASS_RETRY_MAX.as_millis() > RESYNC.as_millis());
// The worst-case write backoff of one object keeps a registration well
// inside the watcher's default hook deadline.
const _: () = assert!(
    WRITE_BACKOFF_MAX.saturating_mul(WRITE_ATTEMPTS).as_millis()
        < rk_csi_node::DEFAULT_HOOK_TIMEOUT.as_millis() / 4
);
const _: () = assert!(MAX_TOPOLOGY_BYTES < 256 * 1024);

/// Whether `name` is a built-in driver (never synced from the registry).
#[must_use]
pub fn is_builtin_driver(name: &str) -> bool {
    BUILTIN_DRIVERS.contains(&name)
}

// ---------------------------------------------------------------- validation

/// Validates a candidate before anything is written: not a built-in name,
/// bounded topology whose segments are valid `Node` labels, and a
/// `CSINode` entry that passes `ValidateCSINode` (driver name, `nodeID`
/// length, topology keys, `allocatable`).
///
/// # Errors
/// Definite (non-transient) [`SyncError`]s describing the violation.
pub fn validate_candidate(node: &str, d: &RegisteredCsiDriver) -> Result<(), SyncError> {
    if is_builtin_driver(&d.name) {
        return Err(sync_err(
            false,
            format!(
                "CSI driver name {} is reserved for the built-in driver",
                d.name
            ),
        ));
    }
    if d.topology.len() > MAX_TOPOLOGY_SEGMENTS {
        return Err(sync_err(
            false,
            format!(
                "CSI driver {} reports {} topology segments (at most {MAX_TOPOLOGY_SEGMENTS})",
                d.name,
                d.topology.len()
            ),
        ));
    }
    let bytes = d.topology.iter().fold(0_usize, |n, (k, v)| {
        n.saturating_add(k.len()).saturating_add(v.len())
    });
    if bytes > MAX_TOPOLOGY_BYTES {
        return Err(sync_err(
            false,
            format!(
                "CSI driver {} reports {bytes} bytes of topology (at most {MAX_TOPOLOGY_BYTES})",
                d.name
            ),
        ));
    }
    let labels = validate_labels(
        Some(&d.topology),
        &FieldPath::new("metadata").child("labels"),
    );
    if !labels.is_empty() {
        return Err(sync_err(
            false,
            format!("invalid topology of CSI driver {}: {labels}", d.name),
        ));
    }
    let probe = CSINode {
        metadata: ObjectMeta {
            name: node.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSINodeSpec {
            drivers: Some(vec![d.to_csi_node_driver()]),
        },
        ..CSINode::default()
    };
    let errs = validate_csi_node(&probe);
    if !errs.is_empty() {
        return Err(sync_err(
            false,
            format!("invalid CSINode entry for CSI driver {}: {errs}", d.name),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- pure merge

fn topology_set(d: &CSINodeDriver) -> BTreeSet<&str> {
    d.topology_keys
        .iter()
        .flatten()
        .map(String::as_str)
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryDiff {
    Same,
    /// Only `allocatable` differs (mutable in place).
    Allocatable,
    /// `nodeID` or the topology key set differs (remove, then re-add).
    Immutable,
}

fn entry_diff(old: &CSINodeDriver, new: &CSINodeDriver) -> EntryDiff {
    if old.node_id != new.node_id || topology_set(old) != topology_set(new) {
        EntryDiff::Immutable
    } else if old.allocatable != new.allocatable {
        EntryDiff::Allocatable
    } else {
        EntryDiff::Same
    }
}

/// One `ValidateCSINodeUpdate`-safe step from `existing` towards: every
/// `install` entry present with exactly its fields, no entry named in
/// `remove`. Built-in drivers ([`is_builtin_driver`]) and entries named in
/// neither set are kept verbatim (in place, in order). An entry whose
/// `nodeID` / topology key set changed is dropped by this step and re-added
/// by the next one. `None` when `existing` already converged.
#[must_use]
pub fn step_drivers(
    existing: &[CSINodeDriver],
    install: &[CSINodeDriver],
    remove: &BTreeSet<String>,
) -> Option<Vec<CSINodeDriver>> {
    let install: Vec<&CSINodeDriver> = install
        .iter()
        .filter(|d| !is_builtin_driver(&d.name))
        .collect();
    let mut out = Vec::with_capacity(existing.len() + install.len());
    let mut handled = BTreeSet::new();
    let mut changed = false;
    for e in existing {
        if is_builtin_driver(&e.name) {
            out.push(e.clone());
            continue;
        }
        if let Some(want) = install.iter().find(|d| d.name == e.name) {
            handled.insert(e.name.as_str());
            match entry_diff(e, want) {
                EntryDiff::Same => out.push(e.clone()),
                EntryDiff::Allocatable => {
                    let mut kept = e.clone();
                    kept.allocatable.clone_from(&want.allocatable);
                    out.push(kept);
                    changed = true;
                }
                // Dropped now, re-added by the next step.
                EntryDiff::Immutable => changed = true,
            }
        } else if remove.contains(&e.name) {
            changed = true;
        } else {
            out.push(e.clone());
        }
    }
    for d in install {
        if !handled.contains(d.name.as_str()) {
            out.push(d.clone());
            changed = true;
        }
    }
    changed.then_some(out)
}

/// The existing entry `step_drivers` drops for an immutable change of one
/// of the `install` entries (what to restore if the re-add fails).
fn replaced_entry(existing: &[CSINodeDriver], install: &[CSINodeDriver]) -> Option<CSINodeDriver> {
    existing
        .iter()
        .find(|e| {
            !is_builtin_driver(&e.name)
                && install
                    .iter()
                    .any(|d| d.name == e.name && entry_diff(e, d) == EntryDiff::Immutable)
        })
        .cloned()
}

/// Makes `meta` carry an owner reference to `node` (dropping a `Node`
/// reference of the same name with a stale UID, keeping every other
/// reference); `false` when already present.
fn ensure_node_owner(meta: &mut ObjectMeta, node: &Node) -> bool {
    let (name, uid) = (&node.metadata.name, &node.metadata.uid);
    if uid.is_empty() {
        return false;
    }
    let is_node_ref = |r: &OwnerReference| r.kind == "Node" && r.api_version == "v1";
    if meta
        .owner_references
        .iter()
        .any(|r| is_node_ref(r) && &r.name == name && &r.uid == uid)
    {
        return false;
    }
    meta.owner_references
        .retain(|r| !(is_node_ref(r) && &r.name == name));
    meta.owner_references.push(OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Node".to_owned(),
        name: name.clone(),
        uid: uid.clone(),
        ..OwnerReference::default()
    });
    true
}

/// What an install changed on the `Node`, to revert it if the `CSINode`
/// write then fails.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct NodeMetaUndo {
    /// The driver's `nodeid` annotation value before the install.
    prior_id: Option<Value>,
    /// The node id the install wrote.
    written_id: String,
    /// Labels the install added (absent before).
    added_labels: BTreeMap<String, String>,
}

/// A `Node` metadata change for one driver.
#[derive(Clone, Copy, Debug)]
pub(crate) enum NodeMetaOp<'a> {
    /// Topology labels + `nodeid` annotation entry for a candidate.
    Install {
        name: &'a str,
        node_id: &'a str,
        topology: &'a BTreeMap<String, String>,
    },
    /// Drops the driver's `nodeid` annotation entry (labels stay).
    Remove { name: &'a str },
    /// Undoes an [`Self::Install`] whose `CSINode` write failed, where the
    /// values it wrote are still in place.
    Revert {
        name: &'a str,
        undo: &'a NodeMetaUndo,
    },
}

/// Applies `op` to `meta`'s labels / annotations; `Ok(None)` when nothing
/// changes, otherwise what an install changed. Only the driver's own
/// `nodeid` key is touched: every other key keeps its (arbitrary JSON)
/// value. A topology segment whose label already carries another value is
/// an error (upstream "detected topology value collision"), and so is a
/// `nodeid` annotation that is not a JSON object (left as is); `meta` is
/// unchanged then.
pub(crate) fn apply_node_meta(
    meta: &mut ObjectMeta,
    op: NodeMetaOp<'_>,
) -> Result<Option<NodeMetaUndo>, String> {
    let mut ids = node_id_map(meta)?;
    let undo = match op {
        NodeMetaOp::Install {
            name,
            node_id,
            topology,
        } => install_meta(meta, &mut ids, name, node_id, topology)?,
        NodeMetaOp::Remove { name } => ids.remove(name).map(|_| NodeMetaUndo::default()),
        NodeMetaOp::Revert { name, undo } => revert_meta(meta, &mut ids, name, undo),
    };
    let Some(undo) = undo else {
        return Ok(None);
    };
    if ids.is_empty() {
        if let Some(a) = meta.annotations.as_mut() {
            a.remove(ANN_NODE_ID);
        }
    } else {
        let json = serde_json::to_string(&ids).map_err(|e| format!("encode {ANN_NODE_ID}: {e}"))?;
        meta.annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(ANN_NODE_ID.to_owned(), json);
    }
    Ok(Some(undo))
}

/// [`NodeMetaOp::Install`]: labels are only added (a collision is an error
/// before anything changes), the driver's id is set in `ids`.
fn install_meta(
    meta: &mut ObjectMeta,
    ids: &mut Map<String, Value>,
    name: &str,
    node_id: &str,
    topology: &BTreeMap<String, String>,
) -> Result<Option<NodeMetaUndo>, String> {
    let labels = meta.labels.as_ref();
    let mut added = BTreeMap::new();
    for (k, v) in topology {
        match labels.and_then(|l| l.get(k)) {
            Some(old) if old != v => return Err(topology_collision(name, k, v, old)),
            Some(_) => {}
            None => {
                added.insert(k.clone(), v.clone());
            }
        }
    }
    let prior_id = ids.get(name).cloned();
    let want = Value::String(node_id.to_owned());
    if added.is_empty() && prior_id.as_ref() == Some(&want) {
        return Ok(None);
    }
    if !added.is_empty() {
        meta.labels
            .get_or_insert_with(BTreeMap::new)
            .extend(added.clone());
    }
    ids.insert(name.to_owned(), want);
    Ok(Some(NodeMetaUndo {
        prior_id,
        written_id: node_id.to_owned(),
        added_labels: added,
    }))
}

/// [`NodeMetaOp::Revert`]: restores the prior id and drops the added labels
/// where the install's values are still in place.
fn revert_meta(
    meta: &mut ObjectMeta,
    ids: &mut Map<String, Value>,
    name: &str,
    undo: &NodeMetaUndo,
) -> Option<NodeMetaUndo> {
    let written = Value::String(undo.written_id.clone());
    let mut changed = false;
    if ids.get(name) == Some(&written) {
        match &undo.prior_id {
            Some(prior) if prior != &written => {
                ids.insert(name.to_owned(), prior.clone());
                changed = true;
            }
            Some(_) => {}
            None => {
                ids.remove(name);
                changed = true;
            }
        }
    }
    if let Some(labels) = meta.labels.as_mut() {
        for (k, v) in &undo.added_labels {
            if labels.get(k) == Some(v) {
                labels.remove(k);
                changed = true;
            }
        }
    }
    changed.then(NodeMetaUndo::default)
}

/// The parsed `nodeid` annotation (empty when absent).
fn node_id_map(meta: &ObjectMeta) -> Result<Map<String, Value>, String> {
    let Some(raw) = meta.annotations.as_ref().and_then(|a| a.get(ANN_NODE_ID)) else {
        return Ok(Map::new());
    };
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(malformed_node_id_annotation(raw)),
    }
}

#[cold]
#[inline(never)]
fn malformed_node_id_annotation(raw: &str) -> String {
    format!("Node annotation {ANN_NODE_ID} is not a JSON object ({raw:?}); left unchanged")
}

#[cold]
#[inline(never)]
fn topology_collision(driver: &str, key: &str, want: &str, have: &str) -> String {
    format!(
        "topology label {key}={want:?} of CSI driver {driver} collides with the node's existing value {have:?}"
    )
}

/// `nodeid` annotation keys of `meta` (empty if absent or malformed).
fn node_id_annotation_keys(meta: &ObjectMeta) -> BTreeSet<String> {
    node_id_map(meta).map_or_else(|_| BTreeSet::new(), |m| m.keys().cloned().collect())
}

// ---------------------------------------------------------------- API writes

/// A failed sync operation.
#[derive(Debug)]
pub struct SyncError(Box<SyncErrorInner>);

#[derive(Debug)]
struct SyncErrorInner {
    message: String,
    transient: bool,
}

const _: () = assert!(core::mem::size_of::<SyncError>() <= 24);

impl SyncError {
    /// Human-readable reason.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Whether retrying may succeed (API unavailable, conflicts exhausted,
    /// `Node` not registered yet) rather than a definite rejection.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        self.0.transient
    }

    /// The registration-handshake status reported to the plugin.
    #[must_use]
    pub fn to_status(&self) -> Status {
        let code = if self.is_transient() {
            Code::Unavailable
        } else {
            Code::FailedPrecondition
        };
        Status::new(code, self.message())
    }
}

impl core::fmt::Display for SyncError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

#[cold]
#[inline(never)]
fn sync_err(transient: bool, message: impl Into<String>) -> SyncError {
    SyncError(Box::new(SyncErrorInner {
        message: message.into(),
        transient,
    }))
}

/// A definite rejection (validation, authorization, `NodeRestriction`,
/// payload too large) that retrying the same request cannot change.
/// Everything else (`409 Conflict` / `AlreadyExists`, `404` of a
/// concurrently deleted object, `429`, `5xx`, transport errors) is retried
/// after a re-read.
fn is_definite(e: &ClientError) -> bool {
    e.status()
        .is_some_and(|s| matches!(s.code, 400 | 401 | 403 | 413 | 422))
}

#[cold]
#[inline(never)]
fn api_err(what: &str, e: &ClientError) -> SyncError {
    sync_err(!is_definite(e), format!("{what}: {e}"))
}

/// Exponential write backoff; `false` once `attempt` exhausted the budget.
async fn write_backoff(attempt: &mut u32) -> bool {
    *attempt += 1;
    if *attempt >= WRITE_ATTEMPTS {
        return false;
    }
    let shift = (*attempt - 1).min(8);
    let delay = WRITE_BACKOFF_INITIAL
        .saturating_mul(1 << shift)
        .min(WRITE_BACKOFF_MAX);
    tokio::time::sleep(delay).await;
    true
}

/// One `CSINode` read-modify-write step.
struct CsiStep {
    wrote: bool,
    /// The entry this step dropped for an immutable change.
    replaced: Option<CSINodeDriver>,
}

struct SyncInner<C> {
    client: C,
    ctx: RequestContext,
    node: String,
    registry: CsiPluginRegistry,
    /// Serializes operations so the loop's removal of a driver re-checks
    /// the registry / pending candidates after a concurrent install.
    op: AsyncMutex<()>,
    /// Candidates the hook is publishing (or published and the watcher is
    /// about to commit): never removed meanwhile.
    pending: Mutex<BTreeMap<String, Instant>>,
}

impl<C> SyncInner<C> {
    fn pending(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Instant>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `name` must not be unpublished: registered, or a candidate
    /// being published.
    fn is_held(&self, name: &str) -> bool {
        if self.registry.get(name).is_some() {
            return true;
        }
        let mut pending = self.pending();
        pending.retain(|_, since| since.elapsed() < PENDING_GRACE);
        pending.contains_key(name)
    }
}

/// Marks a candidate pending for the duration of the hook; dropped without
/// [`Self::keep`] (failure, timeout, cancellation) it unmarks it.
struct PendingGuard<C> {
    inner: Arc<SyncInner<C>>,
    name: String,
    keep: bool,
}

impl<C> PendingGuard<C> {
    fn new(inner: &Arc<SyncInner<C>>, name: &str) -> Self {
        inner.pending().insert(name.to_owned(), Instant::now());
        Self {
            inner: Arc::clone(inner),
            name: name.to_owned(),
            keep: false,
        }
    }

    /// Published: stays pending until the watcher commits it.
    fn keep(mut self) {
        self.keep = true;
    }
}

impl<C> Drop for PendingGuard<C> {
    fn drop(&mut self) {
        if !self.keep {
            self.inner.pending().remove(&self.name);
        }
    }
}

/// Synchronizes a [`CsiPluginRegistry`] into this node's `CSINode` (see the
/// module docs). Cheap to clone.
pub struct CsiNodeSync<C> {
    inner: Arc<SyncInner<C>>,
}

impl<C> Clone for CsiNodeSync<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C> core::fmt::Debug for CsiNodeSync<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CsiNodeSync")
            .field("node", &self.inner.node)
            .finish_non_exhaustive()
    }
}

impl<S> CsiNodeSync<AuditingLoopback<S>>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    /// Sync of `registry` into `CSINode/<node>` through the server's
    /// in-process loopback as `system:node:<node>`. Only the loopback is
    /// accepted: it authorizes and admits each request as the identity in
    /// its request context, whereas a remote client would authenticate with
    /// its own (possibly cluster-admin) credentials and escape the
    /// node-scoped Node authorizer / `NodeRestriction` checks.
    ///
    /// # Errors
    /// `node` is not a valid identity component.
    pub fn for_loopback(
        client: AuditingLoopback<S>,
        node: &str,
        registry: CsiPluginRegistry,
    ) -> Result<Self, String> {
        Self::new(client, node, registry)
    }
}

impl<C> CsiNodeSync<C>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    /// Sync through `client`, which must take the caller identity from the
    /// request context (see [`CsiNodeSync::for_loopback`]); crate-internal
    /// so tests can wrap the loopback.
    pub(crate) fn new(client: C, node: &str, registry: CsiPluginRegistry) -> Result<Self, String> {
        let identity = Identity::node(node).map_err(|e| format!("CSINode sync identity: {e}"))?;
        Ok(Self {
            inner: Arc::new(SyncInner {
                client,
                ctx: RequestContext::new(identity),
                node: node.to_owned(),
                registry,
                op: AsyncMutex::new(()),
                pending: Mutex::new(BTreeMap::new()),
            }),
        })
    }

    /// The node name.
    #[must_use]
    pub fn node(&self) -> &str {
        &self.inner.node
    }

    /// The registration hook to install on the plugin watcher.
    #[must_use]
    pub fn hook(&self) -> Arc<dyn RegistrationHook> {
        Arc::new(self.clone())
    }

    /// This node's `Node` (`None` when not registered).
    async fn get_node(&self) -> Result<Option<Node>, SyncError> {
        match Box::pin(self.inner.client.get_typed::<Kube<Node>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &GetOptions::default(),
        ))
        .await
        {
            Ok(n) => Ok(Some(n.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(api_err("get Node", &e)),
        }
    }

    /// This node's `Node`; not registered yet is a transient failure (the
    /// kubelet registers it shortly).
    async fn require_node(&self) -> Result<Node, SyncError> {
        self.get_node().await?.ok_or_else(|| {
            sync_err(
                true,
                format!("Node {} is not registered yet", self.inner.node),
            )
        })
    }

    async fn get_csi_node(&self) -> Result<Option<CSINode>, SyncError> {
        match Box::pin(self.inner.client.get_typed::<Kube<CSINode>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &GetOptions::default(),
        ))
        .await
        {
            Ok(c) => Ok(Some(c.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(api_err("get CSINode", &e)),
        }
    }

    async fn put_csi_node(&self, obj: CSINode) -> Result<(), SyncError> {
        let obj = Kube::new(obj);
        Box::pin(
            self.inner
                .client
                .update_typed(&self.inner.ctx, &obj, &UpdateOptions::default()),
        )
        .await
        .map(drop)
        .map_err(|e| api_err("update CSINode", &e))
    }

    /// Read-modify-write of the `Node` labels / annotations for `op`,
    /// retrying transient failures. `Ok(Some(_))` when a write happened.
    async fn update_node_meta(
        &self,
        op: NodeMetaOp<'_>,
    ) -> Result<Option<NodeMetaUndo>, SyncError> {
        let mut attempt = 0;
        loop {
            match Box::pin(self.node_meta_step(op)).await {
                Err(e) if e.is_transient() => {
                    if !write_backoff(&mut attempt).await {
                        return Err(e);
                    }
                }
                other => return other,
            }
        }
    }

    async fn node_meta_step(&self, op: NodeMetaOp<'_>) -> Result<Option<NodeMetaUndo>, SyncError> {
        let node = match op {
            NodeMetaOp::Install { .. } => Some(self.require_node().await?),
            // Nothing to remove from / revert on a Node that does not exist.
            NodeMetaOp::Remove { .. } | NodeMetaOp::Revert { .. } => self.get_node().await?,
        };
        let Some(mut node) = node else {
            return Ok(None);
        };
        let Some(undo) = apply_node_meta(&mut node.metadata, op).map_err(|m| sync_err(false, m))?
        else {
            return Ok(None);
        };
        let size = validate_annotations(
            node.metadata.annotations.as_ref(),
            &FieldPath::new("metadata").child("annotations"),
        );
        if !size.is_empty() {
            return Err(sync_err(
                false,
                format!(
                    "Node {} annotations would be invalid: {size}",
                    self.inner.node
                ),
            ));
        }
        let obj = Kube::new(node);
        Box::pin(
            self.inner
                .client
                .update_typed(&self.inner.ctx, &obj, &UpdateOptions::default()),
        )
        .await
        .map_err(|e| api_err("update Node", &e))?;
        Ok(Some(undo))
    }

    /// Converges `CSINode.spec.drivers` through [`step_drivers`] (creating
    /// the object when absent), retrying transient failures and conflicts.
    /// When an immutable change removed the previous entry and the re-add
    /// then fails, the previous entry is restored (best effort).
    /// `Ok(true)` when a write happened.
    async fn update_csi_node(
        &self,
        install: &[CSINodeDriver],
        remove: &BTreeSet<String>,
    ) -> Result<bool, SyncError> {
        let mut attempt = 0;
        let mut steps = 0;
        let mut replaced: Option<CSINodeDriver> = None;
        let result = loop {
            match Box::pin(self.csi_node_step(install, remove)).await {
                Ok(step) if !step.wrote => break Ok(steps > 0),
                // An immutable change takes a second step: re-read, go on.
                Ok(step) => {
                    if replaced.is_none() {
                        replaced = step.replaced;
                    }
                    steps += 1;
                    if steps > MAX_CSI_NODE_STEPS {
                        break Err(sync_err(
                            true,
                            "CSINode did not converge (concurrently rewritten)",
                        ));
                    }
                }
                Err(e) if e.is_transient() => {
                    if !write_backoff(&mut attempt).await {
                        break Err(e);
                    }
                }
                Err(e) => break Err(e),
            }
        };
        if let (Err(_), Some(prev)) = (&result, replaced) {
            if let Err(e) = Box::pin(self.restore_csi_node_entry(&prev)).await {
                log::warn(
                    "csi-node-sync",
                    "restore_failed",
                    format!(
                        "node={} driver={} error={}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(&prev.name),
                        log::quote_value(e.message())
                    ),
                );
            }
        }
        result
    }

    /// One `GET` + [`step_drivers`] (+ `Node` owner reference) + `PUT` (or
    /// `POST`).
    async fn csi_node_step(
        &self,
        install: &[CSINodeDriver],
        remove: &BTreeSet<String>,
    ) -> Result<CsiStep, SyncError> {
        if let Some(mut existing) = self.get_csi_node().await? {
            let node = self.get_node().await?;
            let drivers = existing.spec.drivers.as_deref().unwrap_or_default();
            let replaced = replaced_entry(drivers, install);
            let next = step_drivers(drivers, install, remove);
            let owner_fixed = node
                .as_ref()
                .is_some_and(|n| ensure_node_owner(&mut existing.metadata, n));
            if next.is_none() && !owner_fixed {
                return Ok(CsiStep {
                    wrote: false,
                    replaced: None,
                });
            }
            let replaced = next.as_ref().and(replaced);
            if let Some(next) = next {
                existing.spec.drivers = Some(next);
            }
            Box::pin(self.put_csi_node(existing)).await?;
            return Ok(CsiStep {
                wrote: true,
                replaced,
            });
        }
        let Some(drivers) = step_drivers(&[], install, remove) else {
            return Ok(CsiStep {
                wrote: false,
                replaced: None,
            });
        };
        let node = self.require_node().await?;
        let obj = Kube::new(new_csi_node(&node, drivers));
        Box::pin(
            self.inner
                .client
                .create_typed(&self.inner.ctx, &obj, &CreateOptions::default()),
        )
        .await
        .map_err(|e| api_err("create CSINode", &e))?;
        Ok(CsiStep {
            wrote: true,
            replaced: None,
        })
    }

    /// Re-adds `prev` unless an entry of its name is present again.
    async fn restore_csi_node_entry(&self, prev: &CSINodeDriver) -> Result<(), SyncError> {
        let mut attempt = 0;
        loop {
            match Box::pin(self.restore_step(prev)).await {
                Err(e) if e.is_transient() => {
                    if !write_backoff(&mut attempt).await {
                        return Err(e);
                    }
                }
                other => return other,
            }
        }
    }

    async fn restore_step(&self, prev: &CSINodeDriver) -> Result<(), SyncError> {
        let Some(mut c) = self.get_csi_node().await? else {
            return Ok(());
        };
        let drivers = c.spec.drivers.get_or_insert_with(Vec::new);
        if drivers.iter().any(|d| d.name == prev.name) {
            return Ok(());
        }
        drivers.push(prev.clone());
        Box::pin(self.put_csi_node(c)).await
    }

    /// Validates, then publishes one external driver (`Node` metadata,
    /// then its `CSINode` entry); on a `CSINode` failure the `Node` changes
    /// of this install are reverted (best effort). `Ok(true)` when
    /// something was written.
    ///
    /// # Errors
    /// Invalid candidates (nothing written), topology collisions, API
    /// failures.
    pub async fn install(&self, driver: &RegisteredCsiDriver) -> Result<bool, SyncError> {
        validate_candidate(&self.inner.node, driver)?;
        let _op = self.inner.op.lock().await;
        let undo = Box::pin(self.update_node_meta(NodeMetaOp::Install {
            name: &driver.name,
            node_id: &driver.node_id,
            topology: &driver.topology,
        }))
        .await?;
        let entry = [driver.to_csi_node_driver()];
        match Box::pin(self.update_csi_node(&entry, &BTreeSet::new())).await {
            Ok(wrote) => Ok(wrote || undo.is_some()),
            Err(e) => {
                if let Some(undo) = undo {
                    let revert = NodeMetaOp::Revert {
                        name: &driver.name,
                        undo: &undo,
                    };
                    if let Err(re) = Box::pin(self.update_node_meta(revert)).await {
                        log::warn(
                            "csi-node-sync",
                            "revert_failed",
                            format!(
                                "node={} driver={} error={}",
                                log::quote_value(&self.inner.node),
                                log::quote_value(&driver.name),
                                log::quote_value(re.message())
                            ),
                        );
                    }
                }
                Err(e)
            }
        }
    }

    /// Removes an external driver that is not registered (any more) from
    /// `CSINode` and the `nodeid` annotation. A driver that is registered
    /// (or being published) by the time the operation runs is left alone
    /// (`Ok(false)`).
    ///
    /// # Errors
    /// API failures; a malformed `nodeid` annotation.
    pub async fn uninstall(&self, name: &str) -> Result<bool, SyncError> {
        if is_builtin_driver(name) {
            return Ok(false);
        }
        let _op = self.inner.op.lock().await;
        if self.inner.is_held(name) {
            return Ok(false);
        }
        let remove = BTreeSet::from([name.to_owned()]);
        let entry = Box::pin(self.update_csi_node(&[], &remove)).await?;
        let meta = Box::pin(self.update_node_meta(NodeMetaOp::Remove { name })).await?;
        Ok(entry || meta.is_some())
    }

    /// External drivers published on `CSINode` / the `nodeid` annotation
    /// that are neither registered nor being published.
    async fn unregistered_published(&self) -> Result<BTreeSet<String>, SyncError> {
        let mut names: BTreeSet<String> = self
            .get_csi_node()
            .await?
            .and_then(|c| c.spec.drivers)
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.name)
            .collect();
        if let Some(node) = self.get_node().await? {
            names.extend(node_id_annotation_keys(&node.metadata));
        }
        names.retain(|n| !is_builtin_driver(n) && !self.inner.is_held(n));
        Ok(names)
    }

    /// One convergence pass: installs every registered external driver,
    /// removes `removals` (and, with `prune`, every unregistered external
    /// driver still published; pass `prune` only while the watcher is
    /// settled). Returns the per-driver errors (`""` keys global failures);
    /// successfully removed names leave `removals`.
    pub async fn pass(
        &self,
        prune: bool,
        removals: &mut BTreeSet<String>,
    ) -> BTreeMap<String, SyncError> {
        let mut errors = BTreeMap::new();
        for name in self.inner.registry.names() {
            if is_builtin_driver(&name) {
                continue;
            }
            let Some(driver) = self.inner.registry.get(&name) else {
                continue;
            };
            match Box::pin(self.install(&driver)).await {
                Ok(true) => log::info(
                    "csi-node-sync",
                    "driver_installed",
                    format!(
                        "node={} driver={}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(&name)
                    ),
                ),
                Ok(false) => {}
                Err(e) => {
                    errors.insert(name, e);
                }
            }
        }
        if prune {
            match self.unregistered_published().await {
                Ok(stale) => removals.extend(stale),
                Err(e) => {
                    errors.insert(String::new(), e);
                }
            }
        }
        for name in std::mem::take(removals) {
            match Box::pin(self.uninstall(&name)).await {
                Ok(wrote) => {
                    if wrote {
                        log::info(
                            "csi-node-sync",
                            "driver_uninstalled",
                            format!(
                                "node={} driver={}",
                                log::quote_value(&self.inner.node),
                                log::quote_value(&name)
                            ),
                        );
                    }
                }
                Err(e) => {
                    // Kept for the next pass.
                    removals.insert(name.clone());
                    errors.insert(name, e);
                }
            }
        }
        errors
    }

    /// Convergence loop (see the module docs): runs until aborted.
    /// `settled` is the watcher's
    /// [`settled`](rk_csi_node::PluginWatcherHandle::settled) flag: pruning
    /// only happens while it is `true`.
    pub async fn run(self, mut settled: watch::Receiver<bool>) {
        let mut events = self.inner.registry.subscribe();
        let mut removals = BTreeSet::new();
        let mut reported: BTreeMap<String, String> = BTreeMap::new();
        let mut backoff = PASS_RETRY_INITIAL;
        let mut settled_open = true;
        loop {
            let prune = *settled.borrow_and_update();
            let errors = Box::pin(self.pass(prune, &mut removals)).await;
            self.report(&errors, &mut reported);
            let wait = if errors.is_empty() {
                backoff = PASS_RETRY_INITIAL;
                RESYNC
            } else {
                let w = backoff;
                backoff = (backoff * 2).min(PASS_RETRY_MAX);
                w.min(RESYNC)
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                ev = events.recv() => match ev {
                    Ok(ev) => self.observe(ev, &mut removals),
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                changed = settled.changed(), if settled_open => {
                    settled_open = changed.is_ok();
                }
            }
            // Coalesce a burst of registry changes into the next pass.
            while let Ok(ev) = events.try_recv() {
                self.observe(ev, &mut removals);
            }
        }
    }

    fn observe(&self, ev: RegistryEvent, removals: &mut BTreeSet<String>) {
        match ev {
            // Committed: no longer needs the pending protection.
            RegistryEvent::Registered(name) => {
                self.inner.pending().remove(&name);
            }
            RegistryEvent::Deregistered(name) => {
                removals.insert(name);
            }
        }
    }

    /// Logs each distinct failure once (and its recovery).
    fn report(
        &self,
        errors: &BTreeMap<String, SyncError>,
        reported: &mut BTreeMap<String, String>,
    ) {
        for (driver, e) in errors {
            if reported.get(driver).map(String::as_str) != Some(e.message()) {
                log::warn(
                    "csi-node-sync",
                    "sync_failed",
                    format!(
                        "node={} driver={} transient={} error={}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(driver),
                        e.is_transient(),
                        log::quote_value(e.message())
                    ),
                );
                reported.insert(driver.clone(), e.message().to_owned());
            }
        }
        reported.retain(|driver, _| {
            let still = errors.contains_key(driver);
            if !still {
                log::info(
                    "csi-node-sync",
                    "sync_recovered",
                    format!(
                        "node={} driver={}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(driver)
                    ),
                );
            }
            still
        });
    }
}

impl<C> RegistrationHook for CsiNodeSync<C>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    fn before_commit(&self, candidate: Arc<RegisteredCsiDriver>) -> HookFuture {
        let sync = self.clone();
        Box::pin(async move {
            let pending = PendingGuard::new(&sync.inner, &candidate.name);
            match Box::pin(sync.install(&candidate)).await {
                Ok(_) => {
                    pending.keep();
                    Ok(())
                }
                Err(e) => {
                    log::warn(
                        "csi-node-sync",
                        "register_failed",
                        format!(
                            "node={} driver={} transient={} error={}",
                            log::quote_value(sync.node()),
                            log::quote_value(&candidate.name),
                            e.is_transient(),
                            log::quote_value(e.message())
                        ),
                    );
                    Err(e.to_status())
                }
            }
        })
    }
}

/// A new `CSINode` for `node` (owned by it: garbage-collected with the
/// `Node`, like the kubelet's).
fn new_csi_node(node: &Node, drivers: Vec<CSINodeDriver>) -> CSINode {
    let mut metadata = ObjectMeta {
        name: node.metadata.name.clone(),
        ..ObjectMeta::default()
    };
    ensure_node_owner(&mut metadata, node);
    CSINode {
        type_meta: TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "CSINode".to_owned(),
        },
        metadata,
        spec: CSINodeSpec {
            drivers: Some(drivers),
        },
        ..CSINode::default()
    }
}

#[cfg(test)]
mod server_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::too_many_lines)]

    use std::path::PathBuf;

    use rk_api_storage::VolumeNodeResources;
    use rk_csi_node::{CsiNodeClient, NodeCapabilities};

    use super::*;

    const BUILTIN: &str = rk_csi_local::DRIVER_NAME;

    fn drv(name: &str, id: &str, keys: &[&str], count: Option<i32>) -> CSINodeDriver {
        CSINodeDriver {
            name: name.to_owned(),
            node_id: id.to_owned(),
            topology_keys: (!keys.is_empty())
                .then(|| keys.iter().map(|k| (*k).to_owned()).collect()),
            allocatable: count.map(|c| Box::new(VolumeNodeResources { count: Some(c) })),
        }
    }

    fn none() -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn candidate(name: &str, node_id: &str, topology: &[(&str, &str)]) -> RegisteredCsiDriver {
        RegisteredCsiDriver {
            name: name.to_owned(),
            endpoint: PathBuf::from("/nonexistent/csi.sock"),
            registration_socket: PathBuf::from("/nonexistent/reg.sock"),
            supported_versions: vec!["1.0.0".to_owned()],
            vendor_version: String::new(),
            node_id: node_id.to_owned(),
            max_volumes_per_node: Some(4),
            topology: topology
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            capabilities: NodeCapabilities::NONE,
            client: CsiNodeClient::new("/nonexistent/csi.sock", Duration::from_secs(1)),
        }
    }

    #[test]
    fn install_adds_the_exact_entry_and_keeps_builtin_and_others() {
        let existing = [
            drv(BUILTIN, "n1", &[], None),
            drv("b.csi", "b-id", &[], None),
        ];
        let want = drv("seaweedfs-csi-driver", "n1", &["zone"], Some(7));
        let next = step_drivers(&existing, &[want.clone()], &none()).expect("changed");
        assert_eq!(
            next,
            [existing[0].clone(), existing[1].clone(), want.clone()]
        );
        // Converged: no further write.
        assert!(step_drivers(&next, &[want], &none()).is_none());
    }

    #[test]
    fn builtin_entries_are_never_installed_changed_or_removed() {
        let existing = [drv(BUILTIN, "n1", &[], None)];
        let forged = drv(BUILTIN, "evil", &["x"], Some(1));
        assert!(step_drivers(&existing, &[forged.clone()], &none()).is_none());
        let remove = BTreeSet::from([BUILTIN.to_owned()]);
        assert!(step_drivers(&existing, &[], &remove).is_none());
        // Not even created on an empty object.
        assert!(step_drivers(&[], &[forged], &remove).is_none());
    }

    #[test]
    fn remove_drops_only_the_named_external_driver() {
        let existing = [
            drv("a.csi", "a", &[], None),
            drv(BUILTIN, "n1", &[], None),
            drv("b.csi", "b", &[], None),
        ];
        let remove = BTreeSet::from(["a.csi".to_owned(), "gone.csi".to_owned()]);
        let next = step_drivers(&existing, &[], &remove).expect("changed");
        assert_eq!(next, [existing[1].clone(), existing[2].clone()]);
        assert!(step_drivers(&next, &[], &remove).is_none());
    }

    #[test]
    fn allocatable_changes_in_place_and_key_order_is_not_a_change() {
        let existing = [drv("a.csi", "a", &["k2", "k1"], Some(3))];
        // Same key set in another order, same allocatable: converged.
        assert!(
            step_drivers(
                &existing,
                &[drv("a.csi", "a", &["k1", "k2"], Some(3))],
                &none()
            )
            .is_none()
        );
        let next = step_drivers(
            &existing,
            &[drv("a.csi", "a", &["k1", "k2"], Some(9))],
            &none(),
        )
        .expect("allocatable changed");
        // Kept verbatim except allocatable (the stored key order survives,
        // which `ValidateCSINodeUpdate` compares as a slice).
        assert_eq!(next, [drv("a.csi", "a", &["k2", "k1"], Some(9))]);
        assert!(replaced_entry(&existing, &[drv("a.csi", "a", &["k1", "k2"], Some(9))]).is_none());
    }

    #[test]
    fn immutable_change_is_split_into_remove_then_add() {
        let existing = [
            drv(BUILTIN, "n1", &[], None),
            drv("a.csi", "old-id", &[], None),
        ];
        let want = drv("a.csi", "new-id", &["zone"], None);
        assert_eq!(
            replaced_entry(&existing, &[want.clone()]),
            Some(existing[1].clone()),
            "the entry to restore if the re-add fails"
        );
        let step1 = step_drivers(&existing, &[want.clone()], &none()).expect("step 1");
        assert_eq!(step1, [existing[0].clone()], "removed first");
        // Every step passes the update validation against its predecessor.
        let mk = |d: &[CSINodeDriver]| CSINode {
            metadata: ObjectMeta {
                name: "n1".to_owned(),
                resource_version: "1".to_owned(),
                ..ObjectMeta::default()
            },
            spec: CSINodeSpec {
                drivers: Some(d.to_vec()),
            },
            ..CSINode::default()
        };
        assert!(
            rk_api_storage::validation::validate_csi_node_update(&mk(&step1), &mk(&existing))
                .is_empty()
        );
        let step2 = step_drivers(&step1, &[want.clone()], &none()).expect("step 2");
        assert_eq!(step2, [existing[0].clone(), want.clone()]);
        assert!(
            rk_api_storage::validation::validate_csi_node_update(&mk(&step2), &mk(&step1))
                .is_empty()
        );
        assert!(step_drivers(&step2, &[want], &none()).is_none());
    }

    #[test]
    fn node_meta_labels_topology_tracks_node_ids_and_reverts() {
        let mut meta = ObjectMeta {
            labels: Some(BTreeMap::from([(
                "kubernetes.io/hostname".to_owned(),
                "n1".to_owned(),
            )])),
            ..ObjectMeta::default()
        };
        let topo = BTreeMap::from([("topology.example.com/zone".to_owned(), "z1".to_owned())]);
        let empty = BTreeMap::new();
        let a = NodeMetaOp::Install {
            name: "a.csi",
            node_id: "id-a",
            topology: &topo,
        };
        let b = NodeMetaOp::Install {
            name: "b.csi",
            node_id: "id-b",
            topology: &empty,
        };
        let undo_a = apply_node_meta(&mut meta, a).unwrap().expect("changed");
        assert_eq!(undo_a.prior_id, None);
        assert_eq!(undo_a.added_labels, topo);
        assert!(apply_node_meta(&mut meta, b).unwrap().is_some());
        assert!(
            apply_node_meta(&mut meta, a).unwrap().is_none(),
            "idempotent"
        );
        let labels = meta.labels.clone().unwrap();
        assert_eq!(
            labels.get("topology.example.com/zone").map(String::as_str),
            Some("z1")
        );
        assert_eq!(
            labels.get("kubernetes.io/hostname").map(String::as_str),
            Some("n1")
        );
        let ann = meta.annotations.clone().unwrap();
        assert_eq!(
            ann.get(ANN_NODE_ID).map(String::as_str),
            Some(r#"{"a.csi":"id-a","b.csi":"id-b"}"#)
        );
        // Collision: nothing changes.
        let other = BTreeMap::from([("topology.example.com/zone".to_owned(), "z2".to_owned())]);
        let c = NodeMetaOp::Install {
            name: "c.csi",
            node_id: "id-c",
            topology: &other,
        };
        let before = meta.clone();
        let err = apply_node_meta(&mut meta, c).unwrap_err();
        assert!(err.contains("collides"), "{err}");
        assert_eq!(meta, before);
        // A re-install of `a` with a new id, then reverted: the prior id is back.
        let a2 = NodeMetaOp::Install {
            name: "a.csi",
            node_id: "id-a2",
            topology: &topo,
        };
        let undo_a2 = apply_node_meta(&mut meta, a2).unwrap().expect("changed");
        assert_eq!(undo_a2.prior_id, Some(Value::String("id-a".to_owned())));
        assert!(undo_a2.added_labels.is_empty());
        let revert = NodeMetaOp::Revert {
            name: "a.csi",
            undo: &undo_a2,
        };
        assert!(apply_node_meta(&mut meta, revert).unwrap().is_some());
        assert_eq!(meta, before);
        // Reverting the first install drops its id and the label it added.
        let revert_a = NodeMetaOp::Revert {
            name: "a.csi",
            undo: &undo_a,
        };
        assert!(apply_node_meta(&mut meta, revert_a).unwrap().is_some());
        assert!(
            !meta
                .labels
                .as_ref()
                .unwrap()
                .contains_key("topology.example.com/zone")
        );
        assert_eq!(
            node_id_annotation_keys(&meta),
            BTreeSet::from(["b.csi".to_owned()])
        );
        // Removal drops only that entry.
        assert!(
            apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "a.csi" })
                .unwrap()
                .is_none()
        );
        assert!(
            apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "b.csi" })
                .unwrap()
                .is_some()
        );
        assert!(
            meta.annotations
                .as_ref()
                .is_some_and(|a| !a.contains_key(ANN_NODE_ID))
        );
    }

    /// Astra R1 P2-1: unrelated `nodeid` keys keep their arbitrary JSON
    /// values; a non-object annotation is an error and left untouched.
    #[test]
    fn node_id_annotation_preserves_siblings_and_refuses_malformed() {
        let sibling = r#"{"keep.csi":"k","weird":{"nested":[1,2]},"num":7}"#;
        let mut meta = ObjectMeta {
            annotations: Some(BTreeMap::from([(
                ANN_NODE_ID.to_owned(),
                sibling.to_owned(),
            )])),
            ..ObjectMeta::default()
        };
        let empty = BTreeMap::new();
        let install = NodeMetaOp::Install {
            name: "a.csi",
            node_id: "id-a",
            topology: &empty,
        };
        assert!(apply_node_meta(&mut meta, install).unwrap().is_some());
        let parsed: Value =
            serde_json::from_str(meta.annotations.as_ref().unwrap().get(ANN_NODE_ID).unwrap())
                .unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({"keep.csi":"k","weird":{"nested":[1,2]},"num":7,"a.csi":"id-a"})
        );
        assert!(
            apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "a.csi" })
                .unwrap()
                .is_some()
        );
        let parsed: Value =
            serde_json::from_str(meta.annotations.as_ref().unwrap().get(ANN_NODE_ID).unwrap())
                .unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({"keep.csi":"k","weird":{"nested":[1,2]},"num":7})
        );

        for malformed in ["{not json", "[1,2]", "\"str\""] {
            let mut meta = ObjectMeta {
                annotations: Some(BTreeMap::from([(
                    ANN_NODE_ID.to_owned(),
                    malformed.to_owned(),
                )])),
                ..ObjectMeta::default()
            };
            let before = meta.clone();
            let err = apply_node_meta(&mut meta, install).unwrap_err();
            assert!(err.contains("not a JSON object"), "{err}");
            assert!(apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "a.csi" }).is_err());
            assert_eq!(meta, before, "left unchanged");
            assert!(node_id_annotation_keys(&meta).is_empty());
        }
    }

    /// Astra R1 P1-2 / P2-3: invalid or oversized candidates are refused
    /// before anything is written.
    #[test]
    fn candidates_are_validated_up_front() {
        assert!(
            validate_candidate(
                "n1",
                &candidate("ok.csi", "id", &[("topology.example.com/z", "a")])
            )
            .is_ok()
        );
        let long_id = "x".repeat(257);
        for bad in [
            candidate("ok.csi", &long_id, &[]),
            candidate("ok.csi", "", &[]),
            candidate("Not A Name!", "id", &[]),
            candidate(BUILTIN, "id", &[]),
            candidate("ok.csi", "id", &[("not a key!", "v")]),
            candidate("ok.csi", "id", &[("topology.example.com/z", "bad value!")]),
        ] {
            let err = validate_candidate("n1", &bad).expect_err(&bad.name);
            assert!(!err.is_transient(), "{err}");
        }
        let many: Vec<(String, String)> = (0..=MAX_TOPOLOGY_SEGMENTS)
            .map(|i| (format!("topology.example.com/k{i}"), "v".to_owned()))
            .collect();
        let mut wide = candidate("ok.csi", "id", &[]);
        wide.topology = many.into_iter().collect();
        assert!(validate_candidate("n1", &wide).is_err());
        let mut big = candidate("ok.csi", "id", &[]);
        big.topology = (0..30)
            .map(|i| {
                (
                    format!("t{i}.example.com/{}", "k".repeat(250)),
                    "v".repeat(63),
                )
            })
            .collect();
        assert!(big.topology.len() <= MAX_TOPOLOGY_SEGMENTS);
        let err = validate_candidate("n1", &big).unwrap_err();
        assert!(err.message().contains("bytes of topology"), "{err}");
    }

    #[test]
    fn node_owner_reference_is_reconciled_and_others_kept() {
        let node = Node {
            metadata: ObjectMeta {
                name: "n1".to_owned(),
                uid: "uid-2".to_owned(),
                ..ObjectMeta::default()
            },
            ..Node::default()
        };
        let other = OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Namespace".to_owned(),
            name: "default".to_owned(),
            uid: "ns-uid".to_owned(),
            ..OwnerReference::default()
        };
        let stale = OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: "n1".to_owned(),
            uid: "uid-1".to_owned(),
            ..OwnerReference::default()
        };
        let mut meta = ObjectMeta {
            owner_references: vec![other.clone(), stale],
            ..ObjectMeta::default()
        };
        assert!(ensure_node_owner(&mut meta, &node));
        assert_eq!(meta.owner_references.len(), 2);
        assert_eq!(meta.owner_references[0], other);
        assert_eq!(meta.owner_references[1].uid, "uid-2");
        assert!(!ensure_node_owner(&mut meta, &node), "already present");
    }

    #[test]
    fn sync_error_maps_to_registration_status() {
        let t = sync_err(true, "apiserver unavailable");
        assert_eq!(t.to_status().code(), Code::Unavailable);
        assert!(t.to_status().is_transient());
        let p = sync_err(false, "forbidden");
        assert_eq!(p.to_status().code(), Code::FailedPrecondition);
        assert!(!p.to_status().is_transient());
        assert_eq!(p.to_string(), "forbidden");
    }
}
