//! External CSI drivers → this node's `Node` and `storage.k8s.io/v1`
//! `CSINode` (the kubelet's `nodeInfoManager.InstallCSIDriver` /
//! `UninstallCSIDriver`).
//!
//! Every driver the `rk-csi-node` [`PluginWatcher`](rk_csi_node::PluginWatcher)
//! registers (stock `node-driver-registrar`) is published as a
//! `CSINode.spec.drivers[]` entry (`name`, `nodeID`, `topologyKeys`,
//! `allocatable.count`) and removed again when it deregisters.
//!
//! * **`Node` (F-321).** Like upstream, installing a registration first
//!   writes the `Node`: the driver's `nodeID` into the [`NODE_ID_ANNOTATION`]
//!   JSON map and its `NodeGetInfo` topology segments as labels (what
//!   topology-aware external provisioners look up). A label already present
//!   with another value is a definite error ("topology value collision"),
//!   never an overwrite, and nothing is written. Labels are written only by
//!   an actual registration (upstream `InstallCSIDriver`), never by the
//!   convergence loop: a label an admin removes stays removed until the
//!   driver registers again. Uninstalling removes the driver's `CSINode` entry,
//!   then its annotation entry (the annotation is dropped when empty);
//!   topology labels stay, as upstream (they may be shared with other
//!   drivers). The write is one JSON merge patch of `nodes/status` (what
//!   upstream's `PatchNodeStatus` sends, `metadata` only) that additionally
//!   carries the read `resourceVersion`, so the collision check and the
//!   annotation map are never stale; retried like the `CSINode` writes.
//!   Upstream's legacy `attachable-volumes-csi-<driver>` status cleanup has
//!   nothing to remove here (never written).
//! * **Ownership.** Built-in drivers ([`BUILTIN_DRIVERS`], written by
//!   [`crate::csi_provisioner`]) are never added, changed or removed by a
//!   registration; an external plugin claiming a built-in name is refused.
//!   RC16FC-01-B: a node's CSI host reconciles the built-in entry to its
//!   driver's state ([`CsiNodeSync::with_builtin_driver`]) on every pass:
//!   ready, the canonical entry ([`builtin_driver_step`], the provisioner's
//!   exact entry, drift cleared), so a joined worker of a `--disable-agent`
//!   control plane, where no provisioner runs for the node, lists it too and
//!   heals it; disabled or failed to open, the entry is removed, so a
//!   restart never leaves a stale advertisement. Every write is a
//!   `GET` + merge of only the entry being changed + one `PUT` carrying the
//!   read `resourceVersion` (retried, bounded, on `409 Conflict` and
//!   transient failures), so concurrent writers are never clobbered.
//!   Unrelated `ownerReferences` are preserved; a
//!   `CSINode` missing its `Node` owner reference gets it on the next write.
//! * **Validate first.** A candidate is validated (`ValidateCSINode` of its
//!   entry: driver name, `nodeID` length, topology keys, `allocatable`;
//!   bounded topology) before anything is written. `nodeID` /
//!   `topologyKeys` of a published entry are immutable
//!   (`ValidateCSINodeUpdate`): a registration changing them is refused
//!   (non-transient) and the published entry stays; the plugin has to
//!   deregister (remove its registration socket) and register again.
//! * **Accurate acknowledgement.** The [`RegistrationHook`] runs on the
//!   *candidate* before the watcher commits it into the registry and answers
//!   `NotifyRegistrationStatus`: a driver that cannot be published is never
//!   committed (a working registration it would replace stays in place) and
//!   the plugin is told `plugin_registered: false` with the error.
//! * **Failed registrations are unpublished.** Like upstream
//!   `RegisterPlugin`, which calls `UninstallCSIDriver` when installing
//!   fails, a driver whose registration attempt failed, timed out or was
//!   cancelled, and that has no working registration, is removed (its
//!   `CSINode` entry, then its nodeid entry; labels stay): including what an
//!   earlier attempt or an earlier process lifetime published, and what an
//!   attempt cut short after its `Node` write left behind. Each attempt is
//!   claimed under the operation lock, as a new generation, before its
//!   first read or write, so the removal never depends on the hook future
//!   running to completion, and an older removal finishing meanwhile
//!   retires only its own generation; the loop retries it until done.
//! * **Removal by identity, not by name (F-321 A2-4).** A claim records the
//!   `Node` UID each operation read and the `nodeID`s this sync published
//!   (undo of its own attempts) or found published (recovery of a stale
//!   publication), before each write. A removal, and each of its retries,
//!   rechecks the registration and removes only entries carrying one of
//!   those `nodeID`s on that same `Node`: another writer's replacement
//!   (another `nodeID`, or a same-name `Node` recreated with a new UID)
//!   stays.
//! * **Convergence.** A background loop re-applies the registered drivers on
//!   every registry change and every [`RESYNC`] (a deleted or edited
//!   `CSINode` is healed), reading each driver from the registry inside the
//!   operation lock (never a stale snapshot over a newer publication, nor
//!   over a hook-published candidate awaiting its commit), and removes
//!   drivers that deregistered: seen through `Deregistered` events or, should
//!   events be lost, as drivers registered (or attempted) earlier in this
//!   process lifetime that are no longer in the registry. The re-application
//!   converges the `CSINode` entry and the nodeid entry, never labels.
//! * **Start-up reconciliation.** State does not survive a restart, so once
//!   [`STARTUP_RECONCILE_GRACE`] has passed (time for live plugins to
//!   re-register through the watcher's initial scan), every external driver
//!   published in `CSINode` or the nodeid annotation that is not registered
//!   is removed the same way (an interrupted publication, or a driver gone
//!   while the node was down). Failures are logged (once per distinct
//!   error) and retried with capped backoff.
//! * **Least privilege.** Writes use the node's own `system:node:<node>`
//!   identity through the in-process loopback (the only transport that takes
//!   the caller identity from the request context, hence the only public
//!   constructor, [`CsiNodeSync::for_loopback`]), so the Node authorizer and
//!   `NodeRestriction` confine them to this node's `Node` / `CSINode` (a
//!   topology label in a restricted `kubernetes.io` / `k8s.io` namespace is
//!   refused there, as upstream: a definite failure).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_core::Node;
use rk_api_meta::{ObjectMeta, OwnerReference, TypeMeta};
use rk_api_storage::validation::validate_csi_node;
use rk_api_storage::{CSINode, CSINodeDriver, CSINodeSpec};
use rk_client_api::{
    ClientError, CreateOptions, GetOptions, Identity, NamespaceScope, PatchBody, PatchOptions,
    RequestContext, RkClient, UpdateOptions,
};
use rk_controller_manager::Kube;
use rk_csi_node::{
    Code, CsiPluginRegistry, HookFuture, RegisteredCsiDriver, RegistrationHook, RegistryEvent,
    Status,
};
use rk_store_api::KvStore;
use tokio::sync::{Mutex as AsyncMutex, broadcast};

use crate::audit::AuditingLoopback;
use crate::log;

/// Drivers whose `CSINode` entries are owned by in-process components (see
/// [`crate::csi_provisioner::csi_node_with_driver`]); never touched here.
pub const BUILTIN_DRIVERS: [&str; 1] = [rk_csi_local::DRIVER_NAME];

/// Periodic re-application of the registry (heals deleted / edited objects).
pub const RESYNC: Duration = Duration::from_secs(15);

/// After start-up, how long published external drivers have to register
/// again before [start-up reconciliation](self) removes them.
pub const STARTUP_RECONCILE_GRACE: Duration = Duration::from_secs(300);

/// Error key of a failed start-up reconciliation read in
/// [`CsiNodeSync::pass`]'s result.
pub const STARTUP_RECONCILE_KEY: &str = "*startup-reconcile*";

/// Most topology segments (→ `CSINode` topology keys) one driver may report.
pub const MAX_TOPOLOGY_SEGMENTS: usize = 32;

/// Read-modify-write attempts of one operation (conflicts and transient
/// errors).
const WRITE_ATTEMPTS: u32 = 6;
const WRITE_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
const WRITE_BACKOFF_MAX: Duration = Duration::from_millis(800);
/// Backoff of the convergence loop after a failed pass.
const PASS_RETRY_INITIAL: Duration = Duration::from_secs(1);
const PASS_RETRY_MAX: Duration = Duration::from_secs(30);
/// How long a candidate published by the hook is protected from removal
/// (and from re-application of an older registration) while the watcher
/// has not committed it (normally microseconds: the protection ends when
/// its `Registered` event arrives).
const PENDING_GRACE: Duration = Duration::from_secs(120);

const _: () = assert!(WRITE_BACKOFF_INITIAL.as_millis() < WRITE_BACKOFF_MAX.as_millis());
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < PASS_RETRY_MAX.as_millis());
const _: () = assert!(PASS_RETRY_MAX.as_millis() > RESYNC.as_millis());
const _: () = assert!(STARTUP_RECONCILE_GRACE.as_millis() > PENDING_GRACE.as_millis());
// The worst-case write backoff keeps a registration well inside the
// watcher's default hook deadline.
const _: () = assert!(
    WRITE_BACKOFF_MAX.saturating_mul(WRITE_ATTEMPTS).as_millis()
        < rk_csi_node::DEFAULT_HOOK_TIMEOUT.as_millis() / 4
);

/// Whether `name` is a built-in driver (never synced from the registry).
#[must_use]
pub fn is_builtin_driver(name: &str) -> bool {
    BUILTIN_DRIVERS.contains(&name)
}

// ---------------------------------------------------------------- validation

/// Validates a candidate before anything is written: not a built-in name,
/// at most [`MAX_TOPOLOGY_SEGMENTS`] topology segments, and a `CSINode`
/// entry that passes `ValidateCSINode` (driver name, `nodeID` length,
/// topology keys, `allocatable`).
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

/// `spec.drivers` with `want` published (built-in names are never
/// touched): appended when absent, `allocatable` updated in place (the
/// stored entry is otherwise kept verbatim). `Ok(None)` when already
/// published as is.
///
/// # Errors
/// An entry of the same name with another `nodeID` or topology key set
/// (immutable: `ValidateCSINodeUpdate`); `existing` is left as is.
pub fn install_driver(
    existing: &[CSINodeDriver],
    want: &CSINodeDriver,
) -> Result<Option<Vec<CSINodeDriver>>, String> {
    if is_builtin_driver(&want.name) {
        return Ok(None);
    }
    let Some(i) = existing.iter().position(|e| e.name == want.name) else {
        let mut out = existing.to_vec();
        out.push(want.clone());
        return Ok(Some(out));
    };
    let mut out = existing.to_vec();
    let Some(e) = out.get_mut(i) else {
        return Ok(None);
    };
    if e.node_id != want.node_id || topology_set(e) != topology_set(want) {
        return Err(immutable_conflict(e, want));
    }
    if e.allocatable == want.allocatable {
        return Ok(None);
    }
    e.allocatable.clone_from(&want.allocatable);
    Ok(Some(out))
}

#[cold]
#[inline(never)]
fn immutable_conflict(have: &CSINodeDriver, want: &CSINodeDriver) -> String {
    format!(
        "CSINode already lists CSI driver {} with nodeID {:?} and topology keys {:?} \
         (registering nodeID {:?}, topology keys {:?}); nodeID and topologyKeys are \
         immutable: deregister the driver (remove its registration socket) first",
        have.name,
        have.node_id,
        have.topology_keys.as_deref().unwrap_or_default(),
        want.node_id,
        want.topology_keys.as_deref().unwrap_or_default(),
    )
}

/// `spec.drivers` without the external driver `name`, if its entry carries
/// one of `node_ids` (what this sync published or observed: never another
/// writer's replacement); `None` when absent, carrying another `nodeID`, or
/// built-in (never removed).
#[must_use]
pub fn remove_driver(
    existing: &[CSINodeDriver],
    name: &str,
    node_ids: &BTreeSet<String>,
) -> Option<Vec<CSINodeDriver>> {
    if is_builtin_driver(name)
        || !existing
            .iter()
            .any(|e| e.name == name && node_ids.contains(&e.node_id))
    {
        return None;
    }
    Some(
        existing
            .iter()
            .filter(|e| e.name != name)
            .cloned()
            .collect(),
    )
}

/// The built-in driver's canonical `CSINode` entry for `node`: `nodeID` =
/// the node name, no topology keys (provisioned PVs use
/// `kubernetes.io/hostname` affinity), no `allocatable` (no volume limit).
/// What [`crate::csi_provisioner`] and a node whose built-in driver is ready
/// publish.
#[must_use]
pub fn builtin_driver_entry(node: &str) -> CSINodeDriver {
    CSINodeDriver {
        name: rk_csi_local::DRIVER_NAME.to_owned(),
        node_id: node.to_owned(),
        topology_keys: None,
        allocatable: None,
    }
}

/// Whether `have` and `want` share the fields `ValidateCSINodeUpdate` keeps
/// immutable: `nodeID` and topology keys (absent = empty, as its semantic
/// comparison).
fn same_immutable(have: &CSINodeDriver, want: &CSINodeDriver) -> bool {
    have.node_id == want.node_id
        && have.topology_keys.as_deref().unwrap_or_default()
            == want.topology_keys.as_deref().unwrap_or_default()
}

fn allocatable_count(d: &CSINodeDriver) -> Option<i32> {
    d.allocatable.as_ref().and_then(|a| a.count)
}

/// One step converging `spec.drivers` to the canonical built-in entry
/// ([`builtin_driver_entry`]), every other entry kept; `None` when already
/// canonical (`nodeID`, topology keys, `allocatable.count`). Absent: the
/// entry is appended. Mutable drift (`allocatable`): replaced in place. An
/// entry with another `nodeID` or other topology keys (immutable): removed,
/// and the next step, over a fresh read, appends the canonical entry.
#[must_use]
pub fn builtin_driver_step(existing: &[CSINodeDriver], node: &str) -> Option<Vec<CSINodeDriver>> {
    let want = builtin_driver_entry(node);
    let Some(i) = existing.iter().position(|d| d.name == want.name) else {
        let mut out = existing.to_vec();
        out.push(want);
        return Some(out);
    };
    let have = existing.get(i)?;
    if !same_immutable(have, &want) {
        return remove_builtin_driver(existing);
    }
    if allocatable_count(have) == allocatable_count(&want) {
        return None;
    }
    let mut out = existing.to_vec();
    if let Some(d) = out.get_mut(i) {
        *d = want;
    }
    Some(out)
}

/// `spec.drivers` without the built-in driver's entry (every other entry
/// kept); `None` when it is not listed.
#[must_use]
pub fn remove_builtin_driver(existing: &[CSINodeDriver]) -> Option<Vec<CSINodeDriver>> {
    existing
        .iter()
        .any(|d| d.name == rk_csi_local::DRIVER_NAME)
        .then(|| {
            existing
                .iter()
                .filter(|d| d.name != rk_csi_local::DRIVER_NAME)
                .cloned()
                .collect()
        })
}

/// What a node's sync does with the built-in driver's `CSINode` entry
/// ([`CsiNodeSync::with_builtin_driver`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BuiltinDriverState {
    /// Left alone (a sync not attached to a node's CSI host).
    #[default]
    Unmanaged,
    /// The node's built-in driver is ready: its canonical entry is
    /// published.
    Ready,
    /// Disabled (`--no-local-csi`) or failed to open: its entry is removed
    /// (built-in volumes fail on this node, so it is never advertised).
    Unavailable,
}

impl BuiltinDriverState {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Unmanaged => 0,
            Self::Ready => 1,
            Self::Unavailable => 2,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Ready,
            2 => Self::Unavailable,
            _ => Self::Unmanaged,
        }
    }
}

/// `Node` annotation mapping each registered CSI driver to its `nodeID`
/// (a JSON object; upstream `annotationKeyNodeID`).
pub const NODE_ID_ANNOTATION: &str = "csi.volume.kubernetes.io/nodeid";

/// A change of this node's `Node` metadata for one driver (see the module
/// docs); empty when converged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeInfoChange {
    /// Topology labels to add (each absent from the `Node`).
    pub labels: BTreeMap<String, String>,
    /// New [`NODE_ID_ANNOTATION`] value: `Some(Some(v))` sets it,
    /// `Some(None)` removes it, `None` leaves it.
    pub node_id_annotation: Option<Option<String>>,
}

impl NodeInfoChange {
    /// Whether nothing has to be written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty() && self.node_id_annotation.is_none()
    }

    /// The JSON merge patch of `nodes/status` applying the change, guarded
    /// by `resource_version` (a stale read is a `409`, never an overwrite).
    #[must_use]
    pub fn merge_patch(&self, resource_version: &str) -> Vec<u8> {
        use serde_json::{Map, Value};
        let mut meta = Map::new();
        meta.insert(
            "resourceVersion".to_owned(),
            Value::String(resource_version.to_owned()),
        );
        if !self.labels.is_empty() {
            let labels = self
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            meta.insert("labels".to_owned(), Value::Object(labels));
        }
        if let Some(a) = &self.node_id_annotation {
            let v = a.clone().map_or(Value::Null, Value::String);
            let mut annotations = Map::new();
            annotations.insert(NODE_ID_ANNOTATION.to_owned(), v);
            meta.insert("annotations".to_owned(), Value::Object(annotations));
        }
        let mut root = Map::new();
        root.insert("metadata".to_owned(), Value::Object(meta));
        Value::Object(root).to_string().into_bytes()
    }
}

/// The driver → `nodeID` map of [`NODE_ID_ANNOTATION`] (empty when absent,
/// empty or `null`; upstream `buildNodeIDMapFromAnnotation`).
///
/// # Errors
/// The annotation is not a JSON object of strings.
pub fn node_id_map(meta: &ObjectMeta) -> Result<BTreeMap<String, String>, String> {
    let raw = meta
        .annotations
        .as_ref()
        .and_then(|a| a.get(NODE_ID_ANNOTATION))
        .map_or("", String::as_str);
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str::<Option<BTreeMap<String, String>>>(raw)
        .map(Option::unwrap_or_default)
        .map_err(|e| {
            format!(
                "failed to parse node's {NODE_ID_ANNOTATION:?} annotation value ({raw:?}) err={e}"
            )
        })
}

/// Encodes the map as Go's `encoding/json` does for `map[string]string`:
/// sorted keys, compact, `<`, `>`, `&`, U+2028 and U+2029 escaped (these
/// only ever occur inside JSON strings, so replacing them is exact).
fn encode_node_id_map(map: &BTreeMap<String, String>) -> String {
    let obj: serde_json::Map<String, serde_json::Value> = map
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
        .collect();
    let plain = serde_json::Value::Object(obj).to_string();
    let mut out = String::with_capacity(plain.len());
    for c in plain.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// What installing `driver` changes on a `Node` with metadata `meta`
/// (upstream `updateNodeIDInNode` + `updateTopologyLabels`): its `nodeID`
/// added to / updated in [`NODE_ID_ANNOTATION`], and every topology
/// segment the `Node` lacks added as a label.
///
/// # Errors
/// A topology label the `Node` carries with another value (a collision,
/// never overwritten), or an unparsable annotation; nothing is to be
/// written then.
pub fn install_node_info(
    meta: &ObjectMeta,
    driver: &str,
    node_id: &str,
    topology: &BTreeMap<String, String>,
) -> Result<NodeInfoChange, String> {
    let mut ids = node_id_map(meta)?;
    let node_id_annotation = (ids.get(driver).map(String::as_str) != Some(node_id)).then(|| {
        ids.insert(driver.to_owned(), node_id.to_owned());
        Some(encode_node_id_map(&ids))
    });
    let mut labels = BTreeMap::new();
    for (k, v) in topology {
        match meta.labels.as_ref().and_then(|l| l.get(k)) {
            Some(cur) if cur == v => {}
            Some(cur) => return Err(topology_collision(k, v, cur)),
            None => {
                labels.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(NodeInfoChange {
        labels,
        node_id_annotation,
    })
}

#[cold]
#[inline(never)]
fn topology_collision(key: &str, want: &str, have: &str) -> String {
    format!(
        "detected topology value collision: driver reported {key:?}:{want:?} but existing \
         label is {key:?}:{have:?}"
    )
}

/// What uninstalling `driver` changes on a `Node` with metadata `meta`
/// (upstream `removeNodeIDFromNode`): its entry leaves
/// [`NODE_ID_ANNOTATION`], which is removed once empty, if it carries one of
/// `node_ids` (what this sync published or observed: unlike upstream's
/// removal by name, never another writer's replacement). Topology labels
/// are kept, as upstream.
///
/// # Errors
/// An unparsable annotation (upstream refuses to rewrite it).
pub fn uninstall_node_info(
    meta: &ObjectMeta,
    driver: &str,
    node_ids: &BTreeSet<String>,
) -> Result<NodeInfoChange, String> {
    let mut ids = node_id_map(meta)?;
    if !ids.get(driver).is_some_and(|v| node_ids.contains(v)) {
        return Ok(NodeInfoChange::default());
    }
    ids.remove(driver);
    Ok(NodeInfoChange {
        labels: BTreeMap::new(),
        node_id_annotation: Some((!ids.is_empty()).then(|| encode_node_id_map(&ids))),
    })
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

struct SyncInner<C> {
    client: C,
    ctx: RequestContext,
    node: String,
    registry: CsiPluginRegistry,
    /// Serializes operations: the hook's publication, the loop's
    /// re-application (which reads the registry under it) and removals.
    op: AsyncMutex<()>,
    /// Candidates the hook is publishing / published that the watcher has
    /// not committed yet: neither removed nor overwritten by the registry's
    /// older entry meanwhile.
    pending: Mutex<BTreeMap<String, Pending>>,
    /// External drivers to keep converged, with what this sync may remove
    /// of each ([`Claim`]): seen registered, or whose registration was
    /// attempted (recorded under the operation lock before the first
    /// write), during this process lifetime, plus those found published
    /// once the start-up grace passed. One that is not registered is
    /// removed even if its `Deregistered` event was lost (`Lagged`) or its
    /// hook never finished; its claim is retired once that removal
    /// completed, unless a newer generation was claimed meanwhile.
    known: Mutex<BTreeMap<String, Claim>>,
    /// Source of [`Claim::generation`]s.
    generations: std::sync::atomic::AtomicU64,
    /// Wakes the loop for a prompt pass (a failed / cancelled registration
    /// attempt to undo).
    wake: tokio::sync::Notify,
    /// Start of this sync (the start-up grace counts from here).
    started: Instant,
    /// [`STARTUP_RECONCILE_GRACE`], shorter in tests.
    startup_grace: Duration,
    /// Whether start-up reconciliation adopted the published drivers.
    reconciled: std::sync::atomic::AtomicBool,
    /// [`BuiltinDriverState`] of this node ([`CsiNodeSync::with_builtin_driver`]).
    builtin: std::sync::atomic::AtomicU8,
}

/// What this sync may remove of one external driver's publication (F-321
/// A2-4): removal compares the live objects against it, so a replacement
/// another writer published (another `nodeID`, or a same-name `Node`
/// recreated with a new UID) is never removed by name.
#[derive(Clone, Debug, Default)]
struct Claim {
    /// Bumped by every attempt / registration seen; a removal retires only
    /// the generation it started from.
    generation: u64,
    /// UID of the `Node` the publication was written to / observed on;
    /// `None` until an operation read that `Node` (then nothing of this
    /// claim was written to it).
    node_uid: Option<String>,
    /// `nodeID`s this sync published: undo of its own attempts and
    /// registrations.
    published: BTreeSet<String>,
    /// `nodeID`s found published by an earlier attempt or process lifetime
    /// (start-up reconciliation, or what an attempt read before writing):
    /// recovery of a stale publication.
    observed: BTreeSet<String>,
}

impl Claim {
    /// The `nodeID`s whose live entries this claim may remove.
    fn node_ids(&self) -> BTreeSet<String> {
        self.published.union(&self.observed).cloned().collect()
    }

    /// Records the `Node` an operation read (`uid`): a different UID (the
    /// `Node` was recreated) drops what was claimed on the old one.
    fn on_node(&mut self, uid: &str) {
        if self.node_uid.as_deref() != Some(uid) {
            if self.node_uid.is_some() {
                self.observed.clear();
                self.published.clear();
            }
            self.node_uid = Some(uid.to_owned());
        }
    }
}

/// A candidate the hook is publishing / published.
struct Pending {
    /// The exact candidate (the `Arc` the watcher commits).
    candidate: Arc<RegisteredCsiDriver>,
    since: Instant,
}

impl<C> SyncInner<C> {
    fn pending(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Pending>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn known(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Claim>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Claims `name` (a new generation), with `published` (a candidate's /
    /// registration's `nodeID`) as this sync's own. Returns the generation.
    fn claim(&self, name: &str, published: Option<&str>) -> u64 {
        let generation = self
            .generations
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let mut known = self.known();
        let c = known.entry(name.to_owned()).or_default();
        c.generation = generation;
        if let Some(id) = published {
            c.published.insert(id.to_owned());
        }
        generation
    }

    /// Records what an operation on `name` read before writing: the `Node`
    /// (`node_uid`) and / or a `nodeID` published there (`observed`).
    fn observe_publication(&self, name: &str, node_uid: Option<&str>, observed: Option<&str>) {
        let mut known = self.known();
        let c = known.entry(name.to_owned()).or_default();
        if let Some(uid) = node_uid.filter(|u| !u.is_empty()) {
            c.on_node(uid);
        }
        if let Some(id) = observed {
            c.observed.insert(id.to_owned());
        }
    }

    /// Re-records the `nodeID` an operation is about to write for `name`
    /// (after [`Claim::on_node`] may have dropped an older `Node`'s claim).
    fn publish(&self, name: &str, node_id: &str) {
        self.known()
            .entry(name.to_owned())
            .or_default()
            .published
            .insert(node_id.to_owned());
    }

    /// Retires `name`'s claim if it is still `generation`.
    fn retire(&self, name: &str, generation: u64) {
        let mut known = self.known();
        if known.get(name).is_some_and(|c| c.generation == generation) {
            known.remove(name);
        }
    }

    /// Whether a candidate of `name` still awaits its commit. The marker is
    /// dropped once the registry holds exactly that candidate (a
    /// `Registered` event of an earlier registration of the same name does
    /// not count), or after [`PENDING_GRACE`].
    fn is_pending(&self, name: &str) -> bool {
        let mut pending = self.pending();
        pending.retain(|_, p| p.since.elapsed() < PENDING_GRACE);
        let Some(p) = pending.get(name) else {
            return false;
        };
        let committed = self
            .registry
            .get(name)
            .is_some_and(|d| Arc::ptr_eq(&d, &p.candidate));
        if committed {
            pending.remove(name);
        }
        !committed
    }
}

/// Marks a candidate pending for the duration of the hook; dropped without
/// [`Self::keep`] (failure, timeout, cancellation) it unmarks it (if it is
/// still the marked candidate).
struct PendingGuard<C> {
    inner: Arc<SyncInner<C>>,
    candidate: Arc<RegisteredCsiDriver>,
    keep: bool,
}

impl<C> PendingGuard<C> {
    fn new(inner: &Arc<SyncInner<C>>, candidate: &Arc<RegisteredCsiDriver>) -> Self {
        inner.pending().insert(
            candidate.name.clone(),
            Pending {
                candidate: Arc::clone(candidate),
                since: Instant::now(),
            },
        );
        Self {
            inner: Arc::clone(inner),
            candidate: Arc::clone(candidate),
            keep: false,
        }
    }

    /// Published: stays pending until the watcher commits it, and is known
    /// registered from now on.
    fn keep(mut self) {
        self.keep = true;
        self.inner
            .claim(&self.candidate.name, Some(&self.candidate.node_id));
    }
}

impl<C> Drop for PendingGuard<C> {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let mut pending = self.inner.pending();
        let ours = pending
            .get(&self.candidate.name)
            .is_some_and(|p| Arc::ptr_eq(&p.candidate, &self.candidate));
        if ours {
            pending.remove(&self.candidate.name);
        }
        drop(pending);
        // A failed / cancelled attempt: undo it promptly (known since
        // before its first write).
        self.inner.wake.notify_one();
    }
}

/// What [`CsiNodeSync::uninstall`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UninstallOutcome {
    /// Converged: nothing this sync's claim covers is published any more,
    /// in `CSINode` or the `Node`'s [`NODE_ID_ANNOTATION`] (`wrote`: this
    /// call removed an entry); another writer's replacement stays. Built-in
    /// drivers are never removed and report `Done { wrote: false }`.
    Done {
        /// Whether this call removed an entry.
        wrote: bool,
    },
    /// The driver is registered (again): nothing to remove.
    Registered,
    /// A candidate of that name is being published / awaits its commit:
    /// retry later (it is removed then if that candidate never commits).
    Deferred,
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
    /// RC16FA-09 / RC16FC-01: sync for a joined worker (`rustkube agent`)
    /// through its OWN API client, which authenticates as
    /// `system:node:<node>` (the agent's kubelet credential): the Node
    /// authorizer and `NodeRestriction` confine every write to this node's
    /// `CSINode`, exactly as for the loopback's request-context identity.
    /// Never pass a client holding broader credentials.
    ///
    /// # Errors
    /// `node` is not a valid identity component.
    pub fn for_node_client(
        client: C,
        node: &str,
        registry: CsiPluginRegistry,
    ) -> Result<Self, String> {
        Self::new(client, node, registry)
    }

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
                known: Mutex::new(BTreeMap::new()),
                generations: std::sync::atomic::AtomicU64::new(0),
                wake: tokio::sync::Notify::new(),
                started: Instant::now(),
                startup_grace: STARTUP_RECONCILE_GRACE,
                reconciled: std::sync::atomic::AtomicBool::new(false),
                builtin: std::sync::atomic::AtomicU8::new(BuiltinDriverState::Unmanaged.to_u8()),
            }),
        })
    }

    /// Overrides [`STARTUP_RECONCILE_GRACE`] (tests). Call before cloning.
    #[cfg(test)]
    pub(crate) fn with_startup_grace(mut self, grace: Duration) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.startup_grace = grace;
        }
        self
    }

    /// RC16FC-01-B: every pass also reconciles the built-in driver's
    /// `CSINode` entry to `state`, whether or not a provisioner runs for
    /// this node (on a joined worker of a `--disable-agent` control plane
    /// none does). [`BuiltinDriverState::Ready`]: the canonical entry
    /// ([`builtin_driver_step`]: created with the `CSINode`, healed after a
    /// deletion, drift cleared), exactly what the server's provisioner
    /// writes for its own node, so both may run.
    /// [`BuiltinDriverState::Unavailable`]: the entry is removed (a ready
    /// earlier boot's advertisement does not survive a restart with the
    /// driver disabled or failed); an absent `CSINode` is never created for
    /// it. Every write is `resourceVersion`-guarded and keeps the external
    /// entries.
    #[must_use]
    pub fn with_builtin_driver(self, state: BuiltinDriverState) -> Self {
        self.inner
            .builtin
            .store(state.to_u8(), std::sync::atomic::Ordering::SeqCst);
        self
    }

    /// Whether `name` is claimed (kept converged / to be removed).
    #[cfg(test)]
    pub(crate) fn is_known(&self, name: &str) -> bool {
        self.inner.known().contains_key(name)
    }

    /// Test scaffolding of the r5 tests (DO NOT LAND): what r4 claims.
    #[cfg(test)]
    pub(crate) fn owns(&self, name: &str) -> bool {
        self.is_known(name)
    }

    /// Test scaffolding of the r5 tests (DO NOT LAND): no operation runs.
    #[cfg(test)]
    pub(crate) async fn idle(&self, _name: &str) {
        drop(self.inner.op.lock().await);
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

    /// Converges `CSINode.spec.drivers` through `merge` (creating the object
    /// when absent), which also sees this node's `Node` as read in the same
    /// attempt: each attempt is one `GET` of each and at most one write,
    /// retried on conflicts and transient failures. `Ok(true)` when a write
    /// happened.
    async fn update_csi_node<F>(&self, merge: F) -> Result<bool, SyncError>
    where
        F: Fn(Option<&Node>, &[CSINodeDriver]) -> Result<Option<Vec<CSINodeDriver>>, SyncError>
            + Sync,
    {
        let mut attempt = 0;
        loop {
            match Box::pin(self.csi_node_step(&merge)).await {
                Err(e) if e.is_transient() => {
                    if !write_backoff(&mut attempt).await {
                        return Err(e);
                    }
                }
                other => return other,
            }
        }
    }

    /// One `GET` of each + `merge` (+ `Node` owner reference) + `PUT` (or
    /// `POST`).
    async fn csi_node_step<F>(&self, merge: &F) -> Result<bool, SyncError>
    where
        F: Fn(Option<&Node>, &[CSINodeDriver]) -> Result<Option<Vec<CSINodeDriver>>, SyncError>
            + Sync,
    {
        let existing = self.get_csi_node().await?;
        let node = self.get_node().await?;
        let Some(mut existing) = existing else {
            let Some(drivers) = merge(node.as_ref(), &[])? else {
                return Ok(false);
            };
            let node = node.ok_or_else(|| {
                sync_err(
                    true,
                    format!("Node {} is not registered yet", self.inner.node),
                )
            })?;
            let obj = Kube::new(new_csi_node(&node, drivers));
            Box::pin(self.inner.client.create_typed(
                &self.inner.ctx,
                &obj,
                &CreateOptions::default(),
            ))
            .await
            .map_err(|e| api_err("create CSINode", &e))?;
            return Ok(true);
        };
        let next = merge(
            node.as_ref(),
            existing.spec.drivers.as_deref().unwrap_or_default(),
        )?;
        let owner_fixed = node
            .as_ref()
            .is_some_and(|n| ensure_node_owner(&mut existing.metadata, n));
        if next.is_none() && !owner_fixed {
            return Ok(false);
        }
        if let Some(next) = next {
            existing.spec.drivers = Some(next);
        }
        let obj = Kube::new(existing);
        Box::pin(
            self.inner
                .client
                .update_typed(&self.inner.ctx, &obj, &UpdateOptions::default()),
        )
        .await
        .map_err(|e| api_err("update CSINode", &e))?;
        Ok(true)
    }

    /// Converges this node's `Node` metadata through `change` (see the
    /// module docs): each attempt is one `GET` and at most one guarded
    /// `nodes/status` merge patch, retried on conflicts and transient
    /// failures. A missing `Node` is transient unless `missing_ok` (nothing
    /// to remove from it). `Ok(true)` when a write happened.
    async fn update_node<F>(&self, missing_ok: bool, change: F) -> Result<bool, SyncError>
    where
        F: Fn(&ObjectMeta) -> Result<NodeInfoChange, SyncError> + Sync,
    {
        let mut attempt = 0;
        loop {
            match Box::pin(self.node_step(missing_ok, &change)).await {
                Err(e) if e.is_transient() => {
                    if !write_backoff(&mut attempt).await {
                        return Err(e);
                    }
                }
                other => return other,
            }
        }
    }

    /// One `GET` + `change` + `PATCH nodes/status` (`metadata` only).
    async fn node_step<F>(&self, missing_ok: bool, change: &F) -> Result<bool, SyncError>
    where
        F: Fn(&ObjectMeta) -> Result<NodeInfoChange, SyncError> + Sync,
    {
        let Some(node) = self.get_node().await? else {
            if missing_ok {
                return Ok(false);
            }
            return Err(sync_err(
                true,
                format!("Node {} is not registered yet", self.inner.node),
            ));
        };
        let c = change(&node.metadata)?;
        if c.is_empty() {
            return Ok(false);
        }
        let patch = PatchBody::merge_patch(c.merge_patch(&node.metadata.resource_version));
        Box::pin(self.inner.client.patch_status::<Kube<Node>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            patch,
            &PatchOptions::default(),
        ))
        .await
        .map_err(|e| api_err("patch Node", &e))?;
        Ok(true)
    }

    /// Publishes `driver` (upstream order: the `Node` annotation entry, plus
    /// its topology labels for an actual registration (`labels`), then the
    /// `CSINode` entry); the caller holds the operation lock. An immutable
    /// `CSINode` conflict is refused before the `Node` is touched, a
    /// topology collision before anything is written.
    async fn install_locked(
        &self,
        driver: &RegisteredCsiDriver,
        labels: bool,
    ) -> Result<bool, SyncError> {
        let name = driver.name.as_str();
        let entry_id = |drivers: &[CSINodeDriver]| {
            drivers
                .iter()
                .find(|e| e.name == name)
                .map(|e| e.node_id.clone())
        };
        let want = driver.to_csi_node_driver();
        if let Some(c) = self.get_csi_node().await? {
            let existing = c.spec.drivers.as_deref().unwrap_or_default();
            self.inner
                .observe_publication(name, None, entry_id(existing).as_deref());
            if let Err(m) = install_driver(existing, &want) {
                // Refused before any write: still learn the `Node` the
                // stale publication lives on, so it can be recovered.
                if let Ok(Some(n)) = self.get_node().await {
                    let annotated = node_id_map(&n.metadata)
                        .ok()
                        .and_then(|ids| ids.get(name).cloned());
                    self.inner.observe_publication(
                        name,
                        Some(&n.metadata.uid),
                        annotated.as_deref(),
                    );
                }
                return Err(sync_err(false, m));
            }
        }
        let no_labels = BTreeMap::new();
        let topology = if labels { &driver.topology } else { &no_labels };
        let node_wrote = Box::pin(self.update_node(false, |meta| {
            // Recorded before the write: the `Node`'s UID, what it
            // carried, and the `nodeID` written.
            let annotated = node_id_map(meta)
                .ok()
                .and_then(|ids| ids.get(name).cloned());
            self.inner
                .observe_publication(name, Some(&meta.uid), annotated.as_deref());
            self.inner.publish(name, &driver.node_id);
            install_node_info(meta, name, &driver.node_id, topology).map_err(|m| sync_err(false, m))
        }))
        .await?;
        let csi_wrote = Box::pin(self.update_csi_node(|node, existing| {
            let uid = node.map(|n| n.metadata.uid.as_str());
            self.inner
                .observe_publication(name, uid, entry_id(existing).as_deref());
            self.inner.publish(name, &driver.node_id);
            install_driver(existing, &want).map_err(|m| sync_err(false, m))
        }))
        .await?;
        Ok(node_wrote || csi_wrote)
    }

    /// A registration attempt: validates, then publishes one external
    /// driver: its `Node` labels / annotation entry and its `CSINode` entry
    /// (at most one write each). `Ok(true)` when something was written.
    ///
    /// The attempt is claimed (a new generation, see [`Claim`]) under the
    /// operation lock before anything is validated or written, and what it
    /// reads and writes is recorded before each write: should it fail, time
    /// out or be cancelled while no working registration of that name
    /// exists, the next [`Self::pass`] removes its publication and the stale
    /// one it found (upstream `RegisterPlugin` → `UninstallCSIDriver`),
    /// whatever it got to write; an older removal finishing meanwhile never
    /// retires this newer claim.
    ///
    /// # Errors
    /// Invalid candidates, immutable conflicts and topology label
    /// collisions (nothing written), API failures.
    pub async fn install(&self, driver: &RegisteredCsiDriver) -> Result<bool, SyncError> {
        let _op = self.inner.op.lock().await;
        if !is_builtin_driver(&driver.name) {
            self.inner.claim(&driver.name, Some(&driver.node_id));
        }
        validate_candidate(&self.inner.node, driver)?;
        Box::pin(self.install_locked(driver, true)).await
    }

    /// Reconciles the built-in driver's `CSINode` entry to `state`
    /// ([`Self::with_builtin_driver`]). `Ok(true)` when written.
    async fn reconcile_builtin(&self, state: BuiltinDriverState) -> Result<bool, SyncError> {
        let _op = self.inner.op.lock().await;
        let node = self.inner.node.as_str();
        match state {
            BuiltinDriverState::Unmanaged => Ok(false),
            BuiltinDriverState::Unavailable => {
                Box::pin(self.update_csi_node(|_, existing| Ok(remove_builtin_driver(existing))))
                    .await
            }
            BuiltinDriverState::Ready => {
                // At most two writes: removing an entry with immutable
                // drift, then (over a fresh read) appending the canonical
                // one.
                let mut wrote = false;
                for _ in 0..2 {
                    let step =
                        Box::pin(self.update_csi_node(|_, existing| {
                            Ok(builtin_driver_step(existing, node))
                        }));
                    if !step.await? {
                        break;
                    }
                    wrote = true;
                }
                Ok(wrote)
            }
        }
    }

    /// Re-applies the *currently* registered entry of `name`, read from the
    /// registry inside the operation lock; skipped while a candidate of
    /// `name` is being published / committed (the registry may still hold
    /// the older registration it replaces). `Ok(true)` when written.
    async fn reapply(&self, name: &str) -> Result<bool, SyncError> {
        let _op = self.inner.op.lock().await;
        if self.inner.is_pending(name) {
            return Ok(false);
        }
        let Some(driver) = self.inner.registry.get(name) else {
            return Ok(false);
        };
        validate_candidate(&self.inner.node, &driver)?;
        // Convergence, not a registration: `CSINode` + nodeid entry only.
        Box::pin(self.install_locked(&driver, false)).await
    }

    /// Removes an external driver that is not registered (any more) from
    /// `CSINode` and the `Node`'s [`NODE_ID_ANNOTATION`], as far as this
    /// sync's [`Claim`] covers it: only entries carrying a `nodeID` it
    /// published or observed, on the `Node` (UID) it read, rechecked (with
    /// the registration) on every retry; another writer's replacement stays.
    /// A driver that is registered by the time the operation runs is left
    /// alone ([`UninstallOutcome::Registered`]); one whose candidate is
    /// being published / awaits its commit is [`UninstallOutcome::Deferred`].
    /// Once done, the claim is retired unless a newer generation replaced it.
    ///
    /// # Errors
    /// API failures.
    pub async fn uninstall(&self, name: &str) -> Result<UninstallOutcome, SyncError> {
        if is_builtin_driver(name) {
            return Ok(UninstallOutcome::Done { wrote: false });
        }
        let _op = self.inner.op.lock().await;
        if self.inner.is_pending(name) {
            return Ok(UninstallOutcome::Deferred);
        }
        if self.inner.registry.get(name).is_some() {
            return Ok(UninstallOutcome::Registered);
        }
        let Some(claim) = self.inner.known().get(name).cloned() else {
            return Ok(UninstallOutcome::Done { wrote: false });
        };
        let ids = claim.node_ids();
        let ours = |uid: &str| claim.node_uid.as_deref() == Some(uid);
        let unregistered =
            || self.inner.registry.get(name).is_none() && !self.inner.is_pending(name);
        // Upstream order: the `CSINode` entry, then the `Node` annotation
        // entry (topology labels stay).
        let csi_wrote = Box::pin(self.update_csi_node(|node, existing| {
            if !unregistered() || !node.is_some_and(|n| ours(&n.metadata.uid)) {
                return Ok(None);
            }
            Ok(remove_driver(existing, name, &ids))
        }))
        .await?;
        let node_wrote = Box::pin(self.update_node(true, |meta| {
            if !unregistered() || !ours(&meta.uid) {
                return Ok(NodeInfoChange::default());
            }
            uninstall_node_info(meta, name, &ids).map_err(|m| sync_err(false, m))
        }))
        .await?;
        self.inner.retire(name, claim.generation);
        Ok(UninstallOutcome::Done {
            wrote: csi_wrote || node_wrote,
        })
    }

    /// One convergence pass: re-applies every registered external driver
    /// and removes `removals` (drivers seen deregistering) plus every driver
    /// known registered during this process lifetime that no longer is
    /// (covers lost `Deregistered` events). Returns the per-driver errors;
    /// a name leaves `removals` once its removal is done (or it registered
    /// again), and stays while deferred or failing.
    pub async fn pass(&self, removals: &mut BTreeSet<String>) -> BTreeMap<String, SyncError> {
        let mut errors = BTreeMap::new();
        let state = BuiltinDriverState::from_u8(
            self.inner.builtin.load(std::sync::atomic::Ordering::SeqCst),
        );
        if state != BuiltinDriverState::Unmanaged {
            match Box::pin(self.reconcile_builtin(state)).await {
                Ok(true) => log::info(
                    "csi-node-sync",
                    "builtin_driver_reconciled",
                    format!(
                        "node={} driver={} state={state:?}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(rk_csi_local::DRIVER_NAME)
                    ),
                ),
                Ok(false) => {}
                Err(e) => {
                    errors.insert(rk_csi_local::DRIVER_NAME.to_owned(), e);
                }
            }
        }
        for name in self.inner.registry.names() {
            if is_builtin_driver(&name) {
                continue;
            }
            let id = self.inner.registry.get(&name).map(|d| d.node_id.clone());
            self.inner.claim(&name, id.as_deref());
            match Box::pin(self.reapply(&name)).await {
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
        if let Err(e) = Box::pin(self.reconcile_startup()).await {
            errors.insert(STARTUP_RECONCILE_KEY.to_owned(), e);
        }
        removals.extend(
            self.inner
                .known()
                .keys()
                .filter(|n| self.inner.registry.get(n).is_none())
                .cloned(),
        );
        for name in std::mem::take(removals) {
            match Box::pin(self.uninstall(&name)).await {
                Ok(UninstallOutcome::Registered) => {}
                Ok(UninstallOutcome::Deferred) => {
                    removals.insert(name);
                }
                Ok(UninstallOutcome::Done { wrote }) => {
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

    /// Start-up reconciliation (see the module docs): once the grace has
    /// passed, every external driver published in `CSINode` or the nodeid
    /// annotation joins the drivers kept converged, so those not registered
    /// are removed by this pass. Runs once (retried until both reads
    /// succeed).
    async fn reconcile_startup(&self) -> Result<(), SyncError> {
        use std::sync::atomic::Ordering;
        if self.inner.reconciled.load(Ordering::SeqCst)
            || self.inner.started.elapsed() < self.inner.startup_grace
        {
            return Ok(());
        }
        let _op = self.inner.op.lock().await;
        // Driver → the `nodeID`s found published (CSINode entry, nodeid
        // entry): a stale publication to recover, on the `Node` read here.
        let mut published: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Some(c) = self.get_csi_node().await? {
            for d in c.spec.drivers.into_iter().flatten() {
                published.entry(d.name).or_default().insert(d.node_id);
            }
        }
        let node = self.get_node().await?;
        if let Some(n) = &node {
            let ids = node_id_map(&n.metadata).map_err(|m| sync_err(false, m))?;
            for (name, id) in ids {
                published.entry(name).or_default().insert(id);
            }
        }
        published.retain(|n, _| !is_builtin_driver(n));
        if !published.is_empty() {
            log::info(
                "csi-node-sync",
                "startup_reconcile",
                format!(
                    "node={} published={}",
                    log::quote_value(&self.inner.node),
                    log::quote_value(&published.keys().cloned().collect::<Vec<_>>().join(","))
                ),
            );
        }
        let uid = node.as_ref().map(|n| n.metadata.uid.as_str());
        for (name, ids) in published {
            self.inner.claim(&name, None);
            for id in &ids {
                self.inner.observe_publication(&name, uid, Some(id));
            }
        }
        self.inner.reconciled.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Convergence loop (see the module docs): runs until aborted.
    pub async fn run(self) {
        let mut events = self.inner.registry.subscribe();
        let mut removals = BTreeSet::new();
        let mut reported: BTreeMap<String, String> = BTreeMap::new();
        let mut backoff = PASS_RETRY_INITIAL;
        loop {
            let errors = Box::pin(self.pass(&mut removals)).await;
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
                () = self.inner.wake.notified() => {}
                ev = events.recv() => match ev {
                    Ok(ev) => self.observe(ev, &mut removals),
                    // Lost events: the next pass re-derives removals from
                    // the known drivers missing from the registry.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return,
                },
            }
            // Coalesce a burst of registry changes into the next pass.
            while let Ok(ev) = events.try_recv() {
                self.observe(ev, &mut removals);
            }
        }
    }

    fn observe(&self, ev: RegistryEvent, removals: &mut BTreeSet<String>) {
        match ev {
            RegistryEvent::Registered(name) => {
                if !is_builtin_driver(&name) {
                    let id = self.inner.registry.get(&name).map(|d| d.node_id.clone());
                    self.inner.claim(&name, id.as_deref());
                }
                // Drops the pending marker iff the registry now holds that
                // exact candidate (not on an earlier registration's event).
                self.inner.is_pending(&name);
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
            let pending = PendingGuard::new(&sync.inner, &candidate);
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
    use std::path::PathBuf;

    use rk_api_storage::VolumeNodeResources;
    use rk_csi_node::{CsiNodeClient, NodeCapabilities};

    use super::*;

    const BUILTIN: &str = rk_csi_local::DRIVER_NAME;

    fn ids(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn drv(name: &str, id: &str, keys: &[&str], count: Option<i32>) -> CSINodeDriver {
        CSINodeDriver {
            name: name.to_owned(),
            node_id: id.to_owned(),
            topology_keys: (!keys.is_empty())
                .then(|| keys.iter().map(|k| (*k).to_owned()).collect()),
            allocatable: count.map(|c| Box::new(VolumeNodeResources { count: Some(c) })),
        }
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
    fn builtin_driver_step_converges_to_the_canonical_entry_and_keeps_others() {
        let want = drv(BUILTIN, "n1", &[], None);
        assert_eq!(builtin_driver_entry("n1"), want);
        assert_eq!(builtin_driver_step(&[], "n1"), Some(vec![want.clone()]));
        let ext = drv("b.csi", "b-id", &["k"], Some(3));
        assert_eq!(
            builtin_driver_step(core::slice::from_ref(&ext), "n1"),
            Some(vec![ext.clone(), want.clone()])
        );
        assert_eq!(
            builtin_driver_step(&[ext.clone(), want.clone()], "n1"),
            None
        );
        // Absent topology keys equal empty ones (the apiserver's semantic
        // comparison); likewise an `allocatable` without a count.
        let mut empty = want.clone();
        empty.topology_keys = Some(Vec::new());
        empty.allocatable = Some(Box::new(VolumeNodeResources { count: None }));
        assert_eq!(builtin_driver_step(&[empty], "n1"), None);
        // Mutable drift: replaced in place.
        assert_eq!(
            builtin_driver_step(&[drv(BUILTIN, "n1", &[], Some(5)), ext.clone()], "n1"),
            Some(vec![want.clone(), ext.clone()])
        );
        // Immutable drift: removed first, appended by the next step.
        for bad in [
            drv(BUILTIN, "old", &[], None),
            drv(BUILTIN, "n1", &["z"], None),
        ] {
            let removed = builtin_driver_step(&[bad, ext.clone()], "n1").expect("removal");
            assert_eq!(removed, vec![ext.clone()]);
            assert_eq!(
                builtin_driver_step(&removed, "n1"),
                Some(vec![ext.clone(), want.clone()])
            );
        }
        assert_eq!(
            remove_builtin_driver(&[want.clone(), ext.clone()]),
            Some(vec![ext.clone()])
        );
        assert_eq!(remove_builtin_driver(core::slice::from_ref(&ext)), None);
        // The provisioner takes the same steps.
        let c = crate::csi_provisioner::csi_node_with_driver(None, "n1").unwrap();
        assert_eq!(c.spec.drivers, Some(vec![want.clone()]));
        assert!(crate::csi_provisioner::csi_node_with_driver(Some(&c), "n1").is_none());
        let mut drifted = c;
        drifted.spec.drivers = Some(vec![drv(BUILTIN, "old", &[], Some(2)), ext.clone()]);
        let step = crate::csi_provisioner::csi_node_with_driver(Some(&drifted), "n1").unwrap();
        assert_eq!(step.spec.drivers, Some(vec![ext.clone()]));
        let step = crate::csi_provisioner::csi_node_with_driver(Some(&step), "n1").unwrap();
        assert_eq!(step.spec.drivers, Some(vec![ext, want]));
    }

    #[test]
    fn install_adds_the_exact_entry_and_keeps_builtin_and_others() {
        let existing = [
            drv(BUILTIN, "n1", &[], None),
            drv("b.csi", "b-id", &[], None),
        ];
        let want = drv("seaweedfs-csi-driver", "n1", &["zone"], Some(7));
        let next = install_driver(&existing, &want).unwrap().expect("changed");
        assert_eq!(
            next,
            [existing[0].clone(), existing[1].clone(), want.clone()]
        );
        // Converged: no further write.
        assert!(install_driver(&next, &want).unwrap().is_none());
    }

    #[test]
    fn builtin_entries_are_never_installed_changed_or_removed() {
        let existing = [drv(BUILTIN, "n1", &[], None)];
        let forged = drv(BUILTIN, "evil", &["x"], Some(1));
        assert!(install_driver(&existing, &forged).unwrap().is_none());
        assert!(install_driver(&[], &forged).unwrap().is_none());
        assert!(remove_driver(&existing, BUILTIN, &ids(&["n1"])).is_none());
    }

    #[test]
    fn remove_drops_only_the_named_external_driver() {
        let existing = [
            drv("a.csi", "a", &[], None),
            drv(BUILTIN, "n1", &[], None),
            drv("b.csi", "b", &[], None),
        ];
        // Another writer's entry (a `nodeID` neither published nor observed
        // by this sync) is never removed by name.
        assert!(remove_driver(&existing, "a.csi", &ids(&["a-other"])).is_none());
        let next = remove_driver(&existing, "a.csi", &ids(&["a-old", "a"])).expect("changed");
        assert_eq!(next, [existing[1].clone(), existing[2].clone()]);
        assert!(remove_driver(&next, "a.csi", &ids(&["a"])).is_none());
        assert!(remove_driver(&next, "gone.csi", &ids(&["a"])).is_none());
    }

    #[test]
    fn allocatable_changes_in_place_and_key_order_is_not_a_change() {
        let existing = [drv("a.csi", "a", &["k2", "k1"], Some(3))];
        // Same key set in another order, same allocatable: converged.
        assert!(
            install_driver(&existing, &drv("a.csi", "a", &["k1", "k2"], Some(3)))
                .unwrap()
                .is_none()
        );
        let next = install_driver(&existing, &drv("a.csi", "a", &["k1", "k2"], Some(9)))
            .unwrap()
            .expect("allocatable changed");
        // Kept verbatim except allocatable (the stored key order survives,
        // which `ValidateCSINodeUpdate` compares as a slice).
        assert_eq!(next, [drv("a.csi", "a", &["k2", "k1"], Some(9))]);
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
            rk_api_storage::validation::validate_csi_node_update(&mk(&next), &mk(&existing))
                .is_empty()
        );
    }

    /// Astra R2 scope cut: a changed `nodeID` / topology key set is refused
    /// (never a delete-then-re-add), naming the way out.
    #[test]
    fn immutable_changes_are_refused() {
        let existing = [
            drv(BUILTIN, "n1", &[], None),
            drv("a.csi", "old-id", &["zone"], None),
        ];
        for want in [
            drv("a.csi", "new-id", &["zone"], None),
            drv("a.csi", "old-id", &["zone", "rack"], None),
            drv("a.csi", "old-id", &[], None),
        ] {
            let err = install_driver(&existing, &want).unwrap_err();
            assert!(err.contains("immutable"), "{err}");
            assert!(err.contains("deregister"), "{err}");
        }
    }

    /// Astra R1 P1-2: invalid candidates are refused before anything is
    /// written.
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
        ] {
            let err = validate_candidate("n1", &bad).expect_err(&bad.name);
            assert!(!err.is_transient(), "{err}");
        }
        let mut wide = candidate("ok.csi", "id", &[]);
        wide.topology = (0..=MAX_TOPOLOGY_SEGMENTS)
            .map(|i| (format!("topology.example.com/k{i}"), "v".to_owned()))
            .collect();
        let err = validate_candidate("n1", &wide).unwrap_err();
        assert!(err.message().contains("topology segments"), "{err}");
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

    fn meta(labels: &[(&str, &str)], ids: Option<&str>) -> ObjectMeta {
        let map = |kv: &[(&str, &str)]| -> BTreeMap<String, String> {
            kv.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        ObjectMeta {
            name: "n1".to_owned(),
            labels: (!labels.is_empty()).then(|| map(labels)),
            annotations: ids.map(|v| map(&[(NODE_ID_ANNOTATION, v), ("other", "x")])),
            ..ObjectMeta::default()
        }
    }

    fn topo(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// F-321: installing writes the `NodeGetInfo` topology segments as
    /// `Node` labels and the `nodeID` into the nodeid annotation (other
    /// drivers' entries kept, keys sorted as Go's `encoding/json`).
    #[test]
    fn install_node_info_adds_topology_labels_and_node_id() {
        let t = topo(&[("topology.hostpath.csi/node", "n1")]);
        let m = meta(&[("kubernetes.io/hostname", "n1")], None);
        let c = install_node_info(&m, "hostpath.csi.k8s.io", "n1", &t).unwrap();
        assert_eq!(c.labels, t);
        assert_eq!(
            c.node_id_annotation,
            Some(Some(r#"{"hostpath.csi.k8s.io":"n1"}"#.to_owned()))
        );
        // Converged: nothing to write.
        let m = meta(
            &[("topology.hostpath.csi/node", "n1")],
            Some(r#"{"hostpath.csi.k8s.io":"n1"}"#),
        );
        let c = install_node_info(&m, "hostpath.csi.k8s.io", "n1", &t).unwrap();
        assert!(c.is_empty(), "{c:?}");
        // Another driver's entry is kept; a changed nodeID is updated.
        let m = meta(&[], Some(r#"{"z.csi":"z-1","a.csi":"old"}"#));
        let c = install_node_info(&m, "a.csi", "new", &BTreeMap::new()).unwrap();
        assert!(c.labels.is_empty());
        assert_eq!(
            c.node_id_annotation,
            Some(Some(r#"{"a.csi":"new","z.csi":"z-1"}"#.to_owned()))
        );
        // Only missing labels are written.
        let t2 = topo(&[
            ("topology.example.com/zone", "z1"),
            ("topology.example.com/rack", "r1"),
        ]);
        let m = meta(
            &[("topology.example.com/zone", "z1")],
            Some(r#"{"a.csi":"a"}"#),
        );
        let c = install_node_info(&m, "a.csi", "a", &t2).unwrap();
        assert_eq!(c.labels, topo(&[("topology.example.com/rack", "r1")]));
        assert_eq!(c.node_id_annotation, None);
    }

    /// F-321: an existing label with another value is a collision (an
    /// error, nothing to write), never an overwrite.
    #[test]
    fn topology_label_collision_is_refused() {
        let m = meta(&[("topology.example.com/zone", "z1")], None);
        let t = topo(&[("topology.example.com/zone", "z2")]);
        let err = install_node_info(&m, "a.csi", "a", &t).unwrap_err();
        assert!(err.contains("topology value collision"), "{err}");
        assert!(err.contains(r#""topology.example.com/zone":"z1""#), "{err}");
    }

    /// F-321: uninstalling removes only that driver's nodeid entry (the
    /// annotation when it was the last); topology labels stay (upstream).
    #[test]
    fn uninstall_node_info_removes_only_the_node_id_entry() {
        let m = meta(
            &[("topology.example.com/zone", "z1")],
            Some(r#"{"a.csi":"a","b.csi":"b"}"#),
        );
        let a = ids(&["a"]);
        assert!(
            uninstall_node_info(&m, "a.csi", &ids(&["a-other"]))
                .unwrap()
                .is_empty(),
            "another writer's nodeID stays"
        );
        let c = uninstall_node_info(&m, "a.csi", &a).unwrap();
        assert!(c.labels.is_empty());
        assert_eq!(
            c.node_id_annotation,
            Some(Some(r#"{"b.csi":"b"}"#.to_owned()))
        );
        let m = meta(&[], Some(r#"{"a.csi":"a"}"#));
        let c = uninstall_node_info(&m, "a.csi", &a).unwrap();
        assert_eq!(c.node_id_annotation, Some(None), "last entry: removed");
        assert!(uninstall_node_info(&m, "gone.csi", &a).unwrap().is_empty());
        assert!(
            uninstall_node_info(&meta(&[], None), "a.csi", &a)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn node_id_annotation_parsing_matches_upstream() {
        assert!(node_id_map(&meta(&[], Some(""))).unwrap().is_empty());
        assert!(node_id_map(&meta(&[], Some("null"))).unwrap().is_empty());
        for bad in ["not json", r#"{"a.csi":1}"#, r#"["a"]"#] {
            let m = meta(&[], Some(bad));
            let err = node_id_map(&m).unwrap_err();
            assert!(err.contains("failed to parse node's"), "{err}");
            assert!(install_node_info(&m, "a.csi", "a", &BTreeMap::new()).is_err());
            assert!(uninstall_node_info(&m, "a.csi", &ids(&["a"])).is_err());
        }
        // Go's encoding/json HTML-escapes; the result still round-trips.
        let ids = topo(&[("a.csi", "<&>\u{2028}")]);
        let enc = encode_node_id_map(&ids);
        assert_eq!(enc, r#"{"a.csi":"\u003c\u0026\u003e\u2028"}"#);
        let m = meta(&[], Some(&enc));
        assert_eq!(node_id_map(&m).unwrap(), ids);
    }

    #[test]
    fn node_merge_patch_is_guarded_and_metadata_only() {
        let c = NodeInfoChange {
            labels: topo(&[("topology.example.com/zone", "z1")]),
            node_id_annotation: Some(Some(r#"{"a.csi":"a"}"#.to_owned())),
        };
        let v: serde_json::Value = serde_json::from_slice(&c.merge_patch("42")).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"metadata": {
                "resourceVersion": "42",
                "labels": {"topology.example.com/zone": "z1"},
                "annotations": {NODE_ID_ANNOTATION: r#"{"a.csi":"a"}"#},
            }})
        );
        let rm = NodeInfoChange {
            node_id_annotation: Some(None),
            ..NodeInfoChange::default()
        };
        let v: serde_json::Value = serde_json::from_slice(&rm.merge_patch("7")).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"metadata": {
                "resourceVersion": "7",
                "annotations": {NODE_ID_ANNOTATION: null},
            }})
        );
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
