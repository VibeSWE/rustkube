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
//! * **One operation queue per driver (F-321 A2-4).** Like upstream's
//!   operation executor, every operation of one driver (a registration
//!   attempt, a re-application, an undo) runs strictly one at a time, to
//!   completion. An operation owns every write it issued until that write
//!   settled: the hook's operation runs as its own task, so the watcher's
//!   hook deadline answers the plugin while the operation keeps awaiting
//!   its writes, then undoes the attempt. A write whose outcome is unknown
//!   (`504`, transport failure: it may still commit) counts as settled only
//!   once its object moved past the `resourceVersion` it was guarded by
//!   (or, a creation, once the object exists); until then the undo is
//!   retried and owns everything.
//! * **Failed registrations are unpublished.** Like upstream
//!   `RegisterPlugin`, which calls `UninstallCSIDriver` when installing
//!   fails, a registration attempt that failed, whose hook was gone when it
//!   finished, or that was never committed is undone by its own operation
//!   before it answers, unless a registration of that driver is in place
//!   (the loop then converges what is registered); the loop retries an
//!   undo left unfinished.
//! * **Removal by identity, not by name.** An operation records, before
//!   each write is sent, the identity it writes: the `Node` UID it read and
//!   the `nodeID`. An undo removes a `CSINode` entry, then a nodeid entry
//!   (labels stay) only if it carries exactly such an identity on the
//!   `Node` read in the same `resourceVersion`-guarded write
//!   (compare-and-delete). `nodeID`s merely observed (another writer's
//!   replacement, a same-name `Node` recreated with a new UID) are never
//!   removed.
//! * **Convergence.** A background loop re-applies the registered drivers on
//!   every registry change and every [`RESYNC`] (a deleted or edited
//!   `CSINode` is healed), each read from the registry by an operation of
//!   that driver, and undoes every driver that is not registered (any
//!   more) and that this sync owns something of, `Deregistered` events
//!   lost or not. A driver whose operation is running is skipped, never
//!   waited for. The re-application converges the `CSINode` entry and the
//!   nodeid entry, never labels.
//! * **Start-up reconciliation.** State does not survive a restart, so the
//!   first pass takes a start-up snapshot: every external driver's
//!   `nodeID` published in `CSINode` or the nodeid annotation, bound to the
//!   `Node` UID. Once [`STARTUP_RECONCILE_GRACE`] has passed (time for live
//!   plugins to re-register through the watcher's initial scan), those
//!   identities are undone like an operation's for drivers that are not
//!   registered (an interrupted publication, or a driver gone while the
//!   node was down); a failed registration attempt undoes its driver's at
//!   once. The snapshot is never taken again: what appears later is never
//!   reclaimed by it. Failures are logged (once per distinct error) and
//!   retried with capped backoff.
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
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot};

use crate::audit::AuditingLoopback;
use crate::log;

/// Drivers whose `CSINode` entries are owned by in-process components (see
/// [`crate::csi_provisioner::csi_node_with_driver`]); never touched here.
pub const BUILTIN_DRIVERS: [&str; 1] = [rk_csi_local::DRIVER_NAME];

/// Periodic re-application of the registry (heals deleted / edited objects).
pub const RESYNC: Duration = Duration::from_secs(15);

/// After start-up, how long the external drivers of the start-up snapshot
/// have to register again before [start-up reconciliation](self) removes
/// them (the snapshot itself is read at start-up, never again).
pub const STARTUP_RECONCILE_GRACE: Duration = Duration::from_secs(300);

/// How long a registration operation whose candidate the hook took waits
/// for the watcher to commit it (the watcher commits right after the hook
/// returns) before undoing it as never committed. Meanwhile no other
/// operation of the driver runs, so the registry's older entry is never
/// re-applied over the newer publication.
pub const COMMIT_WAIT: Duration = Duration::from_secs(30);

/// Error key of a failed start-up snapshot read in [`CsiNodeSync::pass`]'s
/// result.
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

const _: () = assert!(WRITE_BACKOFF_INITIAL.as_millis() < WRITE_BACKOFF_MAX.as_millis());
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < PASS_RETRY_MAX.as_millis());
const _: () = assert!(PASS_RETRY_MAX.as_millis() > RESYNC.as_millis());
const _: () = assert!(STARTUP_RECONCILE_GRACE.as_millis() > COMMIT_WAIT.as_millis());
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

// ------------------------------------------------------------ desired state

/// What the registry wants published on this node, as one pass sees it
/// (the input of [`plan_node`] and [`plan_csi_drivers`]).
#[derive(Clone, Debug, Default)]
pub struct Desired {
    /// Registered external drivers to publish, by name (each passed
    /// [`validate_candidate`]).
    pub drivers: BTreeMap<String, Arc<RegisteredCsiDriver>>,
    /// Registered drivers that cannot be published (invalid): whatever is
    /// published for them is left as it is.
    pub keep: BTreeSet<String>,
    /// Whether entries of drivers the registry does not list are removed:
    /// the watcher's initial scan completed (the start-up fence).
    pub prune: bool,
    /// The built-in driver's state.
    pub builtin: BuiltinDriverState,
}

/// One `Node` write converging its metadata to a [`Desired`] state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodePlan {
    /// The write (empty when converged).
    pub change: NodeInfoChange,
    /// Drivers whose topology labels collide with the `Node`'s (driver →
    /// error): nothing of them is written to either object.
    pub blocked: BTreeMap<String, String>,
}

/// Plans the `Node` write (upstream `updateNodeIDInNode` +
/// `updateTopologyLabels` per registered driver): each desired driver's
/// `nodeID` set in [`NODE_ID_ANNOTATION`] and its topology segments the
/// `Node` lacks added as labels, unless one of them collides (the driver is
/// then [`NodePlan::blocked`]). With `removals` (and past the start-up
/// fence, [`Desired::prune`]), entries of drivers that are neither desired,
/// kept, blocked nor built-in leave the map (removed once empty). Labels
/// are never removed; other drivers' entries are kept.
///
/// # Errors
/// An unparsable annotation (upstream refuses to rewrite it).
pub fn plan_node(meta: &ObjectMeta, want: &Desired, removals: bool) -> Result<NodePlan, String> {
    let current = node_id_map(meta)?;
    let (labels, blocked) = topology_plan(meta, want);
    let mut ids = current.clone();
    for (name, d) in &want.drivers {
        if !blocked.contains_key(name) {
            ids.insert(name.clone(), d.node_id.clone());
        }
    }
    if removals && want.prune {
        ids.retain(|name, _| {
            want.drivers.contains_key(name)
                || want.keep.contains(name)
                || blocked.contains_key(name)
                || is_builtin_driver(name)
        });
    }
    let node_id_annotation =
        (ids != current).then(|| (!ids.is_empty()).then(|| encode_node_id_map(&ids)));
    Ok(NodePlan {
        change: NodeInfoChange {
            labels,
            node_id_annotation,
        },
        blocked,
    })
}

/// The topology labels the desired drivers need that `meta` lacks, and the
/// drivers blocked by a collision (a label of `meta`, or one another
/// desired driver adds, with another value): upstream
/// `updateTopologyLabels`, per driver.
fn topology_plan(
    meta: &ObjectMeta,
    want: &Desired,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    let mut blocked = BTreeMap::new();
    for (name, d) in &want.drivers {
        let mut add = BTreeMap::new();
        let mut collision = None;
        for (k, v) in &d.topology {
            let have = meta
                .labels
                .as_ref()
                .and_then(|l| l.get(k))
                .or_else(|| labels.get(k));
            match have {
                Some(cur) if cur == v => {}
                Some(cur) => {
                    collision = Some(topology_collision(k, v, cur));
                    break;
                }
                None => {
                    add.insert(k.clone(), v.clone());
                }
            }
        }
        match collision {
            Some(e) => {
                blocked.insert(name.clone(), e);
            }
            None => labels.extend(add),
        }
    }
    (labels, blocked)
}

/// Plans the next `spec.drivers` (one `PUT` / `POST`) converging toward a
/// [`Desired`] state; `None` when converged. Each desired driver gets its
/// exact entry: appended when absent, `allocatable` updated in place (the
/// stored entry, topology key order included, is otherwise kept verbatim);
/// one with another `nodeID` or topology key set (immutable) is removed by
/// this write and appended by the next one, over a fresh read. Past the
/// start-up fence, entries of drivers the registry does not list are
/// removed. Entries of kept and `blocked` drivers stay as they are and are
/// never added. The built-in entry follows [`Desired::builtin`]: left
/// alone, converged to [`builtin_driver_entry`] of `node`, or removed
/// (past the fence).
#[must_use]
pub fn plan_csi_drivers(
    existing: &[CSINodeDriver],
    want: &Desired,
    blocked: &BTreeMap<String, String>,
    node: &str,
) -> Option<Vec<CSINodeDriver>> {
    let mut out = Vec::with_capacity(existing.len() + want.drivers.len() + 1);
    // Names listed after this write (kept or converged in place), and
    // names whose entry this write removes for an immutable change.
    let mut listed = BTreeSet::new();
    let mut replaced = BTreeSet::new();
    for e in existing {
        let name = e.name.as_str();
        let target = if is_builtin_driver(name) {
            match want.builtin {
                BuiltinDriverState::Unmanaged => Some(e.clone()),
                BuiltinDriverState::Ready => Some(builtin_driver_entry(node)),
                BuiltinDriverState::Unavailable => (!want.prune).then(|| e.clone()),
            }
        } else if blocked.contains_key(name) || want.keep.contains(name) {
            Some(e.clone())
        } else {
            match want.drivers.get(name) {
                Some(d) => Some(d.to_csi_node_driver()),
                None => (!want.prune).then(|| e.clone()),
            }
        };
        let Some(target) = target else {
            continue;
        };
        if !same_immutable_set(e, &target) {
            replaced.insert(name);
            continue;
        }
        listed.insert(name);
        if allocatable_count(e) == allocatable_count(&target) {
            out.push(e.clone());
        } else {
            let mut kept = e.clone();
            kept.allocatable = target.allocatable;
            out.push(kept);
        }
    }
    for (name, d) in &want.drivers {
        let name = name.as_str();
        if !listed.contains(name) && !replaced.contains(name) && !blocked.contains_key(name) {
            out.push(d.to_csi_node_driver());
        }
    }
    let builtin = rk_csi_local::DRIVER_NAME;
    if want.builtin == BuiltinDriverState::Ready
        && !listed.contains(builtin)
        && !replaced.contains(builtin)
    {
        out.push(builtin_driver_entry(node));
    }
    (out != existing).then_some(out)
}

/// Whether `have` and `want` share the fields `ValidateCSINodeUpdate`
/// keeps immutable: `nodeID` and the topology key set (absent = empty;
/// the order of an entry this sync did not write is not a change).
fn same_immutable_set(have: &CSINodeDriver, want: &CSINodeDriver) -> bool {
    have.node_id == want.node_id && topology_set(have) == topology_set(want)
}

/// Who owns a `CSINode` ([`csi_node_owner`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsiNodeOwner {
    /// An owner reference to the current `Node` (its UID): reconciled.
    Current,
    /// No owner reference to a `Node` of that name: adopted (the reference
    /// is added by the next write).
    Missing,
    /// Owned by an earlier incarnation of the `Node` (another UID only):
    /// deleted and recreated from the registry, never adopted.
    Stale,
}

/// [`CsiNodeOwner`] of a `CSINode` with metadata `meta` for `node`.
#[must_use]
pub fn csi_node_owner(meta: &ObjectMeta, node: &Node) -> CsiNodeOwner {
    let (name, uid) = (&node.metadata.name, &node.metadata.uid);
    let mut refs = meta
        .owner_references
        .iter()
        .filter(|r| r.kind == "Node" && r.api_version == "v1" && &r.name == name)
        .peekable();
    if refs.peek().is_none() {
        CsiNodeOwner::Missing
    } else if uid.is_empty() || refs.any(|r| &r.uid == uid) {
        CsiNodeOwner::Current
    } else {
        CsiNodeOwner::Stale
    }
}

/// Whether `node` and `csi` show `driver` published: its `nodeID` in
/// [`NODE_ID_ANNOTATION`], every topology segment as a label, and its exact
/// `CSINode` entry (`nodeID`, topology key set, `allocatable.count`).
#[must_use]
pub fn published(driver: &RegisteredCsiDriver, node: Option<&Node>, csi: Option<&CSINode>) -> bool {
    let Some(node) = node else {
        return false;
    };
    let id_ok =
        node_id_map(&node.metadata).is_ok_and(|ids| ids.get(&driver.name) == Some(&driver.node_id));
    let labels_ok = driver
        .topology
        .iter()
        .all(|(k, v)| node.metadata.labels.as_ref().and_then(|l| l.get(k)) == Some(v));
    let want = driver.to_csi_node_driver();
    let entry_ok = csi
        .and_then(|c| c.spec.drivers.as_ref())
        .into_iter()
        .flatten()
        .any(|e| {
            e.name == want.name
                && same_immutable_set(e, &want)
                && allocatable_count(e) == allocatable_count(&want)
        });
    id_ok && labels_ok && entry_ok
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
/// one of `node_ids` (what this sync's operations wrote: never another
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
/// `node_ids` (what this sync's operations wrote: unlike upstream's removal
/// by name, never another writer's replacement). Topology labels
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

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a failed write may have applied, or may still apply: anything
/// but an API status the apiserver answers without writing (`4xx`; `503`,
/// a store failure that definitely did not mutate). An uncertain `504`, a
/// transport failure or an undecodable answer may still commit (a queued
/// Raft write is not cancelled with its request).
fn may_have_applied(e: &ClientError) -> bool {
    !e.status_code()
        .is_some_and(|c| (400..500).contains(&c) || c == 503)
}

struct SyncInner<C> {
    client: C,
    ctx: RequestContext,
    node: String,
    registry: CsiPluginRegistry,
    /// One serialized operation queue per driver name (upstream's operation
    /// executor): registration attempts, re-applications and undos of one
    /// driver run strictly one at a time, each to completion, every write
    /// it issued included.
    slots: Mutex<BTreeMap<String, SlotRef>>,
    /// Source of operation generations.
    generations: std::sync::atomic::AtomicU64,
    /// Wakes the loop for a prompt pass (a failed / cancelled registration
    /// attempt to undo).
    wake: tokio::sync::Notify,
    /// Start of this sync (the start-up grace counts from here).
    started: Instant,
    /// [`STARTUP_RECONCILE_GRACE`], shorter in tests.
    startup_grace: Duration,
    /// [`COMMIT_WAIT`], shorter in tests.
    commit_wait: Duration,
    /// The start-up snapshot (see the module docs): what external drivers
    /// `CSINode` and the nodeid annotation listed when this sync first read
    /// them, not yet handed to their queues; `None` until read.
    startup: Mutex<Option<BTreeMap<String, BTreeSet<Written>>>>,
    /// [`BuiltinDriverState`] of this node ([`CsiNodeSync::with_builtin_driver`]).
    builtin: std::sync::atomic::AtomicU8,
}

/// What one operation published for a driver (F-321 A2-4): the `Node` it
/// wrote to (UID) and the `nodeID` it wrote. Undo compares live entries
/// against exactly these, never against a name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Written {
    node_uid: String,
    node_id: String,
}

/// The object a write targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Object {
    Node,
    CsiNode,
}

/// A write whose outcome is unknown ([`may_have_applied`]): it can still
/// commit, at its precondition.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Unsettled {
    object: Object,
    /// The `resourceVersion` it is guarded by; `None`: a `CSINode`
    /// creation (guarded by the object's absence).
    precondition: Option<String>,
}

impl Unsettled {
    /// Settled once its object moved past the precondition (a guarded
    /// write then applied already or can never apply): another
    /// `resourceVersion`, the object gone, or (a creation) the object
    /// present. One read of the object as it was can never establish it.
    fn settled(&self, node_rv: Option<&str>, csi_rv: Option<&str>) -> bool {
        let live = match self.object {
            Object::Node => node_rv,
            Object::CsiNode => csi_rv,
        };
        match (&self.precondition, live) {
            (None, live) => live.is_some(),
            (Some(_), None) => true,
            (Some(want), Some(live)) => want != live,
        }
    }
}

/// One driver's operation queue (see [`SyncInner::slots`]).
#[derive(Debug, Default)]
struct Slot {
    /// What operations of this process published (or converged, for a
    /// registration) and no undo removed yet, each with the generation of
    /// the operation that last wrote it (`0`: the start-up snapshot).
    owned: BTreeMap<Written, u64>,
    /// Writes of these operations whose outcome is still unknown.
    unsettled: Vec<Unsettled>,
}

impl Slot {
    fn is_empty(&self) -> bool {
        self.owned.is_empty() && self.unsettled.is_empty()
    }
}

type SlotRef = Arc<AsyncMutex<Slot>>;

impl<C> SyncInner<C> {
    /// `name`'s operation queue.
    fn slot(&self, name: &str) -> SlotRef {
        Arc::clone(lock(&self.slots).entry(name.to_owned()).or_default())
    }

    fn next_generation(&self) -> u64 {
        self.generations
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1
    }

    /// Hands `name`'s start-up snapshot identities to its queue (`slot`,
    /// held).
    fn adopt_startup(&self, name: &str, slot: &mut Slot) {
        let ids = lock(&self.startup).as_mut().and_then(|m| m.remove(name));
        for w in ids.into_iter().flatten() {
            slot.owned.entry(w).or_insert(0);
        }
    }

    /// Drops the queues no operation holds or waits for that own nothing.
    fn prune(&self) {
        lock(&self.slots).retain(|_, s| {
            Arc::strong_count(s) > 1 || s.try_lock().map_or(true, |s| !s.is_empty())
        });
    }
}

/// What [`CsiNodeSync::uninstall`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UninstallOutcome {
    /// Converged: nothing this sync's operations published for the driver
    /// is listed any more, in `CSINode` or the `Node`'s
    /// [`NODE_ID_ANNOTATION`], and none of their writes is unsettled
    /// (`wrote`: this call removed an entry); another writer's replacement
    /// stays. Built-in drivers are never removed and report
    /// `Done { wrote: false }`.
    Done {
        /// Whether this call removed an entry.
        wrote: bool,
    },
    /// The driver is registered (again): nothing to remove.
    Registered,
    /// Retry later: another operation of the driver is running, or one of
    /// their writes is still unsettled (it may commit yet).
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
                slots: Mutex::new(BTreeMap::new()),
                generations: std::sync::atomic::AtomicU64::new(0),
                wake: tokio::sync::Notify::new(),
                started: Instant::now(),
                startup_grace: STARTUP_RECONCILE_GRACE,
                commit_wait: COMMIT_WAIT,
                startup: Mutex::new(None),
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

    /// Overrides [`COMMIT_WAIT`] (tests). Call before cloning.
    #[cfg(test)]
    pub(crate) fn with_commit_wait(mut self, wait: Duration) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.commit_wait = wait;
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

    /// Whether this sync still owns something of `name` (a publication not
    /// undone yet, or an unsettled write); `true` while an operation of
    /// `name` runs.
    #[cfg(test)]
    pub(crate) fn is_known(&self, name: &str) -> bool {
        lock(&self.inner.slots)
            .get(name)
            .is_some_and(|s| s.try_lock().map_or(true, |s| !s.is_empty()))
    }

    /// Waits until no operation of `name` runs (tests).
    #[cfg(test)]
    pub(crate) async fn idle(&self, name: &str) {
        let slot = self.inner.slot(name);
        drop(slot.lock().await);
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
    /// retried on conflicts and transient failures. A write that may still
    /// commit is recorded in `unsettled`. `Ok(true)` when a write happened.
    async fn update_csi_node<F>(
        &self,
        merge: F,
        unsettled: &mut Vec<Unsettled>,
    ) -> Result<bool, SyncError>
    where
        F: Fn(Option<&Node>, &[CSINodeDriver]) -> Result<Option<Vec<CSINodeDriver>>, SyncError>
            + Sync,
    {
        let mut attempt = 0;
        loop {
            match Box::pin(self.csi_node_step(&merge, unsettled)).await {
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
    async fn csi_node_step<F>(
        &self,
        merge: &F,
        unsettled: &mut Vec<Unsettled>,
    ) -> Result<bool, SyncError>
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
            if let Err(e) = Box::pin(self.inner.client.create_typed(
                &self.inner.ctx,
                &obj,
                &CreateOptions::default(),
            ))
            .await
            {
                if may_have_applied(&e) {
                    unsettled.push(Unsettled {
                        object: Object::CsiNode,
                        precondition: None,
                    });
                }
                return Err(api_err("create CSINode", &e));
            }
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
        let precondition = existing.metadata.resource_version.clone();
        let obj = Kube::new(existing);
        if let Err(e) = Box::pin(self.inner.client.update_typed(
            &self.inner.ctx,
            &obj,
            &UpdateOptions::default(),
        ))
        .await
        {
            if may_have_applied(&e) {
                unsettled.push(Unsettled {
                    object: Object::CsiNode,
                    precondition: Some(precondition),
                });
            }
            return Err(api_err("update CSINode", &e));
        }
        Ok(true)
    }

    /// Converges this node's `Node` metadata through `change` (see the
    /// module docs): each attempt is one `GET` and at most one guarded
    /// `nodes/status` merge patch, retried on conflicts and transient
    /// failures. A missing `Node` is transient unless `missing_ok` (nothing
    /// to remove from it). A write that may still commit is recorded in
    /// `unsettled`. `Ok(true)` when a write happened.
    async fn update_node<F>(
        &self,
        missing_ok: bool,
        change: F,
        unsettled: &mut Vec<Unsettled>,
    ) -> Result<bool, SyncError>
    where
        F: Fn(&ObjectMeta) -> Result<NodeInfoChange, SyncError> + Sync,
    {
        let mut attempt = 0;
        loop {
            match Box::pin(self.node_step(missing_ok, &change, unsettled)).await {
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
    async fn node_step<F>(
        &self,
        missing_ok: bool,
        change: &F,
        unsettled: &mut Vec<Unsettled>,
    ) -> Result<bool, SyncError>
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
        let precondition = node.metadata.resource_version;
        let patch = PatchBody::merge_patch(c.merge_patch(&precondition));
        if let Err(e) = Box::pin(self.inner.client.patch_status::<Kube<Node>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            patch,
            &PatchOptions::default(),
        ))
        .await
        {
            if may_have_applied(&e) {
                unsettled.push(Unsettled {
                    object: Object::Node,
                    precondition: Some(precondition),
                });
            }
            return Err(api_err("patch Node", &e));
        }
        Ok(true)
    }

    /// Publishes `driver` (upstream order: the `Node` annotation entry, plus
    /// its topology labels for an actual registration (`labels`), then the
    /// `CSINode` entry) as operation `generation` holding `slot`. Each
    /// write's identity (the `Node` UID it read, the `nodeID`) is recorded
    /// in `slot` before the write is sent, an unsettled write as such. An
    /// immutable `CSINode` conflict is refused before the `Node` is touched,
    /// a topology collision before anything is written.
    async fn install_locked(
        &self,
        slot: &mut Slot,
        generation: u64,
        driver: &RegisteredCsiDriver,
        labels: bool,
    ) -> Result<bool, SyncError> {
        let name = driver.name.as_str();
        let want = driver.to_csi_node_driver();
        let Slot { owned, unsettled } = slot;
        let owned = Mutex::new(owned);
        let record = |node_uid: &str| {
            if !node_uid.is_empty() {
                let w = Written {
                    node_uid: node_uid.to_owned(),
                    node_id: driver.node_id.clone(),
                };
                lock(&owned).insert(w, generation);
            }
        };
        if let Some(c) = self.get_csi_node().await? {
            install_driver(c.spec.drivers.as_deref().unwrap_or_default(), &want)
                .map_err(|m| sync_err(false, m))?;
        }
        let no_labels = BTreeMap::new();
        let topology = if labels { &driver.topology } else { &no_labels };
        let change = |meta: &ObjectMeta| -> Result<NodeInfoChange, SyncError> {
            let c = install_node_info(meta, name, &driver.node_id, topology)
                .map_err(|m| sync_err(false, m))?;
            record(&meta.uid);
            Ok(c)
        };
        let node_wrote = Box::pin(self.update_node(false, change, unsettled)).await?;
        let merge = |node: Option<&Node>,
                     existing: &[CSINodeDriver]|
         -> Result<Option<Vec<CSINodeDriver>>, SyncError> {
            let node = node.ok_or_else(|| {
                sync_err(
                    true,
                    format!("Node {} is not registered yet", self.inner.node),
                )
            })?;
            let next = install_driver(existing, &want).map_err(|m| sync_err(false, m))?;
            record(&node.metadata.uid);
            Ok(next)
        };
        let csi_wrote = Box::pin(self.update_csi_node(merge, unsettled)).await?;
        Ok(node_wrote || csi_wrote)
    }

    /// Removes, as the operation holding `slot`, what this sync's
    /// operations published for the unregistered external driver `name`:
    /// a `CSINode` entry, then a nodeid entry (upstream order; labels
    /// stay), each only if it carries exactly an identity `slot` owns on
    /// the `Node` (UID) read in the same `resourceVersion`-guarded write
    /// (compare-and-delete), so another writer's replacement stays. Writes
    /// whose outcome was unknown are settled first ([`Unsettled::settled`]);
    /// while one is not, the undo is [`UninstallOutcome::Deferred`] (it
    /// may commit yet) and `slot` keeps everything. Done, `slot` is
    /// emptied.
    async fn undo_locked(
        &self,
        slot: &mut Slot,
        name: &str,
    ) -> Result<UninstallOutcome, SyncError> {
        let unregistered = || self.inner.registry.get(name).is_none();
        if !unregistered() {
            return Ok(UninstallOutcome::Registered);
        }
        if slot.is_empty() {
            return Ok(UninstallOutcome::Done { wrote: false });
        }
        if !slot.unsettled.is_empty() {
            let node_rv = self.get_node().await?.map(|n| n.metadata.resource_version);
            let csi_rv = self
                .get_csi_node()
                .await?
                .map(|c| c.metadata.resource_version);
            slot.unsettled
                .retain(|u| !u.settled(node_rv.as_deref(), csi_rv.as_deref()));
        }
        let owned = &slot.owned;
        let ids = |uid: &str| -> BTreeSet<String> {
            owned
                .keys()
                .filter(|w| w.node_uid == uid)
                .map(|w| w.node_id.clone())
                .collect()
        };
        // A removal is guarded by the `resourceVersion` its check read:
        // applied late, it still removes only what was this sync's then.
        let mut removals_unsettled = Vec::new();
        let csi_wrote = Box::pin(self.update_csi_node(
            |node, existing| {
                if !unregistered() {
                    return Ok(None);
                }
                Ok(node.and_then(|n| remove_driver(existing, name, &ids(&n.metadata.uid))))
            },
            &mut removals_unsettled,
        ))
        .await?;
        let node_wrote = Box::pin(self.update_node(
            true,
            |meta| {
                if !unregistered() {
                    return Ok(NodeInfoChange::default());
                }
                uninstall_node_info(meta, name, &ids(&meta.uid)).map_err(|m| sync_err(false, m))
            },
            &mut removals_unsettled,
        ))
        .await?;
        if !unregistered() {
            return Ok(UninstallOutcome::Registered);
        }
        if !slot.unsettled.is_empty() {
            return Ok(UninstallOutcome::Deferred);
        }
        slot.owned.clear();
        Ok(UninstallOutcome::Done {
            wrote: csi_wrote || node_wrote,
        })
    }

    /// One publication operation of `driver`: validates, then publishes
    /// its `Node` labels / annotation entry and its `CSINode` entry (at
    /// most one write each), queued behind every other operation of that
    /// driver. `Ok(true)` when something was written. A failure is left to
    /// the loop's undo (the [hook](RegistrationHook) undoes its own
    /// attempts at once).
    ///
    /// # Errors
    /// Invalid candidates, immutable conflicts and topology label
    /// collisions (nothing written), API failures.
    pub async fn install(&self, driver: &RegisteredCsiDriver) -> Result<bool, SyncError> {
        let slot = self.inner.slot(&driver.name);
        let mut slot = slot.lock().await;
        let generation = self.inner.next_generation();
        validate_candidate(&self.inner.node, driver)?;
        Box::pin(self.install_locked(&mut slot, generation, driver, true)).await
    }

    /// A registration attempt (the hook's operation, see the module docs):
    /// validates and publishes `candidate`, then answers `reply`. Published
    /// and taken by the hook (`ack`), it waits for the watcher to commit
    /// exactly that candidate. Failed, answered to a hook that is gone, or
    /// never committed, it undoes the attempt while no registration of the
    /// driver exists, before answering. Runs to completion whether or not
    /// the hook is still waiting: every write it issued has settled by then.
    async fn register(
        &self,
        candidate: Arc<RegisteredCsiDriver>,
        reply: oneshot::Sender<Result<(), Status>>,
        ack: oneshot::Receiver<()>,
    ) {
        let name = candidate.name.as_str();
        let slot_ref = self.inner.slot(name);
        let mut slot = slot_ref.lock().await;
        let generation = self.inner.next_generation();
        let result = match validate_candidate(&self.inner.node, &candidate) {
            Ok(()) => Box::pin(self.install_locked(&mut slot, generation, &candidate, true)).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(_) => {
                let mut events = self.inner.registry.subscribe();
                let committed = reply.send(Ok(())).is_ok()
                    && ack.await.is_ok()
                    && self.await_commit(&candidate, &mut events).await;
                if !committed {
                    log::warn(
                        "csi-node-sync",
                        "register_uncommitted",
                        format!(
                            "node={} driver={} generation={generation}",
                            log::quote_value(&self.inner.node),
                            log::quote_value(name)
                        ),
                    );
                    Box::pin(self.compensate(&mut slot, name)).await;
                }
            }
            Err(e) => {
                log::warn(
                    "csi-node-sync",
                    "register_failed",
                    format!(
                        "node={} driver={} generation={generation} transient={} error={}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(name),
                        e.is_transient(),
                        log::quote_value(e.message())
                    ),
                );
                Box::pin(self.compensate(&mut slot, name)).await;
                let _answered = reply.send(Err(e.to_status()));
            }
        }
        let leftover = !slot.is_empty() && self.inner.registry.get(name).is_none();
        drop(slot);
        if leftover {
            self.inner.wake.notify_one();
        }
    }

    /// Whether the watcher commits exactly `candidate` (it does so right
    /// after the hook returns; bounded by [`COMMIT_WAIT`]).
    async fn await_commit(
        &self,
        candidate: &Arc<RegisteredCsiDriver>,
        events: &mut broadcast::Receiver<RegistryEvent>,
    ) -> bool {
        let committed = || {
            self.inner
                .registry
                .get(&candidate.name)
                .is_some_and(|d| Arc::ptr_eq(&d, candidate))
        };
        let deadline = tokio::time::Instant::now() + self.inner.commit_wait;
        loop {
            if committed() {
                return true;
            }
            match tokio::time::timeout_at(deadline, events.recv()).await {
                // Committed, even if rolled back since (the watcher's
                // decision: the loop converges what is registered).
                Ok(Ok(RegistryEvent::Registered(n))) if n == candidate.name => return true,
                Ok(Ok(_) | Err(broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => return committed(),
            }
        }
    }

    /// Undo of a failed, cancelled or uncommitted attempt (upstream
    /// `RegisterPlugin` → `UninstallCSIDriver`) by the operation holding
    /// `slot`, including what the start-up snapshot found published for
    /// the driver; a registration of `name` in place keeps everything (the
    /// loop converges it). What is left (an API failure, an unsettled
    /// write) the loop retries.
    async fn compensate(&self, slot: &mut Slot, name: &str) {
        if is_builtin_driver(name) {
            return;
        }
        if let Err(e) = Box::pin(self.read_startup()).await {
            self.warn_failed(STARTUP_RECONCILE_KEY, &e);
        }
        self.inner.adopt_startup(name, slot);
        match Box::pin(self.undo_locked(slot, name)).await {
            Ok(UninstallOutcome::Done { wrote: true }) => self.log_uninstalled(name),
            Ok(_) => {}
            Err(e) => self.warn_failed(name, &e),
        }
    }

    /// Reconciles the built-in driver's `CSINode` entry to `state`
    /// ([`Self::with_builtin_driver`]). `Ok(true)` when written.
    async fn reconcile_builtin(&self, state: BuiltinDriverState) -> Result<bool, SyncError> {
        let slot = self.inner.slot(rk_csi_local::DRIVER_NAME);
        let _op = slot.lock().await;
        let node = self.inner.node.as_str();
        // Convergence on every pass: nothing to undo, nothing to track.
        let mut untracked = Vec::new();
        match state {
            BuiltinDriverState::Unmanaged => Ok(false),
            BuiltinDriverState::Unavailable => {
                Box::pin(self.update_csi_node(
                    |_, existing| Ok(remove_builtin_driver(existing)),
                    &mut untracked,
                ))
                .await
            }
            BuiltinDriverState::Ready => {
                // At most two writes: removing an entry with immutable
                // drift, then (over a fresh read) appending the canonical
                // one.
                let mut wrote = false;
                for _ in 0..2 {
                    let step = Box::pin(self.update_csi_node(
                        |_, existing| Ok(builtin_driver_step(existing, node)),
                        &mut untracked,
                    ));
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
    /// registry by the operation holding `slot`. `Ok(true)` when written.
    async fn reapply_locked(&self, slot: &mut Slot, name: &str) -> Result<bool, SyncError> {
        let Some(driver) = self.inner.registry.get(name) else {
            return Ok(false);
        };
        let generation = self.inner.next_generation();
        validate_candidate(&self.inner.node, &driver)?;
        // Convergence, not a registration: `CSINode` + nodeid entry only.
        Box::pin(self.install_locked(slot, generation, &driver, false)).await
    }

    /// Removes what this sync's operations published for the external
    /// driver `name` if it is not registered (any more), queued behind the
    /// driver's other operations: see [`Self::undo_locked`]. A driver that
    /// is registered by the time the operation runs is left alone
    /// ([`UninstallOutcome::Registered`]).
    ///
    /// # Errors
    /// API failures.
    pub async fn uninstall(&self, name: &str) -> Result<UninstallOutcome, SyncError> {
        if is_builtin_driver(name) {
            return Ok(UninstallOutcome::Done { wrote: false });
        }
        let slot = self.inner.slot(name);
        let mut slot = slot.lock().await;
        Box::pin(self.undo_locked(&mut slot, name)).await
    }

    /// One convergence pass: reconciles the built-in entry, re-applies every
    /// registered external driver, hands the start-up snapshot to the
    /// queues once its grace passed, and undoes every unregistered driver
    /// this sync owns something of, plus `removals` (drivers seen
    /// deregistering). A driver whose operation is running is skipped
    /// (never waited for). Returns the per-driver errors; a name leaves
    /// `removals` once its undo is done (or it registered again), and stays
    /// while deferred or failing.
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
        if let Err(e) = Box::pin(self.read_startup()).await {
            errors.insert(STARTUP_RECONCILE_KEY.to_owned(), e);
        }
        for name in self.inner.registry.names() {
            if is_builtin_driver(&name) {
                continue;
            }
            let slot = self.inner.slot(&name);
            let Ok(mut slot) = slot.try_lock() else {
                continue;
            };
            match Box::pin(self.reapply_locked(&mut slot, &name)).await {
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
        self.release_startup();
        removals.extend(lock(&self.inner.slots).keys().cloned());
        for name in std::mem::take(removals) {
            if is_builtin_driver(&name) || self.inner.registry.get(&name).is_some() {
                continue;
            }
            let slot = self.inner.slot(&name);
            let Ok(mut slot) = slot.try_lock() else {
                removals.insert(name);
                continue;
            };
            match Box::pin(self.undo_locked(&mut slot, &name)).await {
                Ok(UninstallOutcome::Registered | UninstallOutcome::Done { wrote: false }) => {}
                Ok(UninstallOutcome::Done { wrote: true }) => self.log_uninstalled(&name),
                Ok(UninstallOutcome::Deferred) => {
                    removals.insert(name);
                }
                Err(e) => {
                    // Kept for the next pass.
                    removals.insert(name.clone());
                    errors.insert(name, e);
                }
            }
        }
        self.inner.prune();
        errors
    }

    /// Takes the start-up snapshot (see the module docs) once: every
    /// external driver's `nodeID` published in `CSINode` or the nodeid
    /// annotation, bound to the `Node` UID read with it. Retried until both
    /// reads succeed with the `Node` registered; never taken again.
    async fn read_startup(&self) -> Result<(), SyncError> {
        if lock(&self.inner.startup).is_some() {
            return Ok(());
        }
        let csi = self.get_csi_node().await?;
        let Some(node) = self.get_node().await? else {
            return Ok(());
        };
        let uid = node.metadata.uid.clone();
        let mut published: BTreeMap<String, BTreeSet<Written>> = BTreeMap::new();
        let mut add = |name: String, node_id: String| {
            if !is_builtin_driver(&name) && !uid.is_empty() {
                published.entry(name).or_default().insert(Written {
                    node_uid: uid.clone(),
                    node_id,
                });
            }
        };
        for d in csi.and_then(|c| c.spec.drivers).into_iter().flatten() {
            add(d.name, d.node_id);
        }
        for (name, id) in node_id_map(&node.metadata).map_err(|m| sync_err(false, m))? {
            add(name, id);
        }
        let mut startup = lock(&self.inner.startup);
        if startup.is_none() {
            if !published.is_empty() {
                log::info(
                    "csi-node-sync",
                    "startup_snapshot",
                    format!(
                        "node={} published={}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(&published.keys().cloned().collect::<Vec<_>>().join(","))
                    ),
                );
            }
            *startup = Some(published);
        }
        Ok(())
    }

    /// Once the start-up grace passed, hands the snapshot's identities to
    /// their drivers' queues (a driver whose operation runs keeps them for
    /// the next pass); the undo then removes those not registered.
    fn release_startup(&self) {
        if self.inner.started.elapsed() < self.inner.startup_grace {
            return;
        }
        let names: Vec<String> = lock(&self.inner.startup)
            .as_ref()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        for name in names {
            let slot = self.inner.slot(&name);
            if let Ok(mut slot) = slot.try_lock() {
                self.inner.adopt_startup(&name, &mut slot);
            }
        }
    }

    fn log_uninstalled(&self, name: &str) {
        log::info(
            "csi-node-sync",
            "driver_uninstalled",
            format!(
                "node={} driver={}",
                log::quote_value(&self.inner.node),
                log::quote_value(name)
            ),
        );
    }

    fn warn_failed(&self, driver: &str, e: &SyncError) {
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
                    Ok(ev) => Self::observe(ev, &mut removals),
                    // Lost events: the next pass undoes every unregistered
                    // driver this sync owns something of anyway.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return,
                },
            }
            // Coalesce a burst of registry changes into the next pass.
            while let Ok(ev) = events.try_recv() {
                Self::observe(ev, &mut removals);
            }
        }
    }

    fn observe(ev: RegistryEvent, removals: &mut BTreeSet<String>) {
        if let RegistryEvent::Deregistered(name) = ev {
            removals.insert(name);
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
                self.warn_failed(driver, e);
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
        let (reply, answer) = oneshot::channel();
        let (ack, acked) = oneshot::channel();
        let sync = self.clone();
        // The operation owns its writes: it runs to completion (undoing a
        // failed, cancelled or uncommitted attempt) even if the watcher
        // drops this hook at its deadline.
        drop(tokio::spawn(async move {
            Box::pin(sync.register(candidate, reply, acked)).await;
        }));
        Box::pin(async move {
            match answer.await {
                Ok(Ok(())) => {
                    // Taken: the watcher commits right after this returns.
                    let _taken = ack.send(());
                    Ok(())
                }
                Ok(Err(status)) => Err(status),
                Err(_ended) => Err(Status::new(
                    Code::Unavailable,
                    "CSI driver registration operation ended without an answer",
                )),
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

pub mod reconcile;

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

    fn want(drivers: &[RegisteredCsiDriver], prune: bool, builtin: BuiltinDriverState) -> Desired {
        Desired {
            drivers: drivers
                .iter()
                .map(|d| (d.name.clone(), Arc::new(d.clone())))
                .collect(),
            keep: BTreeSet::new(),
            prune,
            builtin,
        }
    }

    fn node_with_uid(uid: &str) -> Node {
        Node {
            metadata: ObjectMeta {
                name: "n1".to_owned(),
                uid: uid.to_owned(),
                ..ObjectMeta::default()
            },
            ..Node::default()
        }
    }

    /// F-321 r6: the exact entry is appended, built-in and other entries
    /// kept; converged is no write.
    #[test]
    fn plan_adds_the_exact_entry_and_keeps_builtin_and_others() {
        let existing = [
            drv(BUILTIN, "n1", &[], None),
            drv("b.csi", "b-id", &[], None),
        ];
        let a = candidate("seaweedfs-csi-driver", "n1", &[("zone", "z1")]);
        let w = want(
            std::slice::from_ref(&a),
            false,
            BuiltinDriverState::Unmanaged,
        );
        let none = BTreeMap::new();
        let next = plan_csi_drivers(&existing, &w, &none, "n1").expect("changed");
        assert_eq!(
            next,
            [
                existing[0].clone(),
                existing[1].clone(),
                drv("seaweedfs-csi-driver", "n1", &["zone"], Some(4))
            ]
        );
        assert!(plan_csi_drivers(&next, &w, &none, "n1").is_none());
    }

    /// F-321 r6 start-up fence: entries of unregistered drivers stay until
    /// the initial scan completed, then leave; built-in names never.
    #[test]
    fn unregistered_entries_leave_only_past_the_fence() {
        let existing = [
            drv("a.csi", "a", &[], None),
            drv(BUILTIN, "n1", &[], None),
            drv("b.csi", "b", &[], None),
        ];
        let mut b = candidate("b.csi", "b", &[]);
        b.max_volumes_per_node = None;
        let none = BTreeMap::new();
        let fenced = want(
            std::slice::from_ref(&b),
            false,
            BuiltinDriverState::Unmanaged,
        );
        assert!(plan_csi_drivers(&existing, &fenced, &none, "n1").is_none());
        let open = want(&[b], true, BuiltinDriverState::Unmanaged);
        let next = plan_csi_drivers(&existing, &open, &none, "n1").expect("pruned");
        assert_eq!(next, [existing[1].clone(), existing[2].clone()]);
        // Kept (invalid but registered) and blocked drivers stay as they are.
        let mut kept = open.clone();
        kept.keep.insert("a.csi".to_owned());
        assert!(plan_csi_drivers(&existing, &kept, &none, "n1").is_none());
        let blocked: BTreeMap<String, String> =
            [("a.csi".to_owned(), "collision".to_owned())].into();
        assert!(plan_csi_drivers(&existing, &open, &blocked, "n1").is_none());
    }

    /// F-321 r6: allocatable is updated in place keeping the stored entry
    /// (key order included, which `ValidateCSINodeUpdate` compares as a
    /// slice); another key order alone is no change.
    #[test]
    fn plan_updates_allocatable_in_place_keeping_key_order() {
        let existing = [drv("a.csi", "a", &["k2", "k1"], Some(4))];
        let none = BTreeMap::new();
        let same = candidate("a.csi", "a", &[("k1", "v"), ("k2", "v")]);
        let w = want(
            std::slice::from_ref(&same),
            true,
            BuiltinDriverState::Unmanaged,
        );
        assert!(plan_csi_drivers(&existing, &w, &none, "n1").is_none());
        let mut more = same;
        more.max_volumes_per_node = Some(9);
        let w = want(&[more], true, BuiltinDriverState::Unmanaged);
        let next = plan_csi_drivers(&existing, &w, &none, "n1").expect("allocatable changed");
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

    /// F-321 r6: a changed `nodeID` / topology key set (immutable) is one
    /// write removing the entry, then one adding the new one; other
    /// entries kept by both.
    #[test]
    fn immutable_changes_are_a_removal_then_an_addition() {
        let z = candidate("z.csi", "z", &[]);
        let existing = [
            drv(BUILTIN, "n1", &[], None),
            drv("a.csi", "old-id", &["zone"], Some(4)),
            z.to_csi_node_driver(),
        ];
        let none = BTreeMap::new();
        for new in [
            candidate("a.csi", "new-id", &[("zone", "z1")]),
            candidate("a.csi", "old-id", &[("zone", "z1"), ("rack", "r1")]),
            candidate("a.csi", "old-id", &[]),
        ] {
            for prune in [false, true] {
                let desired = [new.clone(), z.clone()];
                let w = want(&desired, prune, BuiltinDriverState::Unmanaged);
                let removed = plan_csi_drivers(&existing, &w, &none, "n1").expect("removal");
                let kept = [existing[0].clone(), existing[2].clone()];
                assert_eq!(removed, kept);
                let added = plan_csi_drivers(&removed, &w, &none, "n1").expect("addition");
                let mut all = kept.to_vec();
                all.push(new.to_csi_node_driver());
                assert_eq!(added, all);
                assert!(plan_csi_drivers(&added, &w, &none, "n1").is_none());
            }
        }
    }

    /// RC16FC-01-B: the built-in entry follows its state (never from the
    /// registry), removal only past the fence; the registered `b.csi`
    /// entry is kept throughout.
    #[test]
    fn builtin_entry_follows_its_state() {
        let none = BTreeMap::new();
        let b = candidate("b.csi", "b", &[]);
        let ext = b.to_csi_node_driver();
        let canonical = builtin_driver_entry("n1");
        let drift = drv(BUILTIN, "old", &[], Some(2));
        let mut w = want(&[b], true, BuiltinDriverState::Unmanaged);
        assert!(plan_csi_drivers(&[drift.clone(), ext.clone()], &w, &none, "n1").is_none());
        w.builtin = BuiltinDriverState::Ready;
        assert_eq!(
            plan_csi_drivers(&[], &w, &none, "n1"),
            Some(vec![ext.clone(), canonical.clone()])
        );
        let removed = plan_csi_drivers(&[drift.clone(), ext.clone()], &w, &none, "n1").unwrap();
        assert_eq!(removed, std::slice::from_ref(&ext));
        assert_eq!(
            plan_csi_drivers(&removed, &w, &none, "n1"),
            Some(vec![ext.clone(), canonical.clone()])
        );
        let mut counted = canonical.clone();
        counted.allocatable = Some(Box::new(VolumeNodeResources { count: Some(3) }));
        assert_eq!(
            plan_csi_drivers(&[counted, ext.clone()], &w, &none, "n1"),
            Some(vec![canonical.clone(), ext.clone()])
        );
        w.builtin = BuiltinDriverState::Unavailable;
        assert_eq!(
            plan_csi_drivers(&[canonical.clone(), ext.clone()], &w, &none, "n1"),
            Some(vec![ext.clone()])
        );
        assert_eq!(
            plan_csi_drivers(&[], &w, &none, "n1"),
            Some(vec![ext.clone()])
        );
        w.prune = false;
        assert!(plan_csi_drivers(&[canonical, ext], &w, &none, "n1").is_none());
    }

    /// F-321 r6: the `Node` gains each desired driver's `nodeID` and
    /// missing topology labels (other keys kept, sorted as Go's
    /// `encoding/json`); a collision blocks only that driver; removals only
    /// with `removals` past the fence, never of built-in, kept or blocked
    /// names; labels are never removed.
    #[test]
    fn plan_node_adds_ids_and_labels_and_removes_only_past_the_fence() {
        let t = [("topology.hostpath.csi/node", "n1")];
        let h = candidate("hostpath.csi.k8s.io", "n1", &t);
        let m = meta(&[("kubernetes.io/hostname", "n1")], None);
        let w = want(
            std::slice::from_ref(&h),
            false,
            BuiltinDriverState::Unmanaged,
        );
        let p = plan_node(&m, &w, false).unwrap();
        assert!(p.blocked.is_empty());
        assert_eq!(p.change.labels, topo(&t));
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"hostpath.csi.k8s.io":"n1"}"#.to_owned()))
        );
        let m = meta(&t, Some(r#"{"hostpath.csi.k8s.io":"n1"}"#));
        assert!(plan_node(&m, &w, true).unwrap().change.is_empty());

        // Another driver's entry is kept; a changed nodeID is replaced.
        let m = meta(&[], Some(r#"{"z.csi":"z-1","a.csi":"old"}"#));
        let a = candidate("a.csi", "new", &[]);
        let w = want(
            std::slice::from_ref(&a),
            false,
            BuiltinDriverState::Unmanaged,
        );
        let p = plan_node(&m, &w, true).unwrap();
        assert!(p.change.labels.is_empty());
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"a.csi":"new","z.csi":"z-1"}"#.to_owned()))
        );
        // Past the fence the unregistered entry leaves (with `removals`).
        let w = want(&[a], true, BuiltinDriverState::Unmanaged);
        let p = plan_node(&m, &w, false).unwrap();
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"a.csi":"new","z.csi":"z-1"}"#.to_owned()))
        );
        let p = plan_node(&m, &w, true).unwrap();
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"a.csi":"new"}"#.to_owned()))
        );
        // The last entry: the annotation is removed; built-in names stay.
        let m = meta(&[("zone", "z1")], Some(r#"{"a.csi":"a"}"#));
        let empty = want(&[], true, BuiltinDriverState::Unmanaged);
        let p = plan_node(&m, &empty, true).unwrap();
        assert_eq!(p.change.node_id_annotation, Some(None));
        assert!(p.change.labels.is_empty(), "labels are never removed");
        let m = meta(&[], Some(&format!(r#"{{"{BUILTIN}":"n1"}}"#)));
        assert!(plan_node(&m, &empty, true).unwrap().change.is_empty());
        let mut kept = empty.clone();
        kept.keep.insert("a.csi".to_owned());
        let m = meta(&[], Some(r#"{"a.csi":"a"}"#));
        assert!(plan_node(&m, &kept, true).unwrap().change.is_empty());
    }

    /// F-321: an existing label with another value is a collision: that
    /// driver is blocked (nothing of it written, its published entries
    /// kept), never an overwrite; other drivers proceed.
    #[test]
    fn topology_label_collision_blocks_only_that_driver() {
        let m = meta(
            &[("topology.example.com/zone", "z1")],
            Some(r#"{"a.csi":"a-old"}"#),
        );
        let a = candidate("a.csi", "a", &[("topology.example.com/zone", "z2")]);
        let b = candidate("b.csi", "b", &[("topology.example.com/rack", "r1")]);
        let w = want(&[a, b], true, BuiltinDriverState::Unmanaged);
        let p = plan_node(&m, &w, true).unwrap();
        let err = p.blocked.get("a.csi").expect("a blocked");
        assert!(err.contains("topology value collision"), "{err}");
        assert!(err.contains(r#""topology.example.com/zone":"z1""#), "{err}");
        assert_eq!(
            p.change.labels,
            topo(&[("topology.example.com/rack", "r1")])
        );
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"a.csi":"a-old","b.csi":"b"}"#.to_owned()))
        );
        // Two desired drivers disagreeing on a new label: the second one
        // (in name order) is blocked.
        let c = candidate("c.csi", "c", &[("topology.example.com/rack", "r2")]);
        let b = candidate("b.csi", "b", &[("topology.example.com/rack", "r1")]);
        let w = want(&[b, c], false, BuiltinDriverState::Unmanaged);
        let p = plan_node(&meta(&[], None), &w, false).unwrap();
        assert_eq!(p.blocked.keys().collect::<Vec<_>>(), ["c.csi"]);
    }

    /// F-321 r6 (R5-9): a `CSINode` owned by an earlier `Node` (another UID
    /// only) is stale, one without a `Node` owner is adopted.
    #[test]
    fn csi_node_owner_compares_the_node_uid() {
        let node = node_with_uid("uid-2");
        let owner = |uid: &str| OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: "n1".to_owned(),
            uid: uid.to_owned(),
            ..OwnerReference::default()
        };
        let with = |refs: Vec<OwnerReference>| ObjectMeta {
            owner_references: refs,
            ..ObjectMeta::default()
        };
        assert_eq!(csi_node_owner(&with(vec![]), &node), CsiNodeOwner::Missing);
        assert_eq!(
            csi_node_owner(&with(vec![owner("uid-2")]), &node),
            CsiNodeOwner::Current
        );
        assert_eq!(
            csi_node_owner(&with(vec![owner("uid-1")]), &node),
            CsiNodeOwner::Stale
        );
        assert_eq!(
            csi_node_owner(&with(vec![owner("uid-1"), owner("uid-2")]), &node),
            CsiNodeOwner::Current
        );
        let mut other = owner("uid-1");
        other.name = "n2".to_owned();
        assert_eq!(
            csi_node_owner(&with(vec![other]), &node),
            CsiNodeOwner::Missing
        );
    }

    /// F-321 r6: a registration is acknowledged only when both objects show
    /// its exact desired state.
    #[test]
    fn published_needs_id_labels_and_the_exact_entry() {
        let a = candidate("a.csi", "a", &[("topology.example.com/zone", "z1")]);
        let mut node = node_with_uid("u");
        node.metadata = meta(
            &[("topology.example.com/zone", "z1")],
            Some(r#"{"a.csi":"a"}"#),
        );
        let csi = |d: CSINodeDriver| CSINode {
            spec: CSINodeSpec {
                drivers: Some(vec![d]),
            },
            ..CSINode::default()
        };
        let exact = csi(a.to_csi_node_driver());
        assert!(published(&a, Some(&node), Some(&exact)));
        assert!(!published(&a, None, Some(&exact)));
        assert!(!published(&a, Some(&node), None));
        assert!(!published(
            &a,
            Some(&node),
            Some(&csi(drv(
                "a.csi",
                "a",
                &["topology.example.com/zone"],
                Some(9)
            )))
        ));
        assert!(!published(
            &a,
            Some(&node),
            Some(&csi(drv(
                "a.csi",
                "other",
                &["topology.example.com/zone"],
                Some(4)
            )))
        ));
        let mut unlabeled = node.clone();
        unlabeled.metadata = meta(&[], Some(r#"{"a.csi":"a"}"#));
        assert!(!published(&a, Some(&unlabeled), Some(&exact)));
        let mut stale_id = node;
        stale_id.metadata = meta(
            &[("topology.example.com/zone", "z1")],
            Some(r#"{"a.csi":"x"}"#),
        );
        assert!(!published(&a, Some(&stale_id), Some(&exact)));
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
