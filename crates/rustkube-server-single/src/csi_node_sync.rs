//! External CSI drivers → this node's `Node` and `storage.k8s.io/v1`
//! `CSINode` (the kubelet's `nodeInfoManager.InstallCSIDriver` /
//! `UninstallCSIDriver`), level-triggered (F-321 r6).
//!
//! Every driver the `rk-csi-node` [`PluginWatcher`](rk_csi_node::PluginWatcher)
//! registers (stock `node-driver-registrar`) is published as a
//! `CSINode.spec.drivers[]` entry (`name`, `nodeID`, `topologyKeys`,
//! `allocatable.count`), its `nodeID` in the `Node`'s [`NODE_ID_ANNOTATION`]
//! JSON map and its `NodeGetInfo` topology segments as `Node` labels (what
//! topology-aware external provisioners look up).
//!
//! * **The registry is the only source of truth.** The desired state is a
//!   pure function of the watcher's
//!   [`CsiPluginRegistry`](rk_csi_node::CsiPluginRegistry), the current
//!   `Node` and its UID ([`plan_node`], [`plan_csi_drivers`],
//!   [`csi_node_owner`]). One reconcile pass ([`reconcile`]) compares it
//!   with what the API holds and repairs the difference; nothing else is
//!   remembered (no per-attempt claims, no compensation, no start-up
//!   snapshot). See [`reconcile::CsiNodeSync`] for the convergence contract.
//! * **Compare-and-swap writes.** Every write carries the
//!   `resourceVersion` (and, deleting, the UID) read in the same pass: a
//!   `nodes/status` JSON merge patch of `metadata` only (what upstream's
//!   `PatchNodeStatus` sends), a `CSINode` `PUT`, `POST` or `DELETE`. A
//!   conflict re-reads and recomputes; a delayed write can only land if
//!   nothing changed since its read, and whatever it leaves behind that
//!   the registry does not want, from this process or any earlier one, is
//!   repaired by the next pass after it is observed (F-321 r8: no write is
//!   prevented, every stale one is repaired). A pass removes first
//!   (`CSINode` entries, then `nodeID`s) and adds second (`nodeID`s and
//!   labels, then `CSINode` entries), upstream's uninstall and install
//!   orders.
//! * **Upstream semantics.** A topology label the `Node` carries with
//!   another value is a collision: nothing of that driver is written (a
//!   registration fails, as upstream's), never an overwrite. Labels are
//!   added by a driver's registration only (upstream `InstallCSIDriver`):
//!   a background pass never adds one (a label an admin removed stays
//!   removed, F-321-A2-2) and never removes one (they may be shared), but
//!   restores the value of a key a registered driver claims (F-321 r8), one
//!   best-effort patch per driver ([`plan_label_restores`], R9-B). A
//!   registration's `Node` patch carries that driver's keys only. The
//!   nodeid entry and the `CSINode` entry of a driver that is no longer
//!   registered are removed; unrelated drivers' entries and unrelated
//!   annotation keys are always preserved. A changed `nodeID` /
//!   `topologyKeys` (immutable in `ValidateCSINodeUpdate`) is applied as a
//!   removal, then an addition (two writes).
//! * **Start-up fence.** Until the watcher's initial socket scan completed
//!   ([`CsiPluginRegistry::initial_scan_complete`](rk_csi_node::CsiPluginRegistry::initial_scan_complete),
//!   an event, not a timer; a failed enumeration is retried until it
//!   succeeds), a pass never prunes a name this process never resolved
//!   (live plugins re-register first); whatever it resolved and the
//!   registry no longer lists, registrations in hand, the built-in entry
//!   and a confirmed earlier `CSINode` are written as usual (F-321 r8, D4:
//!   [`Desired::prune`]).
//! * **`CSINode` owner.** Only a `CSINode` owned by the current `Node`
//!   (owner reference UID = the `Node`'s UID) is reconciled; one owned by
//!   an earlier incarnation of the `Node` is deleted (UID + RV
//!   precondition) and recreated from the registry, never adopted. One
//!   without any `Node` owner reference gets it.
//! * **Built-in drivers.** [`BUILTIN_DRIVERS`] (written by
//!   [`crate::csi_provisioner`] too) are never published from the registry;
//!   an external plugin claiming a built-in name is refused. RC16FC-01-B: a
//!   node's CSI host reconciles the built-in entry to its driver's state
//!   ([`reconcile::CsiNodeSync::with_builtin_driver`]): ready, the
//!   canonical entry ([`builtin_driver_entry`], the provisioner's exact
//!   entry); disabled or failed to open, removed.
//! * **Accurate acknowledgement.** The registration hook runs one bounded
//!   pass with the candidate added and answers `Ok` only once that pass
//!   observed the candidate published in both objects ([`published`]); the
//!   watcher then commits it. Past its deadline it issues no write.
//! * **Least privilege.** Writes use the node's own `system:node:<node>`
//!   identity through the in-process loopback (the only transport that takes
//!   the caller identity from the request context, hence the only public
//!   loopback constructor, [`reconcile::CsiNodeSync::for_loopback`]), so
//!   the Node authorizer and `NodeRestriction` confine them to this node's
//!   `Node` / `CSINode` (a topology label in a restricted `kubernetes.io` /
//!   `k8s.io` namespace is refused there, as upstream: a definite failure).
//!   That identity may watch its `Node` (the loop wakes on its changes) but
//!   not list or watch `CSINode`s, so `CSINode` drift is found by the
//!   resync.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rk_api_core::Node;
use rk_api_meta::{ObjectMeta, OwnerReference, TypeMeta};
use rk_api_storage::validation::validate_csi_node;
use rk_api_storage::{CSINode, CSINodeDriver, CSINodeSpec};
use rk_client_api::ClientError;
use rk_csi_node::{Code, RegisteredCsiDriver, Status};

/// Drivers whose `CSINode` entries are owned by in-process components (see
/// [`crate::csi_provisioner::csi_node_with_driver`]); never published from
/// the registry.
pub const BUILTIN_DRIVERS: [&str; 1] = [rk_csi_local::DRIVER_NAME];

/// Most topology segments (→ `CSINode` topology keys) one driver may report.
pub const MAX_TOPOLOGY_SEGMENTS: usize = 32;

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
            ..CSINodeSpec::default()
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
    ///
    /// F-321 r8 (D4), the scan fence gates ONLY the pruning of names this
    /// process never resolved (a previous process's drivers whose sockets
    /// were not scanned yet). Before the scan completed, writes a
    /// registration in hand drives (its additions and updates, and the
    /// replacement of that same driver's immutable predecessor, after its
    /// `Node` write: F-321 r10, R9-4), the built-in
    /// entry's publication or removal from the known built-in driver state,
    /// the deletion of a `CSINode` confirmed to belong to an earlier `Node`
    /// (re-read: [`csi_node_owner`]), and the removal of every name this
    /// process resolved that the registry no longer lists
    /// ([`Desired::absent`]: a registration that failed once it started, a
    /// deregistered driver) all run, as on the upstream kubelet.
    pub prune: bool,
    /// Before the start-up fence: the names the registry resolved
    /// ([`rk_csi_node::RegistrySnapshot::resolved`]: registered or
    /// unregistered by this process) that the desired state does not list;
    /// prunable. Empty once the fence opened.
    pub absent: BTreeSet<String>,
    /// The registry generation this state was computed from (F-321 r7,
    /// R6-6: work planned from an older generation is dropped).
    pub generation: u64,
    /// The built-in driver's state.
    pub builtin: BuiltinDriverState,
    /// The registration in progress, if any: the only driver whose
    /// topology labels are added and checked for collisions (upstream
    /// writes labels in `InstallCSIDriver` only; a background pass never
    /// re-adds a label an admin removed, F-321-A2-2), and the only one
    /// whose `nodeID` its `Node` patch sets (R9-B).
    pub labels_for: Option<String>,
}

impl Desired {
    /// RC16FC-01-B-R8-3 (F-321 r9, R9-C): this state reduced to the
    /// built-in entry, which is planned from local state only: no external
    /// driver is added, updated or removed (`CSINode` entries kept
    /// verbatim), the built-in entry follows [`Desired::builtin`]. What a
    /// pass converges when the `Node` part failed (an unparsable external
    /// `nodeID` annotation, a refused patch).
    #[must_use]
    pub fn builtin_only(&self) -> Self {
        Self {
            generation: self.generation,
            builtin: self.builtin,
            ..Self::default()
        }
    }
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

/// Plans the `Node` write. A registration ([`Desired::labels_for`]) is
/// upstream's `updateNodeIDInNode` + `updateTopologyLabels` for that
/// driver alone (F-321 r9, R9-B): its `nodeID` set in
/// [`NODE_ID_ANNOTATION`] and its topology segments the `Node` lacks added
/// as labels, unless one of them collides (it is then
/// [`NodePlan::blocked`]); no other driver's key. A background pass sets
/// every desired driver's `nodeID` and no label (changed label values are
/// restored per driver, [`plan_label_restores`]). With `removals`, entries of drivers that are neither desired, kept,
/// blocked nor built-in leave the map (removed once empty): past the
/// start-up fence ([`Desired::prune`]) all of them, before it those of
/// [`Desired::absent`] only. Labels are never removed; other drivers'
/// entries are kept.
///
/// # Errors
/// An unparsable annotation (upstream refuses to rewrite it).
pub fn plan_node(meta: &ObjectMeta, want: &Desired, removals: bool) -> Result<NodePlan, String> {
    node_write(meta, want, true, removals)
}

/// The removals of [`plan_node`] alone (no `nodeID` or label added): the
/// first `Node` write of a pass (F-321 r8, D2: removals before additions,
/// so a `Node` at its annotation budget still sheds stale entries).
///
/// # Errors
/// An unparsable annotation.
pub fn plan_node_removals(meta: &ObjectMeta, want: &Desired) -> Result<NodePlan, String> {
    node_write(meta, want, false, true)
}

fn node_write(
    meta: &ObjectMeta,
    want: &Desired,
    additions: bool,
    removals: bool,
) -> Result<NodePlan, String> {
    let current = node_id_map(meta)?;
    let (mut labels, blocked) = topology_plan(meta, want);
    let mut ids = current.clone();
    if additions {
        for (name, d) in &want.drivers {
            let added = want.labels_for.as_ref().is_none_or(|c| c == name);
            if added && !blocked.contains_key(name) {
                ids.insert(name.clone(), d.node_id.clone());
            }
        }
    } else {
        labels.clear();
    }
    if removals {
        ids.retain(|name, _| {
            want.drivers.contains_key(name)
                || want.keep.contains(name)
                || blocked.contains_key(name)
                || is_builtin_driver(name)
                || !want.removes(name)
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

/// F-321 r8/r9 (R9-B): per registered driver, the labels of the topology
/// keys it claims that `meta` carries with another value (a stale write),
/// to be set back to its value by a background pass, one best-effort
/// `Node` patch per driver (a refused restore of one driver never fails
/// or blocks another driver's registration or `nodeID` repair). A key no
/// registered driver claims, one two of them claim with different values,
/// and an absent label (an admin may remove labels, F-321-A2-2; upstream
/// never re-adds them) are left alone. Empty for a registration
/// ([`Desired::labels_for`]): its patch carries its own keys only. Planned
/// again from every `Node` revision a restore is about to patch (R9-2).
#[must_use]
pub fn plan_label_restores(
    meta: &ObjectMeta,
    want: &Desired,
) -> BTreeMap<String, BTreeMap<String, String>> {
    if want.labels_for.is_some() {
        return BTreeMap::new();
    }
    let mut claims: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for d in want.drivers.values() {
        for (k, v) in &d.topology {
            claims
                .entry(k.as_str())
                .and_modify(|c| {
                    if *c != Some(v.as_str()) {
                        *c = None;
                    }
                })
                .or_insert(Some(v.as_str()));
        }
    }
    let current = meta.labels.as_ref();
    let mut out: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (name, d) in &want.drivers {
        for k in d.topology.keys() {
            let (Some(Some(v)), Some(cur)) = (
                claims.get(k.as_str()),
                current.and_then(|l| l.get(k.as_str())),
            ) else {
                continue;
            };
            if cur != v {
                out.entry(name.clone())
                    .or_default()
                    .insert(k.clone(), (*v).to_owned());
            }
        }
    }
    out
}

/// The topology labels [`Desired::labels_for`] needs that `meta` lacks,
/// or (a label of `meta` with another value) it blocked by that collision:
/// upstream `updateTopologyLabels`. Empty for a background pass.
fn topology_plan(
    meta: &ObjectMeta,
    want: &Desired,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut labels = BTreeMap::new();
    let mut blocked = BTreeMap::new();
    let registering = want.labels_for.as_ref();
    let Some((name, d)) = registering.and_then(|n| want.drivers.get_key_value(n)) else {
        return (labels, blocked);
    };
    for (k, v) in &d.topology {
        match meta.labels.as_ref().and_then(|l| l.get(k)) {
            Some(cur) if cur == v => {}
            Some(cur) => {
                blocked.insert(name.clone(), topology_collision(k, v, cur));
                labels.clear();
                break;
            }
            None => {
                labels.insert(k.clone(), v.clone());
            }
        }
    }
    (labels, blocked)
}

impl Desired {
    /// Whether an entry of `name`, which the desired state does not list,
    /// is removed (the start-up fence: [`Desired::prune`]).
    #[must_use]
    pub fn removes(&self, name: &str) -> bool {
        self.prune || self.absent.contains(name)
    }
}

/// Plans the next `spec.drivers` (one `PUT` / `POST`) converging toward a
/// [`Desired`] state; `None` when converged. Each desired driver gets its
/// exact entry: appended when absent, `allocatable` updated in place (the
/// stored entry, topology key order included, is otherwise kept verbatim);
/// one with another `nodeID` or topology key set (immutable) is removed by
/// this write and appended by the next one, over a fresh read. Past the
/// start-up fence, entries of drivers the registry does not list are
/// removed (before it, those of [`Desired::absent`]). Run after the `Node`
/// write (F-321 r10, R9-4), so a replacement leaves the live entry listed
/// until the candidate's `Node` patch succeeded. Entries of kept and
/// `blocked` drivers stay as they are and are never added. The built-in
/// entry follows [`Desired::builtin`]: left alone, converged to
/// [`builtin_driver_entry`] of `node`, or removed (from the known built-in
/// driver state, so also before the fence).
///
/// An immutable change takes two writes because `validate_csi_node_update`
/// (rk-api-storage `validation.rs`, upstream `ValidateCSINodeUpdate`)
/// refuses any `PUT` that keeps a driver name with another `nodeID` or
/// topology key set: one write cannot replace it. For the built-in entry
/// the two are consecutive writes of one pass, also when its `Node` part
/// failed ([`Desired::builtin_only`], R9-C): it is absent only between
/// them, or until the next pass when the second one fails.
#[must_use]
pub fn plan_csi_drivers(
    existing: &[CSINodeDriver],
    want: &Desired,
    blocked: &BTreeMap<String, String>,
    node: &str,
) -> Option<Vec<CSINodeDriver>> {
    csi_write(existing, want, blocked, node, true)
}

/// The genuine withdrawals of [`plan_csi_drivers`] alone: entries of
/// drivers no longer desired (past the start-up fence, or in
/// [`Desired::absent`]) and an unavailable built-in entry leave; every
/// other entry stays verbatim, the old entry of an immutable change
/// included, and nothing is added (F-321 r8, D2: the first `CSINode` write
/// of a pass; r10, R9-4: a desired driver's entry, live or a candidate's
/// predecessor, is replaced only by the addition phase, after the `Node`
/// write, as upstream `InstallCSIDriver` updates the `Node` first).
#[must_use]
pub fn plan_csi_removals(
    existing: &[CSINodeDriver],
    want: &Desired,
    blocked: &BTreeMap<String, String>,
    node: &str,
) -> Option<Vec<CSINodeDriver>> {
    csi_write(existing, want, blocked, node, false)
}

fn csi_write(
    existing: &[CSINodeDriver],
    want: &Desired,
    blocked: &BTreeMap<String, String>,
    node: &str,
    additions: bool,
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
                BuiltinDriverState::Unavailable => None,
            }
        } else if blocked.contains_key(name) || want.keep.contains(name) {
            Some(e.clone())
        } else {
            match want.drivers.get(name) {
                Some(d) => Some(d.to_csi_node_driver()),
                None => (!want.removes(name)).then(|| e.clone()),
            }
        };
        let Some(target) = target else {
            continue;
        };
        if !same_immutable_set(e, &target) {
            if additions {
                replaced.insert(name);
            } else {
                // F-321 r10 (R9-4): an immutable change is no withdrawal;
                // the addition phase replaces the entry, after the `Node`
                // write (upstream `InstallCSIDriver`: `Node` first).
                out.push(e.clone());
            }
            continue;
        }
        listed.insert(name);
        if !additions || allocatable_count(e) == allocatable_count(&target) {
            out.push(e.clone());
        } else {
            let mut kept = e.clone();
            kept.allocatable = target.allocatable;
            out.push(kept);
        }
    }
    if !additions {
        return (out != existing).then_some(out);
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
/// `CSINode` entry (`nodeID`, topology key set, `allocatable.count`) in a
/// `CSINode` owned by that very `Node` (F-321 r7, R6-3: never a pair of
/// two `Node` incarnations).
#[must_use]
pub fn published(driver: &RegisteredCsiDriver, node: Option<&Node>, csi: Option<&CSINode>) -> bool {
    let (Some(node), Some(csi)) = (node, csi) else {
        return false;
    };
    if csi_node_owner(&csi.metadata, node) != CsiNodeOwner::Current {
        return false;
    }
    let id_ok =
        node_id_map(&node.metadata).is_ok_and(|ids| ids.get(&driver.name) == Some(&driver.node_id));
    let labels_ok = driver
        .topology
        .iter()
        .all(|(k, v)| node.metadata.labels.as_ref().and_then(|l| l.get(k)) == Some(v));
    let want = driver.to_csi_node_driver();
    let entry_ok = csi.spec.drivers.as_ref().into_iter().flatten().any(|e| {
        e.name == want.name
            && same_immutable_set(e, &want)
            && allocatable_count(e) == allocatable_count(&want)
    });
    id_ok && labels_ok && entry_ok
}

/// The built-in driver's canonical `CSINode` entry for `node`: `nodeID` =
/// the node name, its local topology key and no `allocatable` volume limit.
/// Already provisioned PVs retain their hostname affinity.
/// What [`crate::csi_provisioner`] and a node whose built-in driver is ready
/// publish.
#[must_use]
pub fn builtin_driver_entry(node: &str) -> CSINodeDriver {
    CSINodeDriver {
        name: rk_csi_local::DRIVER_NAME.to_owned(),
        node_id: node.to_owned(),
        topology_keys: Some(vec![rk_csi_local::TOPOLOGY_KEY.to_owned()]),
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
/// ([`reconcile::CsiNodeSync::with_builtin_driver`]).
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

#[cold]
#[inline(never)]
fn topology_collision(key: &str, want: &str, have: &str) -> String {
    format!(
        "detected topology value collision: driver reported {key:?}:{want:?} but existing \
         label is {key:?}:{have:?}"
    )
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
            ..CSINodeSpec::default()
        },
        ..CSINode::default()
    }
}

pub(crate) mod allocatable;
pub mod reconcile;

#[cfg(test)]
mod allocatable_tests;

#[cfg(test)]
mod server_tests;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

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
            legacy_kubelet_paths: false,
            client: CsiNodeClient::new("/nonexistent/csi.sock", Duration::from_secs(1)),
        }
    }

    #[test]
    fn builtin_driver_step_converges_to_the_canonical_entry_and_keeps_others() {
        let keys = &[rk_csi_local::TOPOLOGY_KEY];
        let want = drv(BUILTIN, "n1", keys, None);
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
        // The API treats omitted and empty topology lists identically.
        // Both predate the advertised local key and must be upgraded.
        let mut legacy = drv(BUILTIN, "n1", &[], None);
        legacy.topology_keys = None;
        let mut empty = legacy.clone();
        empty.topology_keys = Some(Vec::new());
        assert!(same_immutable(&legacy, &empty));
        for old in [legacy, empty] {
            let removed = builtin_driver_step(&[old, ext.clone()], "n1").unwrap();
            assert_eq!(removed, std::slice::from_ref(&ext));
            assert_eq!(
                builtin_driver_step(&removed, "n1"),
                Some(vec![ext.clone(), want.clone()])
            );
        }
        let mut unlimited = want.clone();
        unlimited.allocatable = Some(Box::new(VolumeNodeResources { count: None }));
        assert_eq!(builtin_driver_step(&[unlimited], "n1"), None);
        // Mutable drift: replaced in place.
        assert_eq!(
            builtin_driver_step(&[drv(BUILTIN, "n1", keys, Some(5)), ext.clone()], "n1"),
            Some(vec![want.clone(), ext.clone()])
        );
        // Immutable drift: removed first, appended by the next step.
        for bad in [
            drv(BUILTIN, "old", keys, None),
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

    #[test]
    fn node_id_annotation_parsing_matches_upstream() {
        assert!(node_id_map(&meta(&[], Some(""))).unwrap().is_empty());
        assert!(node_id_map(&meta(&[], Some("null"))).unwrap().is_empty());
        for bad in ["not json", r#"{"a.csi":1}"#, r#"["a"]"#] {
            let m = meta(&[], Some(bad));
            let err = node_id_map(&m).unwrap_err();
            assert!(err.contains("failed to parse node's"), "{err}");
            let w = want(&[], true, BuiltinDriverState::Unmanaged);
            assert!(plan_node(&m, &w, true).is_err());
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
            labels_for: None,
            absent: BTreeSet::new(),
            generation: 0,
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
        // R6-1: before the fence a name known absent is pruned, others stay.
        let mut known = fenced;
        known.absent.insert("a.csi".to_owned());
        let next = plan_csi_drivers(&existing, &known, &none, "n1").expect("pruned");
        assert_eq!(next, [existing[1].clone(), existing[2].clone()]);
        let m = meta(&[], Some(r#"{"a.csi":"a","b.csi":"b","z.csi":"z"}"#));
        let p = plan_node(&m, &known, true).unwrap();
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"b.csi":"b","z.csi":"z"}"#.to_owned()))
        );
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
                ..CSINodeSpec::default()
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
    /// entries kept by both. R9-4 (r10): both are writes of the addition
    /// phase; the removal phase keeps the old entry.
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
                assert!(
                    plan_csi_removals(&existing, &w, &none, "n1").is_none(),
                    "R9-4: an immutable change is no withdrawal"
                );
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
    /// registry), its removal from that state also before the fence
    /// (F-321 r7, R6-1); the registered `b.csi`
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
        let removed = plan_csi_drivers(&[drift, ext.clone()], &w, &none, "n1").unwrap();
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
        // R6-1: from the known driver state, also before the fence.
        w.prune = false;
        assert_eq!(
            plan_csi_drivers(&[canonical, ext.clone()], &w, &none, "n1"),
            Some(vec![ext])
        );
    }

    /// F-321 r6: the `Node` gains each desired driver's `nodeID`, and the
    /// registering driver's missing topology labels (other keys kept, sorted as Go's
    /// `encoding/json`); a collision blocks only that driver; removals only
    /// with `removals` past the fence, never of built-in, kept or blocked
    /// names; labels are never removed.
    #[test]
    fn plan_node_adds_ids_and_labels_and_removes_only_past_the_fence() {
        let t = [("topology.hostpath.csi/node", "n1")];
        let h = candidate("hostpath.csi.k8s.io", "n1", &t);
        let m = meta(&[("kubernetes.io/hostname", "n1")], None);
        let mut w = want(
            std::slice::from_ref(&h),
            false,
            BuiltinDriverState::Unmanaged,
        );
        // F-321-A2-2: a background pass adds the nodeID, never a label.
        let p = plan_node(&m, &w, false).unwrap();
        assert!(
            p.change.labels.is_empty(),
            "no label outside a registration"
        );
        w.labels_for = Some(h.name);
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
        let mut kept = empty;
        kept.keep.insert("a.csi".to_owned());
        let m = meta(&[], Some(r#"{"a.csi":"a"}"#));
        assert!(plan_node(&m, &kept, true).unwrap().change.is_empty());
    }

    /// F-321 r8/r9 (R9-B): a changed value of a topology key a registered
    /// driver claims is restored by a background pass, in a patch of that
    /// driver's own; the `Node` write carries no label; an absent label, an
    /// unclaimed key and a key claimed with two values are left alone; a
    /// registration plans no restore.
    #[test]
    fn label_restores_are_planned_per_driver() {
        let zone = "topology.example.com/zone";
        let x = candidate(
            "x.csi",
            "x",
            &[(zone, "z1"), ("topology.example.com/rack", "r1")],
        );
        let w = want(&[x], true, BuiltinDriverState::Unmanaged);
        let ids = Some(r#"{"x.csi":"x"}"#);
        let m = meta(&[(zone, "z2"), ("example.com/other", "o2")], ids);
        assert!(plan_node(&m, &w, true).unwrap().change.is_empty());
        assert_eq!(
            plan_label_restores(&m, &w),
            BTreeMap::from([("x.csi".to_owned(), topo(&[(zone, "z1")]))]),
            "rack stays absent"
        );
        let mut registering = w;
        registering.labels_for = Some("x.csi".to_owned());
        assert!(plan_label_restores(&m, &registering).is_empty());
        let y = candidate("y.csi", "y", &[(zone, "z3")]);
        let r = candidate("r.csi", "r", &[("topology.example.com/rack", "r9")]);
        let all = want(
            &[candidate("x.csi", "x", &[(zone, "z1")]), y, r],
            true,
            BuiltinDriverState::Unmanaged,
        );
        let m = meta(
            &[(zone, "z2"), ("topology.example.com/rack", "r1")],
            Some(r#"{"r.csi":"r","x.csi":"x","y.csi":"y"}"#),
        );
        assert_eq!(
            plan_label_restores(&m, &all),
            BTreeMap::from([(
                "r.csi".to_owned(),
                topo(&[("topology.example.com/rack", "r9")])
            )]),
            "the zone claimed twice stays"
        );
    }

    /// F-321: an existing label with another value is a collision: the
    /// registering driver is blocked (nothing of it written, its published
    /// entries kept), never an overwrite. A registration's patch carries
    /// its own keys only (R9-B); a background pass sets every `nodeID`.
    #[test]
    fn topology_label_collision_blocks_only_that_driver() {
        let m = meta(
            &[("topology.example.com/zone", "z1")],
            Some(r#"{"a.csi":"a-old"}"#),
        );
        let a = candidate("a.csi", "a", &[("topology.example.com/zone", "z2")]);
        let b = candidate("b.csi", "b", &[("topology.example.com/rack", "r1")]);
        let mut w = want(&[a, b], true, BuiltinDriverState::Unmanaged);
        w.labels_for = Some("a.csi".to_owned());
        let p = plan_node(&m, &w, true).unwrap();
        let err = p.blocked.get("a.csi").expect("a blocked");
        assert!(err.contains("topology value collision"), "{err}");
        assert!(err.contains(r#""topology.example.com/zone":"z1""#), "{err}");
        assert!(p.change.is_empty(), "nothing of a, nothing of b");
        // Registering b: its label and its `nodeID` only; a (registered) is
        // not blocked and its keys are left to background passes.
        w.labels_for = Some("b.csi".to_owned());
        let p = plan_node(&m, &w, true).unwrap();
        assert!(p.blocked.is_empty());
        assert_eq!(
            p.change.labels,
            topo(&[("topology.example.com/rack", "r1")])
        );
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"a.csi":"a-old","b.csi":"b"}"#.to_owned()))
        );
        w.labels_for = None;
        let p = plan_node(&m, &w, true).unwrap();
        assert!(p.change.labels.is_empty());
        assert_eq!(
            p.change.node_id_annotation,
            Some(Some(r#"{"a.csi":"a","b.csi":"b"}"#.to_owned()))
        );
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
        node.metadata.uid = "u".to_owned();
        let owned_by = |n: &Node, d: CSINodeDriver| {
            let mut c = new_csi_node(n, vec![d]);
            c.metadata.uid = "c".to_owned();
            c
        };
        let csi = |d: CSINodeDriver| owned_by(&node, d);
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
        unlabeled.metadata.uid = "u".to_owned();
        assert!(!published(&a, Some(&unlabeled), Some(&exact)));
        let mut stale_id = node.clone();
        stale_id.metadata = meta(
            &[("topology.example.com/zone", "z1")],
            Some(r#"{"a.csi":"x"}"#),
        );
        stale_id.metadata.uid = "u".to_owned();
        assert!(!published(&a, Some(&stale_id), Some(&exact)));
        // R6-3: the CSINode must be owned by this very Node incarnation.
        let mut recreated = node.clone();
        recreated.metadata.uid = "u2".to_owned();
        assert!(!published(&a, Some(&recreated), Some(&exact)));
        let mut unowned = exact;
        unowned.metadata.owner_references.clear();
        assert!(!published(&a, Some(&node), Some(&unowned)));
        assert!(published(
            &a,
            Some(&recreated),
            Some(&owned_by(&recreated, a.to_csi_node_driver()))
        ));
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
