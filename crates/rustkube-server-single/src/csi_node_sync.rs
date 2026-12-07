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
//!   another driver's registration) are never clobbered.
//! * **Validation-safe steps.** `nodeID` / `topologyKeys` of a kept entry are
//!   immutable (`ValidateCSINodeUpdate`): a driver that re-registers with a
//!   new node id or topology is first removed, then re-added (two writes),
//!   while an `allocatable` change is updated in place.
//! * **Accurate acknowledgement.** The [`RegistrationHook`] runs before the
//!   watcher answers `NotifyRegistrationStatus`: a driver whose `CSINode`
//!   entry (or `Node` metadata) cannot be written is rolled back and the
//!   plugin is told `plugin_registered: false` with the API error (transient
//!   failures are retried by the watcher while the socket exists).
//! * **Convergence.** A background loop re-applies the registry on every
//!   registry change and every [`RESYNC`] (a deleted or edited `CSINode` is
//!   healed). Once the watcher's initial scan completed it also prunes
//!   external entries (and `nodeid` annotation keys) of drivers that are no
//!   longer registered, e.g. left over from a previous run; before that only
//!   drivers seen deregistering are removed, so a restart never flaps
//!   drivers that are about to re-register. Failures are logged (once per
//!   distinct error) and retried with capped backoff.
//! * **Least privilege.** Writes use the node's own `system:node:<node>`
//!   identity, so the Node authorizer and `NodeRestriction` confine them to
//!   this node's `CSINode` / `Node` and refuse forbidden label keys (a driver
//!   cannot label the node `node-role.kubernetes.io/*` through its topology).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::Node;
use rk_api_meta::{ObjectMeta, OwnerReference, TypeMeta};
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
use tokio::sync::{Mutex as AsyncMutex, broadcast, watch};

use crate::log;

/// Drivers whose `CSINode` entries are owned by in-process components (see
/// [`crate::csi_provisioner::csi_node_with_driver`]); never touched here.
pub const BUILTIN_DRIVERS: [&str; 1] = [rk_csi_local::DRIVER_NAME];

/// `Node` annotation mapping driver name → node id (upstream
/// `annotationKeyNodeID`).
pub const ANN_NODE_ID: &str = "csi.volume.kubernetes.io/nodeid";

/// Periodic re-application of the registry (heals deleted / edited objects).
pub const RESYNC: Duration = Duration::from_secs(15);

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

const _: () = assert!(WRITE_BACKOFF_INITIAL.as_millis() < WRITE_BACKOFF_MAX.as_millis());
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < PASS_RETRY_MAX.as_millis());
const _: () = assert!(PASS_RETRY_MAX.as_millis() > RESYNC.as_millis());
// The worst-case write backoff keeps a registration acknowledgement well
// under the registrar's patience (the watcher awaits the hook inline).
const _: () = assert!(WRITE_BACKOFF_MAX.saturating_mul(WRITE_ATTEMPTS).as_millis() < 10_000);

/// Whether `name` is a built-in driver (never synced from the registry).
#[must_use]
pub fn is_builtin_driver(name: &str) -> bool {
    BUILTIN_DRIVERS.contains(&name)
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

/// A `Node` metadata change for one driver.
#[derive(Clone, Copy, Debug)]
pub enum NodeMetaOp<'a> {
    /// Topology labels + `nodeid` annotation entry for a registered driver.
    Install {
        /// Driver name.
        name: &'a str,
        /// `NodeGetInfo.node_id`.
        node_id: &'a str,
        /// `NodeGetInfo.accessible_topology.segments`.
        topology: &'a BTreeMap<String, String>,
    },
    /// Drops the driver's `nodeid` annotation entry (labels stay).
    Remove {
        /// Driver name.
        name: &'a str,
    },
}

/// Applies `op` to `meta`'s labels / annotations; `Ok(false)` when nothing
/// changes. A topology segment whose label already carries another value is
/// an error (upstream "detected topology value collision"); nothing is
/// changed then. An unparsable `nodeid` annotation is rebuilt (every
/// registered driver re-adds its own entry on the next resync).
///
/// # Errors
/// Topology label collisions.
pub fn apply_node_meta(meta: &mut ObjectMeta, op: NodeMetaOp<'_>) -> Result<bool, String> {
    let parsed: Option<Option<BTreeMap<String, String>>> = meta
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANN_NODE_ID))
        .map(|s| serde_json::from_str(s).ok());
    // A corrupt annotation is always rewritten.
    let mut changed = matches!(parsed, Some(None));
    let mut ids = parsed.flatten().unwrap_or_default();
    match op {
        NodeMetaOp::Install {
            name,
            node_id,
            topology,
        } => {
            let labels = meta.labels.get_or_insert_with(BTreeMap::new);
            for (k, v) in topology {
                match labels.get(k) {
                    Some(old) if old != v => {
                        return Err(topology_collision(name, k, v, old));
                    }
                    Some(_) => {}
                    None => changed = true,
                }
            }
            for (k, v) in topology {
                labels.entry(k.clone()).or_insert_with(|| v.clone());
            }
            if ids.get(name).map(String::as_str) != Some(node_id) {
                ids.insert(name.to_owned(), node_id.to_owned());
                changed = true;
            }
        }
        NodeMetaOp::Remove { name } => {
            changed |= ids.remove(name).is_some();
        }
    }
    if !changed {
        return Ok(false);
    }
    let annotations = meta.annotations.get_or_insert_with(BTreeMap::new);
    if ids.is_empty() {
        annotations.remove(ANN_NODE_ID);
    } else {
        let json = serde_json::to_string(&ids).map_err(|e| format!("encode {ANN_NODE_ID}: {e}"))?;
        annotations.insert(ANN_NODE_ID.to_owned(), json);
    }
    Ok(true)
}

#[cold]
#[inline(never)]
fn topology_collision(driver: &str, key: &str, want: &str, have: &str) -> String {
    format!(
        "topology label {key}={want:?} of CSI driver {driver} collides with the node's existing value {have:?}"
    )
}

/// `nodeid` annotation keys of `meta` (empty if absent or unparsable).
fn node_id_annotation_keys(meta: &ObjectMeta) -> BTreeSet<String> {
    meta.annotations
        .as_ref()
        .and_then(|a| a.get(ANN_NODE_ID))
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(s).ok())
        .map(|m| m.into_keys().collect())
        .unwrap_or_default()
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

/// A definite rejection (validation, authorization, `NodeRestriction`)
/// that retrying the same request cannot change. Everything else
/// (`409 Conflict` / `AlreadyExists`, `404` of a concurrently deleted
/// object, `429`, `5xx`, transport errors) is retried after a re-read.
fn is_definite(e: &ClientError) -> bool {
    e.status()
        .is_some_and(|s| matches!(s.code, 400 | 401 | 403 | 422))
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
    /// Serializes operations so the loop's removal of a driver re-checks
    /// the registry after a concurrent registration finished its install.
    op: AsyncMutex<()>,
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

impl<C> CsiNodeSync<C>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    /// Sync of `registry` into `CSINode/<node>` through `client` as
    /// `system:node:<node>`.
    ///
    /// # Errors
    /// `node` is not a valid identity component.
    pub fn new(client: C, node: &str, registry: CsiPluginRegistry) -> Result<Self, String> {
        let identity = Identity::node(node).map_err(|e| format!("CSINode sync identity: {e}"))?;
        Ok(Self {
            inner: Arc::new(SyncInner {
                client,
                ctx: RequestContext::new(identity),
                node: node.to_owned(),
                registry,
                op: AsyncMutex::new(()),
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

    /// Read-modify-write of the `Node` labels / annotations for `op`,
    /// retrying transient failures. `Ok(true)` when a write happened.
    async fn update_node_meta(&self, op: NodeMetaOp<'_>) -> Result<bool, SyncError> {
        let mut attempt = 0;
        loop {
            match self.node_meta_step(op).await {
                Err(e) if e.is_transient() => {
                    if !write_backoff(&mut attempt).await {
                        return Err(e);
                    }
                }
                other => return other,
            }
        }
    }

    async fn node_meta_step(&self, op: NodeMetaOp<'_>) -> Result<bool, SyncError> {
        let node = match op {
            NodeMetaOp::Install { .. } => Some(self.require_node().await?),
            // Nothing to remove from a Node that does not exist.
            NodeMetaOp::Remove { .. } => self.get_node().await?,
        };
        let Some(mut node) = node else {
            return Ok(false);
        };
        if !apply_node_meta(&mut node.metadata, op).map_err(|m| sync_err(false, m))? {
            return Ok(false);
        }
        let obj = Kube::new(node);
        Box::pin(
            self.inner
                .client
                .update_typed(&self.inner.ctx, &obj, &UpdateOptions::default()),
        )
        .await
        .map_err(|e| api_err("update Node", &e))?;
        Ok(true)
    }

    /// Converges `CSINode.spec.drivers` through [`step_drivers`] (creating
    /// the object when absent), retrying transient failures and conflicts.
    /// `Ok(true)` when a write happened.
    async fn update_csi_node(
        &self,
        install: &[CSINodeDriver],
        remove: &BTreeSet<String>,
    ) -> Result<bool, SyncError> {
        let mut attempt = 0;
        let mut steps = 0;
        loop {
            match self.csi_node_step(install, remove).await {
                Ok(false) => return Ok(steps > 0),
                // An immutable change takes a second step: re-read, go on.
                Ok(true) => {
                    steps += 1;
                    if steps > MAX_CSI_NODE_STEPS {
                        return Err(sync_err(
                            true,
                            "CSINode did not converge (concurrently rewritten)",
                        ));
                    }
                }
                Err(e) if e.is_transient() => {
                    if !write_backoff(&mut attempt).await {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// One `GET` + [`step_drivers`] + `PUT` (or `POST`); `Ok(false)` when
    /// already converged.
    async fn csi_node_step(
        &self,
        install: &[CSINodeDriver],
        remove: &BTreeSet<String>,
    ) -> Result<bool, SyncError> {
        if let Some(mut existing) = self.get_csi_node().await? {
            let drivers = existing.spec.drivers.as_deref().unwrap_or_default();
            let Some(next) = step_drivers(drivers, install, remove) else {
                return Ok(false);
            };
            existing.spec.drivers = Some(next);
            let obj = Kube::new(existing);
            Box::pin(self.inner.client.update_typed(
                &self.inner.ctx,
                &obj,
                &UpdateOptions::default(),
            ))
            .await
            .map_err(|e| api_err("update CSINode", &e))?;
            return Ok(true);
        }
        let Some(drivers) = step_drivers(&[], install, remove) else {
            return Ok(false);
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
        Ok(true)
    }

    /// Publishes one registered external driver (`Node` metadata, then its
    /// `CSINode` entry). `Ok(true)` when something was written.
    ///
    /// # Errors
    /// Built-in driver names, topology collisions, API failures.
    pub async fn install(&self, driver: &RegisteredCsiDriver) -> Result<bool, SyncError> {
        if is_builtin_driver(&driver.name) {
            return Err(sync_err(
                false,
                format!(
                    "CSI driver name {} is reserved for the built-in driver",
                    driver.name
                ),
            ));
        }
        let _op = self.inner.op.lock().await;
        let meta = self
            .update_node_meta(NodeMetaOp::Install {
                name: &driver.name,
                node_id: &driver.node_id,
                topology: &driver.topology,
            })
            .await?;
        let entry = self
            .update_csi_node(&[driver.to_csi_node_driver()], &BTreeSet::new())
            .await?;
        Ok(meta || entry)
    }

    /// Removes an external driver that is not registered (any more) from
    /// `CSINode` and the `nodeid` annotation. A driver registered again by
    /// the time the operation runs is left alone (`Ok(false)`).
    ///
    /// # Errors
    /// API failures.
    pub async fn uninstall(&self, name: &str) -> Result<bool, SyncError> {
        if is_builtin_driver(name) {
            return Ok(false);
        }
        let _op = self.inner.op.lock().await;
        if self.inner.registry.get(name).is_some() {
            return Ok(false);
        }
        let entry = self
            .update_csi_node(&[], &BTreeSet::from([name.to_owned()]))
            .await?;
        let meta = self.update_node_meta(NodeMetaOp::Remove { name }).await?;
        Ok(entry || meta)
    }

    /// External drivers published on `CSINode` / the `nodeid` annotation
    /// that are not registered.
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
        names.retain(|n| !is_builtin_driver(n) && self.inner.registry.get(n).is_none());
        Ok(names)
    }

    /// One convergence pass: installs every registered external driver,
    /// removes `removals` (and, with `prune`, every unregistered external
    /// driver still published). Returns the per-driver errors (`""` keys
    /// global failures); successfully removed names leave `removals`.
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
            match self.install(&driver).await {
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
            match self.uninstall(&name).await {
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
    /// `synced` is the watcher's initial-scan flag
    /// ([`rk_csi_node::PluginWatcherHandle::synced`]).
    pub async fn run(self, mut synced: watch::Receiver<bool>) {
        let mut events = self.inner.registry.subscribe();
        let mut removals = BTreeSet::new();
        let mut reported: BTreeMap<String, String> = BTreeMap::new();
        let mut backoff = PASS_RETRY_INITIAL;
        let mut synced_open = true;
        loop {
            let prune = *synced.borrow_and_update();
            let errors = self.pass(prune, &mut removals).await;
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
                    Ok(RegistryEvent::Deregistered(name)) => {
                        removals.insert(name);
                    }
                    Ok(RegistryEvent::Registered(_)) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                changed = synced.changed(), if synced_open => {
                    synced_open = changed.is_ok();
                }
            }
            // Coalesce a burst of registry changes into the next pass.
            while let Ok(ev) = events.try_recv() {
                if let RegistryEvent::Deregistered(name) = ev {
                    removals.insert(name);
                }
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
    fn on_registered(&self, driver: Arc<RegisteredCsiDriver>) -> HookFuture {
        let sync = self.clone();
        Box::pin(async move {
            match sync.install(&driver).await {
                Ok(_) => Ok(()),
                Err(e) => {
                    log::warn(
                        "csi-node-sync",
                        "register_failed",
                        format!(
                            "node={} driver={} transient={} error={}",
                            log::quote_value(sync.node()),
                            log::quote_value(&driver.name),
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
    CSINode {
        type_meta: TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "CSINode".to_owned(),
        },
        metadata: ObjectMeta {
            name: node.metadata.name.clone(),
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Node".to_owned(),
                name: node.metadata.name.clone(),
                uid: node.metadata.uid.clone(),
                ..OwnerReference::default()
            }],
            ..ObjectMeta::default()
        },
        spec: CSINodeSpec {
            drivers: Some(drivers),
        },
        ..CSINode::default()
    }
}

#[cfg(test)]
mod tests {
    use rk_api_storage::VolumeNodeResources;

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
    }

    #[test]
    fn immutable_change_is_split_into_remove_then_add() {
        let existing = [
            drv(BUILTIN, "n1", &[], None),
            drv("a.csi", "old-id", &[], None),
        ];
        let want = drv("a.csi", "new-id", &["zone"], None);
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
    fn node_meta_labels_topology_and_tracks_node_ids() {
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
        assert!(apply_node_meta(&mut meta, a).unwrap());
        assert!(apply_node_meta(&mut meta, b).unwrap());
        assert!(!apply_node_meta(&mut meta, a).unwrap(), "idempotent");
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
        // Removal drops only that entry; labels stay.
        assert!(apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "a.csi" }).unwrap());
        assert!(!apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "a.csi" }).unwrap());
        assert_eq!(
            meta.annotations
                .as_ref()
                .and_then(|a| a.get(ANN_NODE_ID))
                .map(String::as_str),
            Some(r#"{"b.csi":"id-b"}"#)
        );
        assert!(apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "b.csi" }).unwrap());
        assert!(
            meta.annotations
                .as_ref()
                .is_some_and(|a| !a.contains_key(ANN_NODE_ID))
        );
        assert_eq!(
            meta.labels
                .as_ref()
                .unwrap()
                .get("topology.example.com/zone")
                .map(String::as_str),
            Some("z1")
        );
    }

    #[test]
    fn corrupt_node_id_annotation_is_rebuilt() {
        let mut meta = ObjectMeta {
            annotations: Some(BTreeMap::from([(
                ANN_NODE_ID.to_owned(),
                "{not json".to_owned(),
            )])),
            ..ObjectMeta::default()
        };
        assert!(node_id_annotation_keys(&meta).is_empty());
        assert!(apply_node_meta(&mut meta, NodeMetaOp::Remove { name: "x.csi" }).unwrap());
        assert!(
            meta.annotations
                .as_ref()
                .is_some_and(|a| !a.contains_key(ANN_NODE_ID))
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
