//! External CSI drivers → this node's `storage.k8s.io/v1` `CSINode` (the
//! `CSINode` part of the kubelet's `nodeInfoManager.InstallCSIDriver` /
//! `UninstallCSIDriver`).
//!
//! Every driver the `rk-csi-node` [`PluginWatcher`](rk_csi_node::PluginWatcher)
//! registers (stock `node-driver-registrar`) is published as a
//! `CSINode.spec.drivers[]` entry (`name`, `nodeID`, `topologyKeys`,
//! `allocatable.count`) and removed again when it deregisters. Only
//! `CSINode/<node>` is written (its `spec.drivers` and its `Node` owner
//! reference); `Node` labels / annotations are not touched.
//!
//! * **Ownership.** Built-in drivers ([`BUILTIN_DRIVERS`], written by
//!   [`crate::csi_provisioner`]) are never added, changed or removed here; an
//!   external plugin claiming a built-in name is refused. Every write is a
//!   `GET` + merge of only the entry being changed + one `PUT` carrying the
//!   read `resourceVersion` (retried, bounded, on `409 Conflict` and
//!   transient failures), so concurrent writers are never clobbered and an
//!   operation cut short (hook timeout, cancellation) never leaves a
//!   half-applied state. Unrelated `ownerReferences` are preserved; a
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
//! * **Convergence.** A background loop re-applies the registered drivers on
//!   every registry change and every [`RESYNC`] (a deleted or edited
//!   `CSINode` is healed), reading each driver from the registry inside the
//!   operation lock (never a stale snapshot over a newer publication, nor
//!   over a hook-published candidate awaiting its commit), and removes
//!   drivers that deregistered: seen through `Deregistered` events or, should
//!   events be lost, as drivers registered earlier in this process lifetime
//!   that are no longer in the registry. Entries of drivers never registered
//!   in this process lifetime are left alone (no start-up pruning). Failures
//!   are logged (once per distinct error) and retried with capped backoff.
//! * **Least privilege.** Writes use the node's own `system:node:<node>`
//!   identity through the in-process loopback (the only transport that takes
//!   the caller identity from the request context, hence the only public
//!   constructor, [`CsiNodeSync::for_loopback`]), so the Node authorizer and
//!   `NodeRestriction` confine them to this node's `CSINode`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_core::Node;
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
use tokio::sync::{Mutex as AsyncMutex, broadcast};

use crate::audit::AuditingLoopback;
use crate::log;

/// Drivers whose `CSINode` entries are owned by in-process components (see
/// [`crate::csi_provisioner::csi_node_with_driver`]); never touched here.
pub const BUILTIN_DRIVERS: [&str; 1] = [rk_csi_local::DRIVER_NAME];

/// Periodic re-application of the registry (heals deleted / edited objects).
pub const RESYNC: Duration = Duration::from_secs(15);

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

/// `spec.drivers` without the external driver `name`; `None` when absent
/// (or built-in, never removed).
#[must_use]
pub fn remove_driver(existing: &[CSINodeDriver], name: &str) -> Option<Vec<CSINodeDriver>> {
    if is_builtin_driver(name) || !existing.iter().any(|e| e.name == name) {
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
    /// External drivers seen registered during this process lifetime (never
    /// entries found published at start-up): one that is no longer in the
    /// registry is removed even if its `Deregistered` event was lost
    /// (`Lagged`), and leaves this set once its removal completed.
    known: Mutex<BTreeSet<String>>,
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

    fn known(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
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
        self.inner.known().insert(self.candidate.name.clone());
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
    }
}

/// What [`CsiNodeSync::uninstall`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UninstallOutcome {
    /// Converged: no entry of the driver is published (`wrote`: this call
    /// removed it). Built-in drivers are never removed and report
    /// `Done { wrote: false }`.
    Done {
        /// Whether this call removed the entry.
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
                known: Mutex::new(BTreeSet::new()),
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
    /// when absent): each attempt is one `GET` and at most one write,
    /// retried on conflicts and transient failures. `Ok(true)` when a write
    /// happened.
    async fn update_csi_node<F>(&self, merge: F) -> Result<bool, SyncError>
    where
        F: Fn(&[CSINodeDriver]) -> Result<Option<Vec<CSINodeDriver>>, SyncError> + Sync,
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

    /// One `GET` + `merge` (+ `Node` owner reference) + `PUT` (or `POST`).
    async fn csi_node_step<F>(&self, merge: &F) -> Result<bool, SyncError>
    where
        F: Fn(&[CSINodeDriver]) -> Result<Option<Vec<CSINodeDriver>>, SyncError> + Sync,
    {
        let Some(mut existing) = self.get_csi_node().await? else {
            let Some(drivers) = merge(&[])? else {
                return Ok(false);
            };
            let node = self.get_node().await?.ok_or_else(|| {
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
        let next = merge(existing.spec.drivers.as_deref().unwrap_or_default())?;
        let node = self.get_node().await?;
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

    /// Publishes `driver`'s entry; the caller holds the operation lock.
    async fn install_locked(&self, driver: &RegisteredCsiDriver) -> Result<bool, SyncError> {
        let want = driver.to_csi_node_driver();
        Box::pin(self.update_csi_node(|existing| {
            install_driver(existing, &want).map_err(|m| sync_err(false, m))
        }))
        .await
    }

    /// Validates, then publishes one external driver's `CSINode` entry in a
    /// single write. `Ok(true)` when something was written.
    ///
    /// # Errors
    /// Invalid candidates and immutable conflicts (nothing written), API
    /// failures.
    pub async fn install(&self, driver: &RegisteredCsiDriver) -> Result<bool, SyncError> {
        validate_candidate(&self.inner.node, driver)?;
        let _op = self.inner.op.lock().await;
        Box::pin(self.install_locked(driver)).await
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
        Box::pin(self.install_locked(&driver)).await
    }

    /// Removes an external driver that is not registered (any more) from
    /// `CSINode`. A driver that is registered by the time the operation
    /// runs is left alone ([`UninstallOutcome::Registered`]); one whose
    /// candidate is being published / awaits its commit is
    /// [`UninstallOutcome::Deferred`].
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
        let wrote =
            Box::pin(self.update_csi_node(|existing| Ok(remove_driver(existing, name)))).await?;
        self.inner.known().remove(name);
        Ok(UninstallOutcome::Done { wrote })
    }

    /// One convergence pass: re-applies every registered external driver
    /// and removes `removals` (drivers seen deregistering) plus every driver
    /// known registered during this process lifetime that no longer is
    /// (covers lost `Deregistered` events). Returns the per-driver errors;
    /// a name leaves `removals` once its removal is done (or it registered
    /// again), and stays while deferred or failing.
    pub async fn pass(&self, removals: &mut BTreeSet<String>) -> BTreeMap<String, SyncError> {
        let mut errors = BTreeMap::new();
        for name in self.inner.registry.names() {
            if is_builtin_driver(&name) {
                continue;
            }
            self.inner.known().insert(name.clone());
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
        removals.extend(
            self.inner
                .known()
                .iter()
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
                    self.inner.known().insert(name.clone());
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
        assert!(remove_driver(&existing, BUILTIN).is_none());
    }

    #[test]
    fn remove_drops_only_the_named_external_driver() {
        let existing = [
            drv("a.csi", "a", &[], None),
            drv(BUILTIN, "n1", &[], None),
            drv("b.csi", "b", &[], None),
        ];
        let next = remove_driver(&existing, "a.csi").expect("changed");
        assert_eq!(next, [existing[1].clone(), existing[2].clone()]);
        assert!(remove_driver(&next, "a.csi").is_none());
        assert!(remove_driver(&next, "gone.csi").is_none());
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
