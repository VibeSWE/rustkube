//! Kubelet Dynamic Resource Allocation (DRA) claim preparation, CDI injection,
//! unpreparation, and delayed `ResourceSlice` cleanup (`resource.k8s.io/v1`).
//!
//! Claim lifecycle (upstream `pkg/kubelet/cm/dra/manager.go`):
//!
//! * **H1** every claim carries a [`ClaimPhase`] (`Preparing` → `Prepared` →
//!   `Unpreparing`) and all transitions of one claim — including the
//!   `NodePrepareResources` / `NodeUnprepareResources` RPCs — run under that
//!   claim's own async lock, so a pod attaching to a shared claim can never
//!   observe a decision another pod's unprepare is about to invalidate. A pod
//!   attaching to a claim left `Unpreparing` by a failed cleanup is refused
//!   (upstream "ResourceClaim … is being unprepared") until that cleanup is done.
//! * **H2** the pod reference and the per-driver obligations are recorded (and
//!   checkpointed) *before* any RPC; each driver's prepare / unprepare success is
//!   kept even when a later driver fails; every unprepare response is validated
//!   (transport error, missing claim, per-claim error) and a failure — including
//!   an unregistered driver — keeps the state and is returned to the caller
//!   for a retry.
//! * **H3** the state is checkpointed (`dra_manager_state`, the atomic `fsync`ed
//!   [`CheckpointDir`] store also used by allocations and devices) and restored
//!   before any pod worker or orphan sweep runs; [`DraManager::pod_uids`] feeds
//!   checkpoint-only pods to the orphan sweep, which unprepares them.
//! * **M8** `skipNodeOperations` is aggregated per driver exactly like upstream
//!   `computeDriverStates`: a driver whose every result skips an operation (or
//!   `*`) gets no `NodePrepareResources` / `NodeUnprepareResources` call.

mod checkpoint;
mod health;
mod slices;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_resource::ResourceClaim;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_csi_node::{DraClaim, DraDevice, DraPluginRegistry};
// PERF-ALLOW(tokio-sync-lock): the per-claim and checkpoint locks are held across driver RPCs and fsync'd checkpoint writes.
use tokio::sync::Mutex as AsyncMutex;

use crate::api::ResourceClaimObj;
use crate::cdi::{DEFAULT_CDI_SPEC_DIRS, resolve_in_dirs};
use crate::checkpoint::CheckpointDir;
use crate::devices::DeviceRunOptions;
use crate::error::{Error, ErrorKind, Result, err};

/// Upstream `wipingDelay` (`pkg/kubelet/cm/dra/plugin/dra_plugin_manager.go`):
/// wait 30s after the last plugin for a driver deregisters before deleting its
/// node-scoped `ResourceSlice`s (gives rolling DaemonSet restarts time to re-register).
pub const DEFAULT_RESOURCE_SLICE_WIPE_DELAY: Duration = Duration::from_secs(30);

/// Checkpoint holding the prepared-claim state (upstream `dra_manager_state`).
pub const DRA_CHECKPOINT_FILE: &str = "dra_manager_state";

/// Internal pod-claim key used for KEP-5004 `extendedResourceClaimStatus`.
const EXTENDED_CLAIM_KEY: &str = "__extended__";

/// `resource.SkipNodeOperationNodePrepareResources`.
const SKIP_NODE_PREPARE: &str = "NodePrepareResources";
/// `resource.SkipNodeOperationNodeUnprepareResources`.
const SKIP_NODE_UNPREPARE: &str = "NodeUnprepareResources";
/// `resource.SkipNodeOperationAll`.
const SKIP_NODE_ALL: &str = "*";

/// One prepared DRA device entry for kubelet's `PodResourcesLister` API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PodClaimResource {
    pub cdi_devices: Vec<String>,
    pub driver_name: String,
    pub pool_name: String,
    pub device_name: String,
    pub share_id: String,
}

/// Prepared DRA claim resources attached to a container (`PodResourcesLister`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PodDynamicResource {
    pub claim_name: String,
    pub claim_namespace: String,
    pub claim_resources: Vec<PodClaimResource>,
}

/// Lifecycle of one claim on this node (upstream `ClaimInfo.prepared` /
/// `ClaimInfo.unpreparing`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaimPhase {
    /// Recorded (pod reference + obligations), not every driver prepared yet.
    Preparing,
    /// Every driver that does not skip `NodePrepareResources` returned devices.
    Prepared,
    /// The last pod reference is being released; no pod may attach.
    Unpreparing,
}

/// Per-driver node-operation obligation of a claim (H2 + M8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DriverState {
    /// Every allocation result of this driver skips `NodePrepareResources`.
    skip_prepare: bool,
    /// Every allocation result of this driver skips `NodeUnprepareResources`.
    skip_unprepare: bool,
    /// `Some` once `NodePrepareResources` succeeded for this driver.
    devices: Option<Vec<DraDevice>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreparedClaim {
    namespace: String,
    name: String,
    uid: String,
    /// Drivers of the claim's allocation; a driver stays until its
    /// `NodeUnprepareResources` succeeded.
    drivers: BTreeMap<String, DriverState>,
    /// Active pod UIDs referencing this claim (recorded before any RPC).
    pods: BTreeSet<String>,
    phase: ClaimPhase,
}

impl PreparedClaim {
    fn is_named(&self, namespace: &str, name: &str) -> bool {
        self.namespace == namespace && self.name == name
    }

    /// `true` when every driver needing `NodePrepareResources` returned devices.
    fn complete(&self) -> bool {
        self.drivers
            .values()
            .all(|d| d.skip_prepare || d.devices.is_some())
    }

    /// Prepared devices with their driver names.
    fn devices(&self) -> impl Iterator<Item = (&str, &DraDevice)> {
        self.drivers.iter().flat_map(|(driver, st)| {
            st.devices
                .iter()
                .flatten()
                .map(move |dev| (driver.as_str(), dev))
        })
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct DraState {
    /// Claims keyed by `ResourceClaim.metadata.uid`.
    claims: BTreeMap<String, PreparedClaim>,
    /// Per-pod mapping from `pod.spec.resourceClaims[].name` (or
    /// `EXTENDED_CLAIM_KEY`) to `ResourceClaim.metadata.uid`.
    pod_claims: BTreeMap<String, BTreeMap<String, String>>,
}

impl DraState {
    fn references(&self, pod_uid: &str) -> bool {
        self.claims.values().any(|c| c.pods.contains(pod_uid))
    }

    /// Upstream `prepareResources`: a claim that was deleted and re-created
    /// under the same name waits until its predecessor is unprepared.
    fn check_predecessor(&self, target: &ClaimTarget<'_>) -> Result<()> {
        match self
            .claims
            .values()
            .find(|c| c.is_named(target.namespace, target.name) && c.uid != target.uid)
        {
            Some(old) => Err(predecessor_error(target.name, &old.uid)),
            None => Ok(()),
        }
    }
}

#[cold]
#[inline(never)]
fn predecessor_error(name: &str, old_uid: &str) -> Error {
    err(
        ErrorKind::Runtime,
        format!(
            "old ResourceClaim with same name {name} and different UID {old_uid} still exists \
             (previous pod force-deleted?!)"
        ),
    )
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[allow(clippy::print_stderr)]
fn warn(msg: core::fmt::Arguments<'_>) {
    eprintln!("kubelet dra: {msg}");
}

/// Manages kubelet-side DRA `NodePrepareResources` / `NodeUnprepareResources`
/// and CDI resolution into container runtime configs.
#[derive(Clone)]
pub struct DraManager {
    registry: DraPluginRegistry,
    cdi_dirs: Vec<PathBuf>,
    kubelet_root: Option<PathBuf>,
    state: Arc<Mutex<DraState>>,
    /// Per-claim async locks serializing a claim's transitions across RPCs.
    claim_locks: Arc<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>>,
    store: Arc<CheckpointDir>,
    /// Orders checkpoint writes so a later snapshot is never overwritten.
    persist_lock: Arc<AsyncMutex<()>>,
    load_error: Option<String>,
    /// Device health reported by the drivers.
    health: Arc<Mutex<health::HealthCache>>,
}

impl core::fmt::Debug for DraManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DraManager")
            .field("cdi_dirs", &self.cdi_dirs)
            .field("load_error", &self.load_error)
            .finish_non_exhaustive()
    }
}

impl DraManager {
    /// Creates a DRA manager backed by `registry`, default CDI spec dirs, and
    /// an in-memory checkpoint.
    #[must_use]
    pub fn new(registry: DraPluginRegistry) -> Self {
        Self::with_cdi_dirs(
            registry,
            DEFAULT_CDI_SPEC_DIRS.iter().map(PathBuf::from).collect(),
        )
    }

    /// Creates a DRA manager with custom CDI spec directories (tests).
    #[must_use]
    pub fn with_cdi_dirs(registry: DraPluginRegistry, cdi_dirs: Vec<PathBuf>) -> Self {
        Self {
            registry,
            cdi_dirs,
            kubelet_root: None,
            state: Arc::new(Mutex::new(DraState::default())),
            claim_locks: Arc::new(Mutex::new(HashMap::new())),
            store: Arc::new(CheckpointDir::in_memory()),
            persist_lock: Arc::new(AsyncMutex::new(())),
            load_error: None,
            health: Arc::default(),
        }
    }

    /// Configures the kubelet root used to remap `/var/lib/kubelet/...` CDI
    /// mount host paths into the server's actual `<root>/csi/plugins/...` tree.
    #[must_use]
    pub fn with_kubelet_root(mut self, root: PathBuf) -> Self {
        self.kubelet_root = Some(root);
        self
    }

    /// Persists the claim state in `store` and restores what an earlier
    /// kubelet recorded there (H3). An unreadable or corrupt checkpoint is
    /// reported ([`Self::load_error`]) and the manager starts empty.
    #[must_use]
    pub fn with_checkpoints(mut self, store: Arc<CheckpointDir>) -> Self {
        match store.load(DRA_CHECKPOINT_FILE) {
            Ok(Some(raw)) => match checkpoint::decode(&raw) {
                Ok(st) => *lock(&self.state) = st,
                Err(e) => self.load_error = Some(e),
            },
            Ok(None) => {}
            Err(e) => self.load_error = Some(e.to_string()),
        }
        if let Some(e) = &self.load_error {
            warn(format_args!(
                "checkpoint {DRA_CHECKPOINT_FILE} not restored (prepared claims of earlier pods are unknown): {e}"
            ));
        }
        self.store = store;
        self
    }

    /// Why the checkpoint could not be restored, if it could not.
    #[must_use]
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Builds a [`DraManager`] from [`crate::KubeletConfig`] when DRA plugins
    /// are enabled, restoring its state from `checkpoints`.
    #[must_use]
    pub fn from_config(
        config: &crate::KubeletConfig,
        checkpoints: &Arc<CheckpointDir>,
    ) -> Option<Self> {
        let reg = config.dra_plugins.clone()?;
        let mgr = match config.cdi_spec_dirs.clone() {
            Some(dirs) => Self::with_cdi_dirs(reg, dirs),
            None => Self::new(reg),
        };
        Some(
            mgr.with_kubelet_root(config.root_dir.clone())
                .with_checkpoints(Arc::clone(checkpoints)),
        )
    }

    /// Spawns the delayed `ResourceSlice` cleaner for a running kubelet's shared state.
    pub(crate) fn spawn_for_kubelet<E: crate::context::KubeletEnv>(
        &self,
        sh: &crate::context::Shared<E>,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_resource_slice_cleaner(
            Arc::clone(&sh.deps.client),
            sh.ctx.clone(),
            sh.config.node_name.clone(),
            DEFAULT_RESOURCE_SLICE_WIPE_DELAY,
            sh.shutdown.clone(),
        )
    }

    /// Resolves and merges container DRA CDI options onto `base`.
    ///
    /// # Errors
    /// Missing prepared claim, invalid CDI spec, or conflicting device/mount options.
    pub(crate) async fn apply_container_options(
        &self,
        base: DeviceRunOptions,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> Result<DeviceRunOptions> {
        let dra_opts = self.run_options(pod, container).await.map_err(|e| {
            err(
                ErrorKind::Config,
                format!("container {:?}: {e}", container.name),
            )
        })?;
        merge_run_options(base, dra_opts).map_err(|e| {
            err(
                ErrorKind::Config,
                format!("container {:?}: {e}", container.name),
            )
        })
    }

    /// Underlying plugin registry.
    #[must_use]
    pub fn registry(&self) -> &DraPluginRegistry {
        &self.registry
    }

    /// Every pod UID the (restored) claim state still holds resources for:
    /// checkpoint-only orphan candidates after a restart (H3).
    #[must_use]
    pub fn pod_uids(&self) -> Vec<String> {
        let st = lock(&self.state);
        let mut out: BTreeSet<String> = st.pod_claims.keys().cloned().collect();
        for c in st.claims.values() {
            out.extend(c.pods.iter().cloned());
        }
        out.into_iter().collect()
    }

    /// Snapshot of DRA devices allocated to `container` inside `pod`, backing
    /// kubelet's `PodResourcesLister` (`DynamicResource`). Shares claim
    /// resolution (explicit and extended-resource claims) with CDI injection
    /// (M4); an unresolvable container reports nothing (upstream
    /// `GetDynamicResources`).
    #[must_use]
    pub(crate) fn container_dynamic_resources(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> Vec<PodDynamicResource> {
        let st = lock(&self.state);
        let Ok(uses) = container_claims(&st, pod, container) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (prepared, requests) in uses {
            let resources: Vec<PodClaimResource> = prepared
                .devices()
                .filter(|(_, dev)| device_matches(dev, &requests))
                .map(|(driver, dev)| PodClaimResource {
                    cdi_devices: dev.cdi_device_ids.clone(),
                    driver_name: driver.to_owned(),
                    pool_name: dev.pool_name.clone(),
                    device_name: dev.device_name.clone(),
                    share_id: dev.share_id.clone(),
                })
                .collect();
            if !resources.is_empty() {
                out.push(PodDynamicResource {
                    claim_name: prepared.name.clone(),
                    claim_namespace: prepared.namespace.clone(),
                    claim_resources: resources,
                });
            }
        }
        out
    }

    /// Returns `true` if `pod` references any `ResourceClaim` (direct,
    /// template-backed, or extended-resource-backed).
    #[must_use]
    pub fn pod_has_claims(pod: &v1::Pod) -> bool {
        !pod.spec.resource_claims.is_empty()
            || pod
                .status
                .extended_resource_claim_status
                .as_deref()
                .is_some_and(|s| !s.resource_claim_name.is_empty())
    }

    /// Prepares every `ResourceClaim` referenced by `pod` (even if no
    /// container uses it, matching upstream `PrepareResources`).
    ///
    /// A validation pass (claims allocated, every needed driver registered)
    /// runs before any state changes, so a pod that can never be prepared
    /// leaves nothing behind to unprepare (upstream `prepareResources`).
    ///
    /// # Errors
    /// API failures, unallocated claims, unregistered DRA drivers, a claim
    /// being unprepared, checkpoint failures, or failed `NodePrepareResources`
    /// RPCs (already prepared drivers are kept for the retry).
    pub async fn prepare_pod<C: RkClient>(
        &self,
        client: &C,
        ctx: &RequestContext,
        pod: &v1::Pod,
    ) -> Result<()> {
        if !Self::pod_has_claims(pod) {
            return Ok(());
        }
        let pod_uid = pod.metadata.uid.as_str();
        let ns = pod.metadata.namespace.as_str();
        let refs = resolve_pod_claim_names(pod)?;
        // The pod worker re-syncs on every sandbox check: a pod whose claims
        // are all prepared and reference it needs neither the API nor a driver
        // (upstream prepares once, before the sandbox).
        if self.pod_prepared(pod_uid, &refs) {
            return Ok(());
        }

        let mut planned = Vec::with_capacity(refs.len());
        for (pod_claim_name, k8s_claim_name) in refs {
            let claim = client
                .get_typed::<ResourceClaimObj>(
                    ctx,
                    NamespaceScope::Namespaced(ns.to_owned()),
                    &k8s_claim_name,
                    &GetOptions::default(),
                )
                .await
                .map_err(|e| Error::api("get ResourceClaim", e))?
                .0;
            if claim.metadata.uid.is_empty() {
                return Err(err(
                    ErrorKind::Config,
                    format!("ResourceClaim {ns}/{k8s_claim_name} has empty UID"),
                ));
            }
            lock(&self.state).check_predecessor(&ClaimTarget {
                namespace: ns,
                name: &k8s_claim_name,
                uid: &claim.metadata.uid,
            })?;
            let drivers = driver_states(&claim, ns, &k8s_claim_name)?;
            for (driver, ds) in &drivers {
                let needs_rpc =
                    !ds.skip_prepare && !self.driver_prepared(&claim.metadata.uid, driver);
                if needs_rpc && !self.registry.has_driver(driver) {
                    return Err(err(
                        ErrorKind::Config,
                        format!(
                            "DRA driver {driver:?} is not registered for ResourceClaim {ns}/{k8s_claim_name}"
                        ),
                    ));
                }
            }
            planned.push((pod_claim_name, claim, drivers));
        }

        for (pod_claim_name, claim, drivers) in planned {
            let target = ClaimTarget {
                namespace: ns,
                name: &claim.metadata.name,
                uid: &claim.metadata.uid,
            };
            let claim_lock = self.claim_lock(target.uid);
            let res = {
                let _serial = claim_lock.lock().await;
                self.prepare_claim_locked(pod_uid, &pod_claim_name, &target, drivers)
                    .await
            };
            self.prune_claim_lock(target.uid, &claim_lock);
            res?;
        }
        // A pod whose claims are all waived still counts as prepared.
        lock(&self.state)
            .pod_claims
            .entry(pod_uid.to_owned())
            .or_default();
        Ok(())
    }

    /// Why `pod` cannot be prepared while an older pod's claims are still
    /// being cleaned up: one of its claims was re-created under the name of a
    /// claim this node still holds. The API is only read when a claim of that
    /// name is held by other pods.
    pub(crate) async fn predecessor_conflict<C: RkClient>(
        &self,
        client: &C,
        ctx: &RequestContext,
        pod: &v1::Pod,
    ) -> Option<Error> {
        let ns = pod.metadata.namespace.as_str();
        for (_, name) in resolve_pod_claim_names(pod).ok()? {
            let held = lock(&self.state)
                .claims
                .values()
                .any(|c| c.is_named(ns, &name) && !c.pods.contains(&pod.metadata.uid));
            if !held {
                continue;
            }
            let claim = client
                .get_typed::<ResourceClaimObj>(
                    ctx,
                    NamespaceScope::Namespaced(ns.to_owned()),
                    &name,
                    &GetOptions::default(),
                )
                .await;
            // Not created yet, or unreadable now: checked again later.
            let Ok(claim) = claim else { continue };
            let target = ClaimTarget {
                namespace: ns,
                name: &name,
                uid: &claim.0.metadata.uid,
            };
            if let Err(e) = lock(&self.state).check_predecessor(&target) {
                return Some(e);
            }
        }
        None
    }

    /// Every slot of `refs` maps to a `Prepared` claim of that name which
    /// already records `pod_uid`.
    fn pod_prepared(&self, pod_uid: &str, refs: &[(String, String)]) -> bool {
        let st = lock(&self.state);
        let Some(slots) = st.pod_claims.get(pod_uid) else {
            return false;
        };
        refs.iter().all(|(slot, name)| {
            slots
                .get(slot)
                .and_then(|uid| st.claims.get(uid))
                .is_some_and(|c| {
                    c.name == *name && c.phase == ClaimPhase::Prepared && c.pods.contains(pod_uid)
                })
        })
    }

    /// `driver` already returned devices for claim `uid`.
    fn driver_prepared(&self, uid: &str, driver: &str) -> bool {
        lock(&self.state)
            .claims
            .get(uid)
            .and_then(|c| c.drivers.get(driver))
            .is_some_and(|d| d.devices.is_some())
    }

    /// One claim's preparation for `pod_uid`; the caller holds the claim lock.
    async fn prepare_claim_locked(
        &self,
        pod_uid: &str,
        pod_claim_name: &str,
        target: &ClaimTarget<'_>,
        drivers: BTreeMap<String, DriverState>,
    ) -> Result<()> {
        let (todo, changed) = {
            let mut st = lock(&self.state);
            st.check_predecessor(target)?;
            let mut changed = false;
            let entry = st.claims.entry(target.uid.to_owned()).or_insert_with(|| {
                changed = true;
                PreparedClaim {
                    namespace: target.namespace.to_owned(),
                    name: target.name.to_owned(),
                    uid: target.uid.to_owned(),
                    drivers,
                    pods: BTreeSet::new(),
                    phase: ClaimPhase::Preparing,
                }
            });
            if entry.phase == ClaimPhase::Unpreparing {
                return Err(err(
                    ErrorKind::Runtime,
                    format!(
                        "ResourceClaim {}/{} is being unprepared",
                        target.namespace, target.name
                    ),
                ));
            }
            changed |= entry.pods.insert(pod_uid.to_owned());
            let todo: Vec<String> = entry
                .drivers
                .iter()
                .filter(|(_, d)| !d.skip_prepare && d.devices.is_none())
                .map(|(name, _)| name.clone())
                .collect();
            if todo.is_empty() && entry.phase != ClaimPhase::Prepared {
                entry.phase = ClaimPhase::Prepared;
                changed = true;
            }
            let slot = st
                .pod_claims
                .entry(pod_uid.to_owned())
                .or_default()
                .insert(pod_claim_name.to_owned(), target.uid.to_owned());
            changed |= slot.as_deref() != Some(target.uid);
            (todo, changed)
        };
        // H2: the obligation is durable before any driver is asked to act.
        if changed {
            self.persist().await?;
        }
        if todo.is_empty() {
            return Ok(());
        }
        let mut failure = None;
        for driver in todo {
            match self.node_prepare(&driver, target).await {
                Ok(devices) => {
                    let mut st = lock(&self.state);
                    if let Some(ds) = st
                        .claims
                        .get_mut(target.uid)
                        .and_then(|c| c.drivers.get_mut(&driver))
                    {
                        ds.devices = Some(devices);
                    }
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        {
            let mut st = lock(&self.state);
            if let Some(c) = st.claims.get_mut(target.uid) {
                if c.complete() {
                    c.phase = ClaimPhase::Prepared;
                }
            }
        }
        // Keep partial successes durable too, so a restart unprepares them.
        let persisted = self.persist().await;
        match failure {
            Some(e) => Err(e),
            None => persisted,
        }
    }

    async fn node_prepare(&self, driver: &str, target: &ClaimTarget<'_>) -> Result<Vec<DraDevice>> {
        let (ns, name, uid) = (target.namespace, target.name, target.uid);
        let plugin = self.registry.get(driver).ok_or_else(|| {
            err(
                ErrorKind::Runtime,
                format!("DRA driver {driver:?} is not registered for ResourceClaim {ns}/{name}"),
            )
        })?;
        let mut resp = plugin
            .client
            .node_prepare_resources(vec![target.wire()])
            .await
            .map_err(|s| {
                err(
                    ErrorKind::Runtime,
                    format!(
                        "DRA driver {driver:?} NodePrepareResources failed for {ns}/{name}: {s}"
                    ),
                )
            })?;
        let result = resp.claims.remove(uid).ok_or_else(|| {
            err(
                ErrorKind::Runtime,
                format!("DRA driver {driver:?} omitted claim UID {uid} from NodePrepareResourcesResponse"),
            )
        })?;
        if let Some(unknown) = resp.claims.keys().next() {
            return Err(err(
                ErrorKind::Runtime,
                format!(
                    "DRA driver {driver:?} NodePrepareResources returned result for unknown claim UID {unknown}"
                ),
            ));
        }
        if !result.error.is_empty() {
            return Err(err(
                ErrorKind::Runtime,
                format!(
                    "DRA driver {driver:?} failed to prepare {ns}/{name}: {}",
                    result.error
                ),
            ));
        }
        Ok(result.devices)
    }

    /// Resolves the CDI devices, mounts, and env vars for `container` from the
    /// pod's prepared DRA claims.
    ///
    /// # Errors
    /// Missing prepared claim or invalid/missing CDI spec.
    pub async fn run_options(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> std::result::Result<DeviceRunOptions, String> {
        let cdi_ids = self.collect_container_cdi_ids(pod, container)?;
        if cdi_ids.is_empty() {
            return Ok(DeviceRunOptions::default());
        }
        let dirs = self.cdi_dirs.clone();
        let kubelet_root = self.kubelet_root.clone();
        tokio::task::spawn_blocking(move || {
            let mut opts = resolve_in_dirs(&dirs, &cdi_ids)?;
            if let Some(root) = kubelet_root.as_deref() {
                for m in &mut opts.mounts {
                    let mapped = crate::volumes_local::host_path_for(root, &m.host_path);
                    m.host_path = mapped.to_string_lossy().into_owned();
                }
            }
            Ok(opts)
        })
        .await
        .map_err(|e| format!("DRA CDI resolution task failed: {e}"))?
    }

    fn collect_container_cdi_ids(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> std::result::Result<Vec<String>, String> {
        let st = lock(&self.state);
        let mut cdi_ids = Vec::new();
        for (prepared, requests) in container_claims(&st, pod, container)? {
            collect_matching_cdi(prepared, &requests, &mut cdi_ids);
        }
        Ok(cdi_ids)
    }

    /// Releases `pod_uid`'s references to all prepared DRA claims and calls
    /// `NodeUnprepareResources` for any claim no longer referenced by any pod.
    ///
    /// # Errors
    /// A driver that is not registered, a failed or incomplete
    /// `NodeUnprepareResources` response, or a checkpoint failure. The state
    /// needed to retry is kept: call again until it succeeds.
    pub async fn unprepare_pod(&self, pod_uid: &str) -> Result<()> {
        let uids: Vec<String> = {
            let st = lock(&self.state);
            st.claims
                .values()
                .filter(|c| c.pods.contains(pod_uid))
                .map(|c| c.uid.clone())
                .collect()
        };
        let mut failures = Vec::new();
        for uid in uids {
            let claim_lock = self.claim_lock(&uid);
            let res = {
                let _serial = claim_lock.lock().await;
                self.unprepare_claim_locked(pod_uid, &uid).await
            };
            self.prune_claim_lock(&uid, &claim_lock);
            if let Err(e) = res {
                failures.push(e.to_string());
            }
        }
        let dropped = {
            let mut st = lock(&self.state);
            !st.references(pod_uid) && st.pod_claims.remove(pod_uid).is_some_and(|m| !m.is_empty())
        };
        if dropped {
            if let Err(e) = self.persist().await {
                failures.push(e.to_string());
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(err(ErrorKind::Runtime, failures.join("; ")))
        }
    }

    /// Drops `pod_uid`'s reference to claim `uid`, unpreparing it when it was
    /// the last one; the caller holds the claim lock.
    async fn unprepare_claim_locked(&self, pod_uid: &str, uid: &str) -> Result<()> {
        let last = {
            let mut st = lock(&self.state);
            match st.claims.get_mut(uid) {
                Some(c) if c.pods.contains(pod_uid) && c.pods.len() > 1 => {
                    c.pods.remove(pod_uid);
                    None
                }
                Some(c) if c.pods.contains(pod_uid) => {
                    c.phase = ClaimPhase::Unpreparing;
                    let todo: Vec<String> = c
                        .drivers
                        .iter()
                        .filter(|(_, d)| !d.skip_unprepare)
                        .map(|(d, _)| d.clone())
                        .collect();
                    Some((c.namespace.clone(), c.name.clone(), todo))
                }
                // Not referenced by this pod: nothing to release.
                _ => return Ok(()),
            }
        };
        // Other pods still use the claim: only the reference goes.
        let Some((namespace, name, todo)) = last else {
            return self.persist().await;
        };
        let target = ClaimTarget {
            namespace: &namespace,
            name: &name,
            uid,
        };
        for driver in todo {
            if let Err(e) = self.node_unprepare(&driver, &target).await {
                // Keep the claim (and the drivers still to clean up) for the retry.
                let _persisted = self.persist().await;
                return Err(e);
            }
            let mut st = lock(&self.state);
            if let Some(c) = st.claims.get_mut(uid) {
                c.drivers.remove(&driver);
            }
        }
        lock(&self.state).claims.remove(uid);
        self.persist().await
    }

    async fn node_unprepare(&self, driver: &str, target: &ClaimTarget<'_>) -> Result<()> {
        let (ns, name, uid) = (target.namespace, target.name, target.uid);
        let plugin = self.registry.get(driver).ok_or_else(|| {
            err(
                ErrorKind::Runtime,
                format!("DRA driver {driver:?} is not registered: cannot unprepare ResourceClaim {ns}/{name}"),
            )
        })?;
        let mut resp = plugin
            .client
            .node_unprepare_resources(vec![target.wire()])
            .await
            .map_err(|s| {
                err(
                    ErrorKind::Runtime,
                    format!(
                        "DRA driver {driver:?} NodeUnprepareResources failed for {ns}/{name}: {s}"
                    ),
                )
            })?;
        let result = resp.claims.remove(uid).ok_or_else(|| {
            err(
                ErrorKind::Runtime,
                format!("DRA driver {driver:?} omitted claim UID {uid} from NodeUnprepareResourcesResponse"),
            )
        })?;
        if !result.error.is_empty() {
            return Err(err(
                ErrorKind::Runtime,
                format!(
                    "DRA driver {driver:?} failed to unprepare {ns}/{name}: {}",
                    result.error
                ),
            ));
        }
        Ok(())
    }

    fn claim_lock(&self, uid: &str) -> Arc<AsyncMutex<()>> {
        Arc::clone(
            lock(&self.claim_locks)
                .entry(uid.to_owned())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    /// Forgets claim `uid`'s lock once nobody else holds or waits on it.
    fn prune_claim_lock(&self, uid: &str, held: &Arc<AsyncMutex<()>>) {
        let mut locks = lock(&self.claim_locks);
        // The map's copy plus `held`: nobody else is queued on it.
        if Arc::strong_count(held) == 2 {
            locks.remove(uid);
        }
    }

    async fn persist(&self) -> Result<()> {
        let stored = {
            let _ordered = self.persist_lock.lock().await;
            let body = checkpoint::encode(&lock(&self.state));
            self.store
                .store_synced_async(DRA_CHECKPOINT_FILE, body.into_bytes())
                .await
        };
        stored.map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("checkpoint DRA claim state: {e}"),
            )
        })
    }

    /// Spawns a background task that keeps this node's `ResourceSlice`s in
    /// step with the [`DraPluginRegistry`] (M1): at startup it deletes the
    /// slices of every driver that is not registered, after a deregistration
    /// it deletes the driver's slices once `wipe_delay` passed without a
    /// re-registration, failed deletions are retried with bounded exponential
    /// backoff, and a lagged event stream is resynchronized from the registry.
    #[must_use]
    pub fn spawn_resource_slice_cleaner<C: RkClient + 'static>(
        &self,
        client: Arc<C>,
        ctx: RequestContext,
        node_name: String,
        wipe_delay: Duration,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let cleaner =
            slices::SliceCleaner::new(self.registry.clone(), client, ctx, node_name, wipe_delay);
        tokio::spawn(cleaner.run(shutdown))
    }
}

/// The claim an RPC addresses.
struct ClaimTarget<'a> {
    namespace: &'a str,
    name: &'a str,
    uid: &'a str,
}

impl ClaimTarget<'_> {
    fn wire(&self) -> DraClaim {
        DraClaim {
            namespace: self.namespace.to_owned(),
            uid: self.uid.to_owned(),
            name: self.name.to_owned(),
        }
    }
}

/// The prepared claims `container` consumes, each with the request names it
/// selects (an empty name selects every request). Shared by CDI injection and
/// `PodResourcesLister` reporting (M4), covering explicit container claims and
/// the KEP-5004 extended-resource claim mapped to this container.
fn container_claims<'s>(
    st: &'s DraState,
    pod: &v1::Pod,
    container: &v1::Container,
) -> std::result::Result<Vec<(&'s PreparedClaim, Vec<String>)>, String> {
    let ext_status = pod.status.extended_resource_claim_status.as_deref();
    let ext_requests: Vec<String> = ext_status
        .filter(|s| !s.resource_claim_name.is_empty())
        .and_then(|s| s.request_mappings.as_deref())
        .map(|mappings| {
            mappings
                .iter()
                .filter(|m| m.container_name == container.name)
                .map(|m| m.request_name.clone())
                .collect()
        })
        .unwrap_or_default();
    let container_claims = container.resources.claims.as_deref().unwrap_or(&[]);
    if container_claims.is_empty() && ext_requests.is_empty() {
        return Ok(Vec::new());
    }
    let pod_uid = pod.metadata.uid.as_str();
    let Some(pod_map) = st.pod_claims.get(pod_uid) else {
        return Err(format!(
            "DRA claims for pod {}/{} ({pod_uid}) are not prepared",
            pod.metadata.namespace, pod.metadata.name
        ));
    };
    let prepared_for = |slot: &str, uid: &String| {
        st.claims
            .get(uid)
            .ok_or_else(|| format!("DRA claim {slot:?} ({uid}) missing prepared state"))
    };
    let mut out = Vec::new();
    for claim_ref in container_claims {
        let Some(claim_uid) = pod_map.get(&claim_ref.name) else {
            if pod_claim_waived(pod, &claim_ref.name) {
                // Upstream `GetResources`: no claim was generated for this
                // slot on purpose, so the container gets no devices from it.
                continue;
            }
            return Err(format!(
                "DRA claim {:?} referenced by container {:?} is not prepared",
                claim_ref.name, container.name
            ));
        };
        out.push((
            prepared_for(&claim_ref.name, claim_uid)?,
            vec![claim_ref.request.clone()],
        ));
    }
    if !ext_requests.is_empty() {
        let Some(ext_uid) = pod_map.get(EXTENDED_CLAIM_KEY) else {
            return Err(format!(
                "extended resource DRA claim for container {:?} is not prepared",
                container.name
            ));
        };
        out.push((prepared_for(EXTENDED_CLAIM_KEY, ext_uid)?, ext_requests));
    }
    Ok(out)
}

/// A device serves `requests` when either side names no request or they share one.
fn device_matches(dev: &DraDevice, requests: &[String]) -> bool {
    requests.iter().any(String::is_empty)
        || dev.request_names.is_empty()
        || dev.request_names.iter().any(|r| requests.contains(r))
}

fn collect_matching_cdi(prepared: &PreparedClaim, requests: &[String], out: &mut Vec<String>) {
    for (_, dev) in prepared.devices() {
        if device_matches(dev, requests) {
            for id in &dev.cdi_device_ids {
                if !out.contains(id) {
                    out.push(id.clone());
                }
            }
        }
    }
}

/// Per-driver node-operation obligations of an allocated claim: upstream
/// `computeDriverStates` (`pkg/kubelet/cm/dra/claiminfo.go`, M8). A driver
/// skips an operation only when every one of its results skips it (or `*`).
fn driver_states(
    claim: &ResourceClaim,
    ns: &str,
    name: &str,
) -> Result<BTreeMap<String, DriverState>> {
    let Some(alloc) = claim.status.allocation.as_deref() else {
        return Err(err(
            ErrorKind::Config,
            format!("ResourceClaim {ns}/{name} is not allocated yet"),
        ));
    };
    // driver -> (results, all-skips, prepare-skips, unprepare-skips)
    let mut counts: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    for r in &alloc.devices.results {
        if r.driver.is_empty() {
            continue;
        }
        let [total, all, prep, unprep] = counts.entry(r.driver.as_str()).or_default();
        *total += 1;
        let ops = &r.skip_node_operations;
        if ops.iter().any(|o| o == SKIP_NODE_ALL) {
            *all += 1;
            continue;
        }
        *prep += usize::from(ops.iter().any(|o| o == SKIP_NODE_PREPARE));
        *unprep += usize::from(ops.iter().any(|o| o == SKIP_NODE_UNPREPARE));
    }
    Ok(counts
        .into_iter()
        .map(|(driver, [total, all, prep, unprep])| {
            let st = DriverState {
                skip_prepare: all == total || prep + all == total,
                skip_unprepare: all == total || unprep + all == total,
                devices: None,
            };
            (driver.to_owned(), st)
        })
        .collect())
}

/// Upstream `resourceclaim.Name` returning a nil name: `pod_claim_name` is a
/// template-backed slot whose `status.resourceClaimStatuses` entry records no
/// `resourceClaimName`, i.e. the claim is not needed and the pod runs without it.
fn pod_claim_waived(pod: &v1::Pod, pod_claim_name: &str) -> bool {
    pod.spec.resource_claims.iter().any(|c| {
        c.name == pod_claim_name
            && c.resource_claim_name.as_deref().is_none_or(str::is_empty)
            && c.resource_claim_template_name
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            && pod
                .status
                .resource_claim_statuses
                .iter()
                .any(|s| s.name == pod_claim_name && s.resource_claim_name.is_none())
    })
}

/// Pairs each `pod.spec.resourceClaims` slot with the `ResourceClaim` it uses.
/// A template-backed slot without a status entry is not created yet (error);
/// one whose entry records no name is waived and skipped (upstream
/// `resourceclaim.Name` → nil, e2e "runs a pod without a generated resource claim").
fn resolve_pod_claim_names(pod: &v1::Pod) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for c in &pod.spec.resource_claims {
        if let Some(name) = c.resource_claim_name.as_deref().filter(|s| !s.is_empty()) {
            out.push((c.name.clone(), name.to_owned()));
        } else if c
            .resource_claim_template_name
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        {
            let status = pod
                .status
                .resource_claim_statuses
                .iter()
                .find(|s| s.name == c.name);
            if status.is_some_and(|s| s.resource_claim_name.is_none()) {
                continue;
            }
            let resolved = status
                .and_then(|s| s.resource_claim_name.as_deref())
                .filter(|s| !s.is_empty());
            match resolved {
                Some(name) => out.push((c.name.clone(), name.to_owned())),
                None => {
                    return Err(err(
                        ErrorKind::Config,
                        format!(
                            "pod {}/{}: ResourceClaim for template {:?} not created yet",
                            pod.metadata.namespace, pod.metadata.name, c.name
                        ),
                    ));
                }
            }
        }
    }
    if let Some(ext) = pod.status.extended_resource_claim_status.as_deref() {
        if !ext.resource_claim_name.is_empty() {
            out.push((
                EXTENDED_CLAIM_KEY.to_owned(),
                ext.resource_claim_name.clone(),
            ));
        }
    }
    Ok(out)
}

/// Merges two [`DeviceRunOptions`] (device plugins + DRA CDI), preserving
/// device/mount deduplication and env ordering.
///
/// # Errors
/// Conflicting container device paths across device plugins and DRA.
pub fn merge_run_options(
    mut base: DeviceRunOptions,
    extra: DeviceRunOptions,
) -> std::result::Result<DeviceRunOptions, String> {
    for d in extra.devices {
        match base
            .devices
            .iter()
            .find(|x| x.container_path == d.container_path)
        {
            Some(existing) if *existing == d => {}
            Some(existing) => {
                return Err(format!(
                    "device {} mapped from both {} and {}",
                    d.container_path, existing.host_path, d.host_path
                ));
            }
            None => base.devices.push(d),
        }
    }
    for m in extra.mounts {
        if !base
            .mounts
            .iter()
            .any(|x| x.container_path == m.container_path && x.host_path == m.host_path)
        {
            base.mounts.push(m);
        }
    }
    for (k, v) in extra.envs {
        match base.envs.iter_mut().find(|(ek, _)| *ek == k) {
            Some(slot) => slot.1 = v,
            None => base.envs.push((k, v)),
        }
    }
    base.warnings.extend(extra.warnings);
    Ok(base)
}
