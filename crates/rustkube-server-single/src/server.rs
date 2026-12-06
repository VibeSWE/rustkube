//! [`SingleNodeServer`] and [`ServerHandle`]: orchestrates storage
//! (`rk-raft-store`), PKI, HTTPS API + metrics, `ApiPipeline` with full authn,
//! RBAC + node-scoped authz, built-in admission, and complete request-outcome
//! audit, cluster bootstrap, in-process controllers, `rk-scheduler`, and
//! `rk-kubelet` over `AuditingLoopback`.

use core::marker::PhantomData;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rk_admission::AdmissionChain;
use rk_apiserver::{ApiPipeline, ChainAuthenticator, LoopbackClient, PipelineConfig};
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_cni::{CniRuntime, CniRuntimeConfig};
use rk_controller_manager::{ControllerManager, ControllerManagerConfig, ManagerHandle};
use rk_informer::{ShutdownController, ShutdownSignal};
use rk_kubelet::adapters::{CniNetwork, OciImageService};
use rk_kubelet::api::NodeObj;
use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::runtime::DEFAULT_RUN_DIR;
use rk_kubelet::volumes::HostVolumeManager;
use rk_kubelet::{Deps, Kubelet, KubeletConfig, KubeletEnv};
use rk_raft_store::ha::HaRaftStore;
use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
use rk_scheduler::{Scheduler, SchedulerOptions};
use rk_store_api::KvStore;
use rk_wal::{Geometry, LinuxStoreConfig, MemStore, ProbeConfig, SyncChoice, SyncMode};
use rustkube_kubelet_rt::{RtPodRuntime, RtRuntimeConfig};
use rustkube_oci::RegistryConfig;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::addons::Addons;
use crate::audit::{AuditSink, AuditingAuthorizer, AuditingLoopback};
use crate::authz::{
    AuthorizerSet, BootstrapPhaseGate, BootstrapPlan, CORE_CONTROLLERS,
    KubernetesServiceEndpointsAuthorizer, KubernetesSliceReconcilerAuthorizer,
    MARKER_UPGRADE_PENDING, StartupRbac, build_authorizer_with, controller_manager_identity,
    load_rbac_for_startup, load_rbac_snapshot_from_store, node_controller_identity,
    write_bootstrap_marker,
};
use crate::bootstrap::{
    BootstrapOutcome, bootstrap_cluster_with_outcome, run_kubernetes_endpoint_slice_reconciler,
};
use crate::config::{RuntimeMode, ServerConfig, StorageMode, WalSync};
use crate::controllers::{
    RbacSnapshotPublisher, RbacSnapshotSource, node_has_not_ready_taint, node_is_ready,
    run_default_sa_controller, run_node_controller_with_join, run_rbac_syncer_with_source,
};
use crate::error::{
    ServerError, err_cancelled, err_config, err_kubelet, err_scheduler, err_server, err_storage,
};
use crate::ha_server::{HaBringupArgs, admit_encryption_marker, build_ha_electors, run_ha_bringup};
use crate::ha_voter::open_ha_replica_store;
use crate::https::{HttpsHandle, bind_tcp_listener, serve_https};
use crate::node_graph::run_node_graph_feeder;
use crate::pki::{ClusterPki, acquire_init_lock_cancellable, ensure_private_dir};
use crate::store::{ControlPlaneStore, ServerStore, build_encryption_config};
use rk_controller_manager::csr::run_csr_controller;
use rk_controller_manager::endpointslice::{
    endpointslice_controller_identity, run_endpointslice_controller,
};

/// In-process `RkClient` Loopback transport type used by single-node
/// components (`bootstrap`, controllers, `rk-scheduler`, `rk-kubelet`),
/// wrapped with complete request-outcome auditing and real latency metrics.
pub type SingleNodeLoopback = AuditingLoopback<RaftStore>;

/// In-process `RkClient` Loopback transport type for [`ControlPlaneServer`]
/// (single-node or HA Raft, plain or KMS-encrypted).
pub type ControlPlaneLoopback = AuditingLoopback<ServerStore>;

/// Production kubelet environment (`rustkube-rt` + `rustkube-oci` + `HostVolumeManager` + `rk-cni`).
#[derive(Debug)]
pub struct RtKubeletEnv;

impl KubeletEnv for RtKubeletEnv {
    type Client = SingleNodeLoopback;
    type Runtime = RtPodRuntime;
    type Images = OciImageService;
    type Volumes = HostVolumeManager;
    type Network = CniNetwork;
}

/// Hermetic in-memory kubelet environment (`FakeRuntime` + `FakeImages` + `FakeVolumes` + `FakeNetwork`).
#[derive(Debug)]
pub struct FakeKubeletEnv;

impl KubeletEnv for FakeKubeletEnv {
    type Client = SingleNodeLoopback;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

struct RtKubeletEnvFor<S>(PhantomData<fn() -> S>);

impl<S: KvStore + 'static> KubeletEnv for RtKubeletEnvFor<S>
where
    S::Watch: 'static,
{
    type Client = AuditingLoopback<S>;
    type Runtime = RtPodRuntime;
    type Images = OciImageService;
    type Volumes = HostVolumeManager;
    type Network = CniNetwork;
}

struct FakeKubeletEnvFor<S>(PhantomData<fn() -> S>);

impl<S: KvStore + 'static> KubeletEnv for FakeKubeletEnvFor<S>
where
    S::Watch: 'static,
{
    type Client = AuditingLoopback<S>;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

/// Optional handles to the in-memory fake kubelet backends (populated when
/// `RuntimeMode::Fake` is used, allowing tests to inspect runtime/network state).
#[derive(Clone, Debug)]
pub struct FakeKubeletHandles {
    /// Fake container runtime.
    pub runtime: Arc<FakeRuntime>,
    /// Fake image service.
    pub images: Arc<FakeImages>,
    /// Fake volume manager.
    pub volumes: Arc<FakeVolumes>,
    /// Fake pod network.
    pub network: Arc<FakeNetwork>,
}

enum KubeletInstance<S: KvStore + 'static>
where
    S::Watch: 'static,
{
    Rt(Kubelet<RtKubeletEnvFor<S>>),
    Fake(Kubelet<FakeKubeletEnvFor<S>>, FakeKubeletHandles),
}

impl<S: KvStore + 'static> KubeletInstance<S>
where
    S::Watch: 'static,
{
    async fn start(&self) -> Result<(), ServerError> {
        match self {
            Self::Rt(k) => Box::pin(k.start())
                .await
                .map_err(|e| err_kubelet(format!("start rt kubelet: {e}"))),
            Self::Fake(k, _) => Box::pin(k.start())
                .await
                .map_err(|e| err_kubelet(format!("start fake kubelet: {e}"))),
        }
    }

    async fn shutdown(&self) {
        match self {
            Self::Rt(k) => k.shutdown().await,
            Self::Fake(k, _) => k.shutdown().await,
        }
    }

    /// [`Self::shutdown`], then — when this process owns the node runtime
    /// (`--spawn-runtime`, about to stop it) — tears every pod's runtime
    /// state down through the still-running runtime and CNI plugins
    /// ([`Kubelet::teardown_all_pods_for_shutdown`]; Pod objects are kept).
    async fn stop(&self, owns_runtime: bool) -> Result<(), ServerError> {
        self.shutdown().await;
        if !owns_runtime {
            return Ok(());
        }
        let res = match self {
            Self::Rt(k) => k.teardown_all_pods_for_shutdown().await,
            Self::Fake(k, _) => k.teardown_all_pods_for_shutdown().await,
        };
        res.map(|_n| ())
            .map_err(|e| err_kubelet(format!("tear down pods of the owned runtime: {e}")))
    }

    fn fake_handles(&self) -> Option<&FakeKubeletHandles> {
        match self {
            Self::Rt(_) => None,
            Self::Fake(_, h) => Some(h),
        }
    }

    /// Returns `true` only when THIS kubelet process currently observes healthy
    /// runtime & network AND has committed at least one fresh `nodes/status`
    /// update reporting Ready=True (preventing stale persisted `Ready=True` from
    /// an earlier run from falsely satisfying readiness).
    fn is_healthy_and_published(&self) -> bool {
        match self {
            Self::Rt(k) => {
                let h = k.health().snapshot();
                h.runtime_ready
                    && h.network_ready
                    && k.stats().node_status_updates > 0
                    && k.last_published_ready()
            }
            Self::Fake(k, _) => {
                let h = k.health().snapshot();
                h.runtime_ready
                    && h.network_ready
                    && k.stats().node_status_updates > 0
                    && k.last_published_ready()
            }
        }
    }
}

/// Builds the production [`HostVolumeManager`] for [`RuntimeMode::Rt`] with
/// memory-backed (`tmpfs`) Secret / token / `emptyDir.medium: Memory` volumes
/// enabled (`memory_backed = true`) and, with [`ServerConfig::local_csi`]
/// (inside a Tokio runtime), PVC-bound CSI volumes published through the
/// built-in `local.csi.rustkube.io` driver ([`crate::csi`]).
#[must_use]
pub fn build_rt_volume_manager(config: &ServerConfig) -> HostVolumeManager {
    let kcfg = build_kubelet_config(config);
    let volumes = HostVolumeManager::new(&kcfg.root_dir, true);
    if !config.local_csi {
        return volumes;
    }
    let (host, _) = crate::csi::node_csi_host(&config.data_dir, &kcfg.root_dir, &config.node_name);
    volumes.with_csi(host)
}

/// Single-node RustKube server entry point (plain [`RaftStore`]).
#[derive(Debug)]
pub struct SingleNodeServer;

/// Unified RustKube control-plane server entry point supporting single-node
/// (`--single-node`), control-plane-only (`--disable-agent`), `rk-crypto-kms`
/// Secrets encryption at rest (`--kms-*`), and 3-voter HA consensus over
/// `HaRaftStore` (`--ha-cluster` / `--node-id` + `--initial-cluster`).
#[derive(Debug)]
pub struct ControlPlaneServer;

/// Running server handle with coordinated graceful shutdown.
pub struct ServerHandle<S: ControlPlaneStore = RaftStore>
where
    S::Watch: 'static,
{
    data_dir: PathBuf,
    kubeconfig_path: PathBuf,
    server_url: String,
    node_name: String,
    disable_agent: bool,
    raft_addr: Option<SocketAddr>,
    boot_duration: Duration,
    pki: ClusterPki,
    store: S,
    pipeline: Arc<ApiPipeline<S>>,
    loopback: AuditingLoopback<S>,
    audit: Arc<AuditSink>,
    rbac_syncer_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    bootstrap_gate: BootstrapPhaseGate,
    controllers_leading: Arc<AtomicBool>,
    scheduler_leading: Arc<AtomicBool>,
    api_https: HttpsHandle,
    metrics_https: Option<HttpsHandle>,
    kubelet: Option<Arc<KubeletInstance<S>>>,
    /// `--spawn-runtime`: the node runtime is stopped right after this
    /// server, so shutdown tears every pod's sandbox down first.
    owns_runtime: bool,
    bg_shutdown: ShutdownController,
    bg_tasks: Vec<JoinHandle<()>>,
    /// In-process add-ons (`rk-controller-manager`, `rk-proxy`).
    addons: Addons,
    /// Degraded-boot background bringup (cancel + task returning its spawned
    /// tasks and the add-ons it started).
    bringup: Option<(ShutdownController, JoinHandle<BringupOutput>)>,
}

/// What a degraded-boot bringup hands back to [`ServerHandle::shutdown`].
type BringupOutput = (Vec<JoinHandle<()>>, Addons);

impl<S: ControlPlaneStore> core::fmt::Debug for ServerHandle<S>
where
    S::Watch: 'static,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerHandle")
            .field("local_addr", &self.api_https.local_addr())
            .field(
                "metrics_addr",
                &self.metrics_https.as_ref().map(HttpsHandle::local_addr),
            )
            .field("raft_addr", &self.raft_addr)
            .field("server_url", &self.server_url)
            .field("node_name", &self.node_name)
            .field("disable_agent", &self.disable_agent)
            .field("boot_duration", &self.boot_duration)
            .finish_non_exhaustive()
    }
}

impl SingleNodeServer {
    /// Boots the complete single-node RustKube server (PKI, storage, persisted
    /// RBAC, bootstrap, HTTPS apiserver with CRDs, RBAC/node/SA controllers,
    /// scheduler, and optional kubelet) and returns once ready.
    ///
    /// # Errors
    /// [`ServerError`] on invalid config, PKI, storage, bootstrap, timeout, or
    /// component startup failure.
    pub async fn start(config: ServerConfig) -> Result<ServerHandle<RaftStore>, ServerError> {
        let ctl = ShutdownController::new();
        Box::pin(Self::start_with_shutdown(config, ctl.signal())).await
    }

    /// Same as [`Self::start`], threading an external [`ShutdownSignal`] into
    /// every startup wait so early `SIGINT`/`SIGTERM` drains partially started
    /// components and closes `RaftStore` cleanly.
    ///
    /// # Errors
    /// [`ServerError`] on failure or [`crate::ErrorKind::Cancelled`] if
    /// `shutdown` fires before startup completes.
    pub async fn start_with_shutdown(
        config: ServerConfig,
        shutdown: ShutdownSignal,
    ) -> Result<ServerHandle<RaftStore>, ServerError> {
        Box::pin(Self::start_inner(config, shutdown, RaftStore::clone)).await
    }

    /// Same as [`Self::start_with_shutdown`], allowing callers/tests to inject a
    /// custom [`RbacSnapshotSource`] into the live server's RBAC snapshot syncer
    /// (e.g., for deterministic barrier-controlled `/readyz` `503 -> 200` testing).
    ///
    /// # Errors
    /// [`ServerError`] on failure or [`crate::ErrorKind::Cancelled`] if
    /// `shutdown` fires before startup completes.
    pub async fn start_with_rbac_source<R, F>(
        config: ServerConfig,
        shutdown: ShutdownSignal,
        make_rbac_source: F,
    ) -> Result<ServerHandle<RaftStore>, ServerError>
    where
        R: RbacSnapshotSource,
        F: FnOnce(&RaftStore) -> R,
    {
        Box::pin(Self::start_inner(config, shutdown, make_rbac_source)).await
    }

    async fn start_inner<R, F>(
        config: ServerConfig,
        mut shutdown: ShutdownSignal,
        make_rbac_source: F,
    ) -> Result<ServerHandle<RaftStore>, ServerError>
    where
        R: RbacSnapshotSource,
        F: FnOnce(&RaftStore) -> R,
    {
        if config.ha.is_some() || config.kms.is_some() {
            return Err(err_config(
                "SingleNodeServer::start only supports unencrypted single-node RaftStore; use ControlPlaneServer::start for HA or KMS",
            ));
        }
        let boot_started = Instant::now();
        if shutdown.is_triggered() {
            return Err(err_cancelled("startup cancelled before initialization"));
        }
        config.validate()?;
        let (pki, store) = prepare_pki_and_storage(&config, &mut shutdown).await?;
        Box::pin(start_single_node_with_store(
            config,
            pki,
            store,
            boot_started,
            shutdown,
            make_rbac_source,
        ))
        .await
    }
}

impl ControlPlaneServer {
    /// Starts the control-plane server in single-node or 3-voter HA mode (with
    /// optional `--disable-agent` and `rk-crypto-kms` Secrets encryption).
    ///
    /// # Errors
    /// [`ServerError`] on invalid config, PKI, KMS self-test, storage, bind, or
    /// startup failure.
    pub async fn start(config: ServerConfig) -> Result<ServerHandle<ServerStore>, ServerError> {
        let ctl = ShutdownController::new();
        Box::pin(Self::start_with_shutdown(config, ctl.signal())).await
    }

    /// Same as [`Self::start`], threading an external [`ShutdownSignal`] into
    /// startup.
    ///
    /// # Errors
    /// [`ServerError`] on failure or [`crate::ErrorKind::Cancelled`] if
    /// `shutdown` fires before startup completes.
    pub async fn start_with_shutdown(
        config: ServerConfig,
        mut shutdown: ShutdownSignal,
    ) -> Result<ServerHandle<ServerStore>, ServerError> {
        let boot_started = Instant::now();
        if shutdown.is_triggered() {
            return Err(err_cancelled("startup cancelled before initialization"));
        }
        config.validate()?;
        if let Some(ha_cfg) = config.ha.clone() {
            return Box::pin(start_ha_control_plane(
                config,
                ha_cfg,
                boot_started,
                shutdown,
            ))
            .await;
        }
        let (pki, store) = prepare_pki_and_server_store(&config, &mut shutdown).await?;
        Box::pin(start_single_node_with_store(
            config,
            pki,
            store,
            boot_started,
            shutdown,
            ServerStore::clone,
        ))
        .await
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn start_single_node_with_store<St, R, F>(
    config: ServerConfig,
    pki: ClusterPki,
    store: St,
    boot_started: Instant,
    mut shutdown: ShutdownSignal,
    make_rbac_source: F,
) -> Result<ServerHandle<St>, ServerError>
where
    St: ControlPlaneStore,
    St::Watch: 'static,
    R: RbacSnapshotSource,
    F: FnOnce(&St) -> R,
{
    let owns_runtime = config.managed_runtime.is_some();
    let disable_agent = config.disable_agent;

    // 3. Build empty SnapshotStore + authorizer chains + audit sink + not-yet-ready pipelines.
    //    The live RBAC authorizer FAILS CLOSED (non-superusers denied) whenever
    //    `rbac_syncer_healthy` is `false`; it is raised only once an authoritative
    //    single-revision snapshot has been published (after bootstrap) and dropped
    //    by the live syncer on any decode/refresh fault. It ALSO fails closed
    //    while `bootstrap_reconciled` is `false` (a degraded boot whose deferred
    //    bootstrap has not yet reconciled + published server-managed RBAC).
    let rbac_syncer_healthy = Arc::new(AtomicBool::new(false));
    let bootstrap_reconciled = Arc::new(AtomicBool::new(false));
    let agent_join = config.agent_join.is_some();
    let AuthorizerSet {
        snapshot_store,
        bootstrap_gate,
        external: rbac_authz,
        internal_bootstrap: bootstrap_authz,
        node_graph,
    } = match build_authorizer_with(
        store.clone(),
        config.node_name.clone(),
        Arc::clone(&rbac_syncer_healthy),
        Arc::clone(&bootstrap_reconciled),
        agent_join,
    ) {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let audit = match AuditSink::new(config.audit_capacity, config.audit_log_path.as_deref()) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let audited_authz = AuditingAuthorizer::new(rbac_authz.clone(), Arc::clone(&audit));
    let metrics_authz: Arc<dyn rk_apiserver::Authorizer> =
        Arc::new(AuditingAuthorizer::new(rbac_authz, Arc::clone(&audit)));

    // EXTERNAL pipeline: HTTPS listeners (requests + impersonation checks)
    // and every long-running in-process component. Its authorizer chain
    // NEVER contains the startup-only bootstrap authorizer.
    let sa_issuer = match pki.service_account_token_authenticator() {
        Ok(i) => i,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let pipeline = Arc::new(
        new_pipeline(&store, audited_authz)
            .with_auth_apis()
            .with_crds()
            .with_token_issuer(Arc::clone(&sa_issuer)),
    );
    // Keep `/readyz` returning 503 throughout startup until bootstrap, RBAC,
    // kubelet health, and Node Ready=True all succeed.
    pipeline.mark_not_ready();
    let loopback = AuditingLoopback::new(
        LoopbackClient::new(Arc::clone(&pipeline)),
        Arc::clone(&audit),
    );
    // INTERNAL bootstrap pipeline over the SAME store (cross-pipeline write
    // safety comes from conditional `batch_txn`s): the ONLY holder of the
    // bootstrap authorizer, reachable solely through this in-process
    // `Loopback` (never handed to an HTTPS listener or exposed on the handle).
    let bootstrap_pipeline = Arc::new(new_pipeline(
        &store,
        AuditingAuthorizer::new(bootstrap_authz, Arc::clone(&audit)),
    ));
    bootstrap_pipeline.mark_not_ready();
    let bootstrap_loopback =
        AuditingLoopback::new(LoopbackClient::new(bootstrap_pipeline), Arc::clone(&audit));

    // 4. Load persisted RBAC + private bootstrap marker (-> `BootstrapPlan`) from
    //    storage at ONE consistent revision BEFORE any HTTPS accept. An
    //    undecodable RBAC entry does NOT abort startup: the server boots
    //    DEGRADED (empty snapshot, RBAC fail-closed, `/readyz` 503) so a
    //    `system:masters` admin can repair it over HTTPS.
    let (bootstrap_plan, boot_degraded) = match load_rbac_for_startup(&store).await {
        Ok(StartupRbac::Loaded(persisted_rbac, plan)) => {
            snapshot_store.store(persisted_rbac.compile());
            (plan, false)
        }
        Ok(StartupRbac::Corrupt { plan, .. }) => (plan, true),
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    // 4b. Durably pin an `UpgradePreMarker` plan BEFORE any HTTPS accept:
    //     otherwise a restart after the admin deleted the LAST (corrupt)
    //     RBAC entry but before `"v2-complete"` commits would see an empty
    //     RBAC store with no marker and re-plan `Full` (recreating every
    //     admin-deleted default role/binding).
    if bootstrap_plan == BootstrapPlan::UpgradePreMarker {
        if let Err(e) = write_bootstrap_marker(&store, MARKER_UPGRADE_PENDING).await {
            shutdown_store(store).await;
            return Err(e);
        }
    }

    // 5. Reserve TCP listener sockets to discover ephemeral ports WITHOUT accepting yet.
    let (api_listener, actual_addr) = match bind_tcp_listener(config.bind_addr).await {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let metrics_listener = match config.metrics_bind_addr {
        Some(maddr) => match bind_tcp_listener(maddr).await {
            Ok(v) => Some(v),
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        },
        None => None,
    };

    // 6. Run idempotent cluster bootstrap over the INTERNAL bootstrap Loopback
    //    as least-privilege `system:rk-bootstrap` -- SKIPPED when booting
    //    degraded: bootstrap reads RBAC objects (e.g.
    //    `ClusterRoleBinding/system:node`) that may be the corrupt entry, so
    //    it is deferred into `degraded_bringup` (after the admin repair) and
    //    HTTPS binds immediately.
    let bootstrap_res = if boot_degraded {
        Ok(BootstrapOutcome::default())
    } else {
        // Lowered again when `_active` drops at the end of this block (also
        // on cancellation or unwind), i.e. BEFORE external HTTPS opens.
        let _active = bootstrap_gate.activate();
        tokio::select! {
            () = shutdown.cancelled() => Err(err_cancelled("startup cancelled during bootstrap")),
            res = Box::pin(bootstrap_cluster_with_outcome(
                &bootstrap_loopback,
                &store,
                &config,
                actual_addr.port(),
                bootstrap_plan,
            )) => res,
        }
    };
    debug_assert!(!bootstrap_gate.is_active());
    let bootstrap_outcome = match bootstrap_res {
        Ok(outcome) => outcome,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };

    // Refresh SnapshotStore atomically from storage at ONE single consistent revision
    // so persisted RBAC (including restrictions and deletions) is 100% authoritative.
    // A corrupt entry keeps `degraded_rbac` (empty snapshot, fail closed).
    let degraded_rbac = if boot_degraded {
        true
    } else {
        match load_rbac_for_startup(&store).await {
            Ok(StartupRbac::Loaded(authoritative_rbac, _)) => {
                snapshot_store.store(authoritative_rbac.compile());
                false
            }
            Ok(StartupRbac::Corrupt { .. }) => {
                snapshot_store.store(rk_authz::RbacObjectCache::new().compile());
                true
            }
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        }
    };
    // The snapshot just published is authoritative at a single consistent
    // revision: RBAC may now be evaluated (the live syncer drops this flag
    // again on any refresh/decode fault, failing closed). On a healthy boot
    // the pre-HTTPS bootstrap already reconciled server-managed RBAC into
    // that snapshot; a degraded boot keeps `bootstrap_reconciled == false`
    // until `degraded_bringup` reconciled AND published post-bootstrap RBAC.
    rbac_syncer_healthy.store(!degraded_rbac, Ordering::Release);
    bootstrap_reconciled.store(!degraded_rbac, Ordering::Release);
    let rbac_authoritative = Arc::new(AtomicBool::new(true));

    // 7. Write admin.kubeconfig (0600, validated) and ONLY NOW start accepting external HTTPS.
    let server_url = format!("https://{}:{}", config.advertise_host(), actual_addr.port());
    let kubeconfig_path = config.kubeconfig_path();
    if let Err(e) = pki.write_admin_kubeconfig(&kubeconfig_path, &server_url) {
        shutdown_store(store).await;
        return Err(e);
    }

    let bootstrap_tokens = match parse_bootstrap_tokens(&config) {
        Ok(t) => t,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let csr_ca = match config
        .agent_join
        .as_ref()
        .map(|_| pki.signing_ca())
        .transpose()
    {
        Ok(ca) => ca,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let authn_chain = match pki
        .authenticator_chain_with_tokens(sa_issuer, bootstrap_tokens)
        .map(|chain| chain.with_allow_anonymous(config.anonymous_auth))
    {
        Ok(c) => c,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let bound_source: Arc<dyn rk_apiserver::BoundObjectSource> =
        Arc::clone(&pipeline) as Arc<dyn rk_apiserver::BoundObjectSource>;
    let chain_authn = Arc::new(ChainAuthenticator::new(authn_chain, bound_source));
    pipeline.set_token_authenticator(chain_authn.authenticator_chain());
    let authn: Arc<dyn rk_apiserver::Authenticator> = chain_authn;
    pipeline.set_token_reviewer(Arc::downgrade(&authn));

    let api_https = match serve_https(
        api_listener,
        actual_addr,
        pki.tls_config(),
        Arc::clone(&pipeline),
        Arc::clone(&authn),
        Arc::clone(&metrics_authz),
        Arc::clone(&audit),
        Arc::clone(&rbac_authoritative),
        Arc::clone(&rbac_syncer_healthy),
        store.ha_store().cloned(),
        false,
    ) {
        Ok(h) => h,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };

    let metrics_https = match metrics_listener {
        Some((ml, maddr)) => match serve_https(
            ml,
            maddr,
            pki.tls_config(),
            Arc::clone(&pipeline),
            Arc::clone(&authn),
            Arc::clone(&metrics_authz),
            Arc::clone(&audit),
            Arc::clone(&rbac_authoritative),
            Arc::clone(&rbac_syncer_healthy),
            store.ha_store().cloned(),
            true,
        ) {
            Ok(h) => Some(h),
            Err(e) => {
                cleanup_listeners(api_https, None, store).await;
                return Err(e);
            }
        },
        None => None,
    };

    // 8. Start in-process controllers FIRST (RBAC syncer + node reconciler + SA
    //    controller) and wait for BOTH initial RBAC sync AND initial abandoned-node
    //    reconciliation to complete BEFORE spawning `rk-scheduler` so the scheduler
    //    can never observe an untainted abandoned former Node and bind a persisted
    //    pending Pod onto it.
    // `allowed_node` pins the ONLY admissible binding candidate to the active
    // `local_node_name`, so an abandoned former Node can never receive a
    // binding regardless of a Pod's tolerations or `nodeSelector`.
    // Agent-join mode: joined `rustkube agent` Nodes are binding candidates
    // too (the node controller still cordons nothing but abandoned names
    // in single-node mode).
    let sched_opts = SchedulerOptions {
        allowed_node: (!agent_join && !disable_agent).then(|| config.node_name.clone()),
        ..SchedulerOptions::default()
    };
    let scheduler = match Scheduler::new(loopback.clone(), sched_opts) {
        Ok(s) => s,
        Err(e) => {
            cleanup_listeners(api_https, metrics_https, store).await;
            return Err(err_scheduler(format!("configure scheduler: {e}")));
        }
    };
    let rbac_source = make_rbac_source(&store);
    let rbac_publisher = Arc::new(RbacSnapshotPublisher::new(snapshot_store));
    let (rbac_ready_tx, rbac_ready_rx) = oneshot::channel();
    let (node_init_tx, node_init_rx) = oneshot::channel();
    let bg_shutdown = ShutdownController::new();
    let mut bg_tasks = vec![tokio::spawn(run_rbac_syncer_with_source(
        store.clone(),
        rbac_source,
        Arc::clone(&rbac_publisher),
        Arc::clone(&rbac_syncer_healthy),
        Some(rbac_ready_tx),
        bg_shutdown.signal(),
    ))];
    bg_tasks.push(tokio::spawn(run_node_graph_feeder(
        store.clone(),
        node_graph,
        bg_shutdown.signal(),
    )));
    if let Some(pending) = bootstrap_outcome.pending_kubernetes_slice {
        let slice_loopback = kubernetes_slice_reconciler_loopback(&store, &audit);
        bg_tasks.push(tokio::spawn(run_kubernetes_endpoint_slice_reconciler(
            store.clone(),
            slice_loopback,
            pending,
            bg_shutdown.signal(),
        )));
    }
    // The reserved control-plane node name is part of the controller's
    // config from its very first reconcile, so a bootstrap CSR for it is
    // Denied even if it was created before the local Node registers.
    if let (Some(ca), Some(csr_cfg)) = (csr_ca, config.csr_controller_config()) {
        bg_tasks.push(tokio::spawn(run_csr_controller(
            loopback.clone(),
            ca,
            csr_cfg,
            None,
            bg_shutdown.signal(),
        )));
    }
    // Agent-join mode: joined workers' `rk-proxy` programs Services from
    // EndpointSlices, maintained by the in-process EndpointSlice
    // controller under its own least-privilege identity
    // (`system:controller:endpointslice-controller`, see
    // `AgentJoinAuthorizer`).
    if config.agent_join.is_some() {
        bg_tasks.push(tokio::spawn(run_endpointslice_controller(
            loopback.clone(),
            RequestContext::new(endpointslice_controller_identity()),
            ENDPOINTSLICE_WORKERS,
            None,
            bg_shutdown.signal(),
        )));
    }

    let controllers_leading = Arc::new(AtomicBool::new(true));
    let scheduler_leading = Arc::new(AtomicBool::new(true));

    // Degraded (corrupt RBAC at boot): HTTPS is already serving; return the
    // not-ready handle NOW and finish bringup in the background once the
    // syncer loads a clean snapshot after the admin repair.
    if degraded_rbac {
        let kubelet = if disable_agent {
            None
        } else {
            match build_kubelet(&config, loopback.clone()) {
                Ok(k) => Some(Arc::new(k)),
                Err(e) => {
                    cleanup_bg_and_listeners(
                        bg_shutdown,
                        bg_tasks,
                        api_https,
                        metrics_https,
                        store,
                    )
                    .await;
                    return Err(e);
                }
            }
        };
        let bringup_ctl = ShutdownController::new();
        let bringup = tokio::spawn(degraded_bringup(
            config.clone(),
            loopback.clone(),
            DeferredBootstrap {
                store: store.clone(),
                loopback: bootstrap_loopback,
                audit: Arc::clone(&audit),
                gate: bootstrap_gate.clone(),
                apiserver_port: actual_addr.port(),
                initial_plan: bootstrap_plan,
                publisher: rbac_publisher,
                reconciled: Arc::clone(&bootstrap_reconciled),
            },
            scheduler,
            pki.ca_cert_pem().to_owned(),
            kubelet.clone(),
            Arc::clone(&pipeline),
            rbac_ready_rx,
            bg_shutdown.signal(),
            bringup_ctl.signal(),
        ));
        return Ok(ServerHandle {
            data_dir: config.data_dir,
            kubeconfig_path,
            server_url,
            node_name: config.node_name,
            disable_agent,
            raft_addr: None,
            boot_duration: boot_started.elapsed(),
            pki,
            store,
            pipeline,
            loopback,
            audit,
            rbac_syncer_healthy,
            bootstrap_reconciled,
            bootstrap_gate,
            controllers_leading,
            scheduler_leading,
            api_https,
            metrics_https,
            kubelet,
            owns_runtime,
            bg_shutdown,
            bg_tasks,
            addons: Addons::none(),
            bringup: Some((bringup_ctl, bringup)),
        });
    }

    // Wait for the live RBAC syncer's initial consistent snapshot FIRST (the
    // RBAC authorizer fails closed while the syncer is unhealthy, e.g. during
    // transient initial-sync retries), THEN start the node/SA controllers and
    // wait for the initial abandoned-node reconciliation (all cancellable and
    // bounded by `startup_timeout`).
    let init_deadline = tokio::time::Instant::now() + config.startup_timeout;
    let rbac_ready = tokio::select! {
        () = shutdown.cancelled() => Err(err_cancelled("startup cancelled during RBAC syncer sync")),
        () = tokio::time::sleep_until(init_deadline) => Err(err_server("timed out waiting for RBAC syncer initial snapshot sync")),
        res = rbac_ready_rx => if matches!(res, Ok(true)) {
            Ok(())
        } else {
            Err(err_server("RBAC syncer failed initial snapshot sync"))
        },
    };
    if let Err(e) = rbac_ready {
        cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
        return Err(e);
    }
    bg_tasks.push(spawn_sa_controller(
        &config,
        &loopback,
        &bg_shutdown.signal(),
    ));
    if !disable_agent || agent_join {
        bg_tasks.push(spawn_node_controller(
            &config,
            &loopback,
            node_init_tx,
            &bg_shutdown.signal(),
        ));
        let controllers_ready = tokio::select! {
            () = shutdown.cancelled() => Err(err_cancelled("startup cancelled during controller sync")),
            () = tokio::time::sleep_until(init_deadline) => Err(err_server("timed out waiting for initial node reconciliation")),
            res = node_init_rx => if matches!(res, Ok(true)) {
                Ok(())
            } else {
                Err(err_server("node controller failed initial abandoned-node reconciliation"))
            },
        };
        if let Err(e) = controllers_ready {
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
    } else {
        drop((node_init_tx, node_init_rx));
    }

    // Only now that all abandoned former Nodes are durably tainted, start `rk-scheduler`.
    let sched_sig = bg_shutdown.signal();
    bg_tasks.push(tokio::spawn(async move {
        let _stats = scheduler.run(sched_sig).await;
    }));

    // 8b. Start the shared add-ons (Phase-1 `rk-controller-manager` core
    //     controllers and, in production `RuntimeMode::Rt` when the local
    //     agent is enabled, the `rk-proxy` nftables Service proxy, waiting
    //     for its initial sync).
    let addons = match Box::pin(Addons::start(
        &config,
        &loopback,
        pki.ca_cert_pem(),
        &mut shutdown,
        init_deadline,
    ))
    .await
    {
        Ok(a) => a,
        Err(e) => {
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
    };

    // 9–10. Start in-process kubelet over authenticated Loopback and wait
    //       for Node Ready=True (skipped when `--disable-agent` is set).
    let kubelet = if disable_agent {
        None
    } else {
        let kubelet = match build_kubelet(&config, loopback.clone()) {
            Ok(k) => k,
            Err(e) => {
                let _teardown = Box::pin(addons.stop()).await;
                cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store)
                    .await;
                return Err(e);
            }
        };
        let kubelet_start_res = tokio::select! {
            () = shutdown.cancelled() => Err(err_cancelled("startup cancelled during kubelet start")),
            res = Box::pin(kubelet.start()) => res,
        };
        if let Err(e) = kubelet_start_res {
            let _stopped = kubelet.stop(owns_runtime).await;
            let _teardown = Box::pin(addons.stop()).await;
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
        if let Err(e) = Box::pin(wait_node_schedulable(
            &loopback,
            &kubelet,
            &config.node_name,
            config.startup_timeout,
            &mut shutdown,
        ))
        .await
        {
            let _stopped = kubelet.stop(owns_runtime).await;
            let _teardown = Box::pin(addons.stop()).await;
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
        Some(Arc::new(kubelet))
    };

    // 11. All startup gates succeeded: flip `/readyz` from 503 -> 200 ok!
    drop(bootstrap_loopback);
    pipeline.mark_ready();

    let boot_duration = boot_started.elapsed();
    Ok(ServerHandle {
        data_dir: config.data_dir,
        kubeconfig_path,
        server_url,
        node_name: config.node_name,
        disable_agent,
        raft_addr: None,
        boot_duration,
        pki,
        store,
        pipeline,
        loopback,
        audit,
        rbac_syncer_healthy,
        bootstrap_reconciled,
        bootstrap_gate,
        controllers_leading,
        scheduler_leading,
        api_https,
        metrics_https,
        kubelet,
        owns_runtime,
        bg_shutdown,
        bg_tasks,
        addons,
        bringup: None,
    })
}

impl<S: ControlPlaneStore> ServerHandle<S>
where
    S::Watch: 'static,
{
    /// Bound HTTPS API server address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.api_https.local_addr()
    }

    /// Bound HTTPS metrics listener address, if enabled.
    #[must_use]
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_https.as_ref().map(HttpsHandle::local_addr)
    }

    /// Bound Raft peer mTLS address when running in HA control-plane mode.
    #[must_use]
    pub const fn raft_addr(&self) -> Option<SocketAddr> {
        self.raft_addr
    }

    /// `true` when started with `--disable-agent` (control-plane only).
    #[must_use]
    pub const fn disable_agent(&self) -> bool {
        self.disable_agent
    }

    /// Underlying [`HaRaftStore`] when running in HA control-plane mode.
    #[must_use]
    pub fn ha_store(&self) -> Option<&Arc<HaRaftStore>> {
        self.store.ha_store()
    }

    /// `true` while this instance holds the controller-manager leadership
    /// (`kube-system/kube-controller-manager` Lease in HA mode; always `true`
    /// in single-node mode).
    #[must_use]
    pub fn controllers_leading(&self) -> bool {
        self.controllers_leading.load(Ordering::Acquire)
    }

    /// `true` while this instance holds scheduler leadership
    /// (`kube-system/kube-scheduler` Lease in HA mode; always `true` in
    /// single-node mode).
    #[must_use]
    pub fn scheduler_leading(&self) -> bool {
        self.scheduler_leading.load(Ordering::Acquire)
    }

    /// HTTPS URL written to `admin.kubeconfig` (with bracketed IPv6 if applicable).
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// Path of the generated `admin.kubeconfig`.
    #[must_use]
    pub fn kubeconfig_path(&self) -> &Path {
        &self.kubeconfig_path
    }

    /// Server data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Registered single-node name.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// `true` once every startup gate passed (`/readyz` `200`); `false` while
    /// booted DEGRADED on corrupt persisted RBAC (HTTPS up for `system:masters`
    /// repair, background bringup pending) or during shutdown.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.pipeline.is_ready()
    }

    /// Measured boot-to-Ready duration (boot-to-HTTPS when started degraded or HA).
    #[must_use]
    pub const fn boot_duration(&self) -> Duration {
        self.boot_duration
    }

    /// In-process `AuditingLoopback` (shares the exact same authz/admission/audit pipeline).
    #[must_use]
    pub fn loopback(&self) -> AuditingLoopback<S> {
        self.loopback.clone()
    }

    /// Structured in-process audit sink recording every HTTPS and `Loopback` request.
    #[must_use]
    pub fn audit(&self) -> &Arc<AuditSink> {
        &self.audit
    }

    /// Cluster PKI material.
    #[must_use]
    pub fn pki(&self) -> &ClusterPki {
        &self.pki
    }

    /// Underlying API pipeline.
    #[must_use]
    pub fn pipeline(&self) -> &Arc<ApiPipeline<S>> {
        &self.pipeline
    }

    /// Underlying store (e.g. for triggering explicit checkpoints or inspecting ciphertext).
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Health flag controlled by the live RBAC snapshot syncer (`false` degrades `/readyz` to `503`).
    #[must_use]
    pub fn rbac_syncer_healthy(&self) -> &Arc<AtomicBool> {
        &self.rbac_syncer_healthy
    }

    /// `false` while a degraded boot's deferred bootstrap has not yet
    /// reconciled server-managed RBAC and published the post-bootstrap RBAC
    /// snapshot (the live RBAC authorizer fails closed for every
    /// non-`system:masters` caller until then); `true` otherwise.
    #[must_use]
    pub fn bootstrap_reconciled(&self) -> bool {
        self.bootstrap_reconciled.load(Ordering::Acquire)
    }

    /// Switch of the startup-only `system:rk-bootstrap` authorizer. That
    /// authorizer lives ONLY in the internal bootstrap pipeline's chain, so
    /// activating this gate can never grant anything to an HTTPS caller or to
    /// [`Self::loopback`]; exposed so tests can prove exactly that.
    #[must_use]
    pub fn bootstrap_phase_gate(&self) -> &BootstrapPhaseGate {
        &self.bootstrap_gate
    }

    /// Fake kubelet backend handles when running in [`RuntimeMode::Fake`] with
    /// the local agent enabled.
    #[must_use]
    pub fn fake_kubelet(&self) -> Option<&FakeKubeletHandles> {
        self.kubelet
            .as_deref()
            .and_then(KubeletInstance::fake_handles)
    }

    /// Coordinated graceful shutdown: enters the TERMINAL `SHUTTING_DOWN`
    /// readiness state FIRST (`/readyz` `503` forever: a degraded bringup that
    /// finishes concurrently can no longer flip it back to `200`), then drains
    /// kubelet, scheduler, and controllers (releasing HA Leases), closes HTTPS
    /// listeners, and flushes/closes the backing Raft store (releasing the WAL lock).
    ///
    /// # Errors
    /// [`ServerError`] if storage or kubelet/addon shutdown fails.
    pub async fn shutdown(mut self) -> Result<(), ServerError> {
        self.pipeline.begin_shutdown();

        // 0. Cancel any degraded-boot bringup and adopt the tasks it spawned.
        if let Some((ctl, task)) = self.bringup.take() {
            ctl.shutdown();
            if let Ok((spawned, addons)) = task.await {
                self.bg_tasks.extend(spawned);
                self.addons = addons;
            }
        }

        // 1. Stop kubelet (drains workers & lease/status loops); with an
        //    owned runtime, also tear every sandbox down (CNI DEL, netns
        //    unpin, overlay unmount) while rt and the CNI plugins still run.
        let teardown = match self.kubelet {
            Some(k) => k.stop(self.owns_runtime).await,
            None => Ok(()),
        };

        // 2. Stop the add-ons (controller manager; rk-proxy + removal of its
        //    owned nftables table), then scheduler and in-process controllers.
        let addons_stopped = Box::pin(core::mem::take(&mut self.addons).stop()).await;
        self.bg_shutdown.shutdown();
        for task in self.bg_tasks {
            let _joined = task.await;
        }

        // 3. Stop HTTPS listeners.
        if let Some(m) = self.metrics_https {
            m.shutdown().await;
        }
        self.api_https.shutdown().await;

        // 4. Flush and close the backing store (releases exclusive WAL flock).
        shutdown_store(self.store).await;
        teardown.and(addons_stopped)
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn start_ha_control_plane(
    config: ServerConfig,
    ha_cfg: crate::config::HaClusterConfig,
    boot_started: Instant,
    mut shutdown: ShutdownSignal,
) -> Result<ServerHandle<ServerStore>, ServerError> {
    let disable_agent = config.disable_agent;
    let owns_runtime = config.managed_runtime.is_some();
    let wal_stalls = Arc::new(AtomicU64::new(0));

    // 1. Load the PROVISIONED shared cluster PKI (`--pki-dir`; never generating
    //    an independent CA / `sa.key`), self-test KMS if enabled, and open the
    //    durable `HaRaftStore` replica under `<data-dir>/.init.lock`.
    let init_lock = acquire_init_lock_cancellable(&config.data_dir, &mut shutdown).await?;
    let cfg_open = config.clone();
    let ha_open = ha_cfg.clone();
    let stalls = Arc::clone(&wal_stalls);
    let mut open_task = tokio::task::spawn_blocking(move || {
        let _init_lock = init_lock;
        let pki = ClusterPki::load_provisioned_ha_locked(&cfg_open)?;
        let encryption = cfg_open
            .kms
            .as_ref()
            .map(build_encryption_config)
            .transpose()?;
        let voter_cfg =
            ha_open.to_voter_config(&cfg_open.data_dir, &cfg_open.pki_dir(), cfg_open.wal);
        let (ha_store, raft_addr) = open_ha_replica_store(&voter_cfg, &stalls)?;
        let store = ServerStore::ha(ha_store, encryption);
        Ok::<_, ServerError>((pki, store, raft_addr))
    });
    let (pki, store, raft_addr) = tokio::select! {
        () = shutdown.cancelled() => {
            if let Ok(Ok((_, store, _))) = open_task.await {
                shutdown_store(store).await;
            }
            return Err(err_cancelled("startup cancelled during HA PKI/storage initialization"));
        }
        res = &mut open_task => {
            res.map_err(|e| err_server(format!("HA PKI/storage init task failed: {e}")))??
        }
    };
    let Some(ha_store) = store.raw_ha().cloned() else {
        shutdown_store(store).await;
        return Err(err_storage("HA store missing after open"));
    };

    // 1b. Fail closed on Secrets encryption drift BEFORE this voter binds HTTPS,
    //     reports ready, or can accept any client write: verify (or, as Raft
    //     leader of a brand-new cluster, compare-and-create) the durable cluster
    //     encryption marker + KMS canary in the replicated store.
    if let Err(e) = admit_encryption_marker(&store, &ha_store, &mut shutdown).await {
        shutdown_store(store).await;
        return Err(e);
    }

    // 2. Build fail-closed authorizers, audit sink, and `ApiPipeline<ServerStore>`
    //    with `with_auth_apis()` + `with_crds()` + shared SA token issuer.
    let rbac_syncer_healthy = Arc::new(AtomicBool::new(false));
    let bootstrap_reconciled = Arc::new(AtomicBool::new(false));
    let agent_join = config.agent_join.is_some();
    let AuthorizerSet {
        snapshot_store,
        bootstrap_gate,
        external: rbac_authz,
        internal_bootstrap: bootstrap_authz,
        node_graph,
    } = match build_authorizer_with(
        store.clone(),
        config.node_name.clone(),
        Arc::clone(&rbac_syncer_healthy),
        Arc::clone(&bootstrap_reconciled),
        agent_join,
    ) {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let audit = match AuditSink::new(config.audit_capacity, config.audit_log_path.as_deref()) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let audited_authz = AuditingAuthorizer::new(rbac_authz.clone(), Arc::clone(&audit));
    let metrics_authz: Arc<dyn rk_apiserver::Authorizer> =
        Arc::new(AuditingAuthorizer::new(rbac_authz, Arc::clone(&audit)));
    let sa_issuer = match pki.service_account_token_authenticator() {
        Ok(i) => i,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let pipeline = Arc::new(
        new_pipeline(&store, audited_authz)
            .with_auth_apis()
            .with_crds()
            .with_token_issuer(Arc::clone(&sa_issuer)),
    );
    pipeline.mark_not_ready();
    let loopback = AuditingLoopback::new(
        LoopbackClient::new(Arc::clone(&pipeline)),
        Arc::clone(&audit),
    );
    let bootstrap_pipeline = Arc::new(new_pipeline(
        &store,
        AuditingAuthorizer::new(bootstrap_authz, Arc::clone(&audit)),
    ));
    bootstrap_pipeline.mark_not_ready();
    let bootstrap_loopback =
        AuditingLoopback::new(LoopbackClient::new(bootstrap_pipeline), Arc::clone(&audit));

    // Construct BOTH Lease electors (with the exact `LeaseElector` rules
    // `ServerConfig::validate` already applied) BEFORE startup returns, so an
    // elector construction error fails startup instead of being discarded
    // after `/readyz` flips to ready.
    let electors = match build_ha_electors(&config, &ha_cfg, &loopback) {
        Ok(e) => e,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };

    // 3. Bind API and metrics listeners and write `admin.kubeconfig`.
    let (api_listener, actual_addr) = match bind_tcp_listener(config.bind_addr).await {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let metrics_listener = match config.metrics_bind_addr {
        Some(maddr) => match bind_tcp_listener(maddr).await {
            Ok(v) => Some(v),
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        },
        None => None,
    };
    let server_url = format!("https://{}:{}", config.advertise_host(), actual_addr.port());
    let kubeconfig_path = config.kubeconfig_path();
    if let Err(e) = pki.write_admin_kubeconfig(&kubeconfig_path, &server_url) {
        shutdown_store(store).await;
        return Err(e);
    }

    let bootstrap_tokens = match parse_bootstrap_tokens(&config) {
        Ok(t) => t,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let csr_ca = match config
        .agent_join
        .as_ref()
        .map(|_| pki.signing_ca())
        .transpose()
    {
        Ok(ca) => ca,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let authn_chain = match pki
        .authenticator_chain_with_tokens(sa_issuer, bootstrap_tokens)
        .map(|chain| chain.with_allow_anonymous(config.anonymous_auth))
    {
        Ok(c) => c,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let bound_source: Arc<dyn rk_apiserver::BoundObjectSource> =
        Arc::clone(&pipeline) as Arc<dyn rk_apiserver::BoundObjectSource>;
    let chain_authn = Arc::new(ChainAuthenticator::new(authn_chain, bound_source));
    pipeline.set_token_authenticator(chain_authn.authenticator_chain());
    let authn: Arc<dyn rk_apiserver::Authenticator> = chain_authn;
    pipeline.set_token_reviewer(Arc::downgrade(&authn));

    // HTTPS starts accepting immediately with `/readyz` returning `503` and
    // external RBAC failing closed (`rbac_syncer_healthy = false`,
    // `bootstrap_reconciled = false`) until Raft quorum + bootstrap + RBAC sync
    // complete asynchronously.
    let rbac_authoritative = Arc::new(AtomicBool::new(true));
    let api_https = match serve_https(
        api_listener,
        actual_addr,
        pki.tls_config(),
        Arc::clone(&pipeline),
        Arc::clone(&authn),
        Arc::clone(&metrics_authz),
        Arc::clone(&audit),
        Arc::clone(&rbac_authoritative),
        Arc::clone(&rbac_syncer_healthy),
        Some(Arc::clone(&ha_store)),
        false,
    ) {
        Ok(h) => h,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let metrics_https = match metrics_listener {
        Some((ml, maddr)) => match serve_https(
            ml,
            maddr,
            pki.tls_config(),
            Arc::clone(&pipeline),
            Arc::clone(&authn),
            Arc::clone(&metrics_authz),
            Arc::clone(&audit),
            Arc::clone(&rbac_authoritative),
            Arc::clone(&rbac_syncer_healthy),
            Some(Arc::clone(&ha_store)),
            true,
        ) {
            Ok(h) => Some(h),
            Err(e) => {
                cleanup_listeners(api_https, None, store).await;
                return Err(e);
            }
        },
        None => None,
    };

    let bg_shutdown = ShutdownController::new();
    let controllers_leading = Arc::new(AtomicBool::new(false));
    let scheduler_leading = Arc::new(AtomicBool::new(false));
    let rbac_publisher = Arc::new(RbacSnapshotPublisher::new(snapshot_store));

    let mut bg_tasks = vec![tokio::spawn(run_node_graph_feeder(
        store.clone(),
        node_graph,
        bg_shutdown.signal(),
    ))];
    bg_tasks.push(tokio::spawn(Box::pin(run_ha_bringup(Box::new(
        HaBringupArgs {
            config: config.clone(),
            ha_store,
            store: store.clone(),
            pipeline: Arc::clone(&pipeline),
            loopback: loopback.clone(),
            bootstrap_loopback,
            audit: Arc::clone(&audit),
            bootstrap_gate: bootstrap_gate.clone(),
            rbac_publisher,
            rbac_syncer_healthy: Arc::clone(&rbac_syncer_healthy),
            bootstrap_reconciled: Arc::clone(&bootstrap_reconciled),
            controllers_leading: Arc::clone(&controllers_leading),
            scheduler_leading: Arc::clone(&scheduler_leading),
            root_ca_pem: pki.ca_cert_pem().to_owned(),
            csr_ca,
            apiserver_port: actual_addr.port(),
            electors,
            bg_signal: bg_shutdown.signal(),
        },
    )))));

    Ok(ServerHandle {
        data_dir: config.data_dir,
        kubeconfig_path,
        server_url,
        node_name: config.node_name,
        disable_agent,
        raft_addr: Some(raft_addr),
        boot_duration: boot_started.elapsed(),
        pki,
        store,
        pipeline,
        loopback,
        audit,
        rbac_syncer_healthy,
        bootstrap_reconciled,
        bootstrap_gate,
        controllers_leading,
        scheduler_leading,
        api_https,
        metrics_https,
        kubelet: None,
        owns_runtime,
        bg_shutdown,
        bg_tasks,
        addons: Addons::none(),
        bringup: None,
    })
}

async fn prepare_pki_and_server_store(
    config: &ServerConfig,
    shutdown: &mut ShutdownSignal,
) -> Result<(ClusterPki, ServerStore), ServerError> {
    let init_lock = acquire_init_lock_cancellable(&config.data_dir, shutdown).await?;
    let cfg = config.clone();
    let mut handle = tokio::task::spawn_blocking(move || {
        let _init_lock = init_lock;
        ensure_private_dir(&cfg.pki_dir())?;
        ensure_private_dir(&cfg.store_dir())?;
        if cfg.storage == StorageMode::Durable {
            ensure_private_dir(&cfg.store_dir().join("wal"))?;
            ensure_private_dir(&cfg.store_dir().join("checkpoints"))?;
        }
        let pki = ClusterPki::load_or_bootstrap_locked(&cfg)?;
        let encryption = cfg.kms.as_ref().map(build_encryption_config).transpose()?;
        let raft = open_storage_blocking(&cfg)?;
        Ok::<_, ServerError>((pki, ServerStore::single(raft, encryption)))
    });
    tokio::select! {
        () = shutdown.cancelled() => {
            if let Ok(Ok((_, store))) = handle.await {
                shutdown_store(store).await;
            }
            Err(err_cancelled("startup cancelled during PKI/storage initialization"))
        }
        res = &mut handle => {
            res.map_err(|e| err_server(format!("storage/PKI init task failed: {e}")))?
        }
    }
}

async fn prepare_pki_and_storage(
    config: &ServerConfig,
    shutdown: &mut ShutdownSignal,
) -> Result<(ClusterPki, RaftStore), ServerError> {
    // Acquire `<data-dir>/.init.lock` non-blockingly so SIGINT/SIGTERM cancels
    // immediately even when another process holds `.init.lock`.
    let init_lock = acquire_init_lock_cancellable(&config.data_dir, shutdown).await?;

    let cfg = config.clone();
    let mut handle = tokio::task::spawn_blocking(move || {
        // Hold `_init_lock` across PKI init + storage open (`0700` dirs).
        let _init_lock = init_lock;
        ensure_private_dir(&cfg.pki_dir())?;
        ensure_private_dir(&cfg.store_dir())?;
        if cfg.storage == StorageMode::Durable {
            ensure_private_dir(&cfg.store_dir().join("wal"))?;
            ensure_private_dir(&cfg.store_dir().join("checkpoints"))?;
        }
        let pki = ClusterPki::load_or_bootstrap_locked(&cfg)?;
        let store = open_storage_blocking(&cfg)?;
        Ok::<_, ServerError>((pki, store))
    });

    tokio::select! {
        () = shutdown.cancelled() => {
            if let Ok(Ok((_, store))) = handle.await {
                shutdown_store(store).await;
            }
            Err(err_cancelled("startup cancelled during PKI/storage initialization"))
        }
        res = &mut handle => {
            res.map_err(|e| err_server(format!("storage/PKI init task failed: {e}")))?
        }
    }
}

pub(crate) fn open_storage_blocking(config: &ServerConfig) -> Result<RaftStore, ServerError> {
    let store_dir = config.store_dir();
    let wal_tuning = config.wal;
    match config.storage {
        StorageMode::Durable => {
            let wal_dir = store_dir.join("wal");
            let ckpt_dir = store_dir.join("checkpoints");
            let mut wal_cfg = LinuxStoreConfig::new(wal_dir);
            wal_cfg.geometry = Geometry {
                segment_len: wal_tuning.segment_bytes,
                slots: wal_tuning.slots,
            };
            wal_cfg.sync = match wal_tuning.sync {
                WalSync::Probe => SyncChoice::Probe(ProbeConfig::default()),
                WalSync::Fdatasync => SyncChoice::Fixed(SyncMode::BufferedFdatasync),
            };
            wal_cfg.allow_volatile = wal_tuning.allow_volatile;
            let (store, _report) = RaftStore::open_linux(wal_cfg, ckpt_dir, RaftConfig::default())
                .map_err(|e| err_storage(format!("open durable RaftStore: {e}")))?;
            Ok(store)
        }
        StorageMode::Ephemeral => {
            let geo = Geometry {
                segment_len: 4 << 20,
                slots: 4,
            };
            let mem_wal =
                MemStore::new(geo).map_err(|e| err_storage(format!("create MemStore: {e}")))?;
            let (store, _report) = RaftStore::open(
                mem_wal,
                MemCheckpointStore::default(),
                RaftConfig::default(),
            )
            .map_err(|e| err_storage(format!("open ephemeral RaftStore: {e}")))?;
            Ok(store)
        }
    }
}

async fn cleanup_listeners<S>(api_https: HttpsHandle, metrics_https: Option<HttpsHandle>, store: S)
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    api_https.shutdown().await;
    if let Some(m) = metrics_https {
        m.shutdown().await;
    }
    shutdown_store(store).await;
}

async fn cleanup_bg_and_listeners<S>(
    bg_shutdown: ShutdownController,
    bg_tasks: Vec<JoinHandle<()>>,
    api_https: HttpsHandle,
    metrics_https: Option<HttpsHandle>,
    store: S,
) where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    bg_shutdown.shutdown();
    for t in bg_tasks {
        let _joined = t.await;
    }
    cleanup_listeners(api_https, metrics_https, store).await;
}

/// Spawns the node-lifecycle controller, reporting its initial
/// abandoned-node reconciliation on `node_init_tx` (it exits after reporting
/// `false`, so a failed attempt may simply be respawned).
fn spawn_node_controller<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    node_init_tx: oneshot::Sender<bool>,
    bg_signal: &ShutdownSignal,
) -> JoinHandle<()>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let local_name = if config.disable_agent {
        String::new()
    } else {
        config.node_name.clone()
    };
    tokio::spawn(run_node_controller_with_join(
        loopback.clone(),
        local_name,
        config.pod_cidr,
        config.agent_join.as_ref().map(|j| j.node_lease_grace),
        Some(node_init_tx),
        bg_signal.clone(),
    ))
}

/// Spawns the long-running default-ServiceAccount controller (retries internally).
fn spawn_sa_controller<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    bg_signal: &ShutdownSignal,
) -> JoinHandle<()>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    tokio::spawn(run_default_sa_controller(
        loopback.clone(),
        config.automount_default_sa_token,
        bg_signal.clone(),
    ))
}

/// Concurrent EndpointSlice syncs of agent-join mode.
pub(crate) const ENDPOINTSLICE_WORKERS: usize = 2;

/// Initial backoff between failed degraded-bringup attempts.
const DEGRADED_RETRY_INITIAL: Duration = Duration::from_millis(50);
/// Backoff cap between failed degraded-bringup attempts.
const DEGRADED_RETRY_MAX: Duration = Duration::from_secs(1);
const _: () = assert!(DEGRADED_RETRY_INITIAL.as_millis() < DEGRADED_RETRY_MAX.as_millis());

/// Sleeps the current `backoff` (cancellable) and doubles it up to
/// [`DEGRADED_RETRY_MAX`]. Returns `false` once `cancel` fires.
async fn backoff_or_cancel(cancel: &mut ShutdownSignal, backoff: &mut Duration) -> bool {
    let wait = *backoff;
    *backoff = (wait * 2).min(DEGRADED_RETRY_MAX);
    tokio::select! {
        () = cancel.cancelled() => false,
        () = tokio::time::sleep(wait) => true,
    }
}

/// Inputs of the cluster bootstrap deferred (on a degraded boot) until the
/// admin repaired persisted RBAC.
struct DeferredBootstrap<S: ControlPlaneStore>
where
    S::Watch: 'static,
{
    store: S,
    /// INTERNAL bootstrap `Loopback` (the only path whose authorizer chain
    /// contains the startup-only bootstrap authorizer).
    loopback: AuditingLoopback<S>,
    /// Shared audit sink used if deferred bootstrap needs to spawn the
    /// narrowly scoped post-startup `default/kubernetes` EndpointSlice
    /// reconciler.
    audit: Arc<AuditSink>,
    /// Startup-only bootstrap authorizer switch, raised (via an RAII
    /// [`crate::authz::BootstrapActiveGuard`]) ONLY for the duration of each
    /// deferred bootstrap attempt.
    gate: BootstrapPhaseGate,
    apiserver_port: u16,
    /// [`BootstrapPlan`] decided at startup from the marker + RAW persisted
    /// RBAC key count (corrupt entries included). Retained across the repair
    /// so deleting the only (corrupt) RBAC entry of a pre-marker store can
    /// never turn [`BootstrapPlan::UpgradePreMarker`] into
    /// [`BootstrapPlan::Full`] (which would recreate admin-deleted RBAC).
    initial_plan: BootstrapPlan,
    /// Revision-monotonic publisher shared with the live RBAC syncer.
    publisher: Arc<RbacSnapshotPublisher>,
    /// Raised ONLY once the post-bootstrap RBAC snapshot is published.
    reconciled: Arc<AtomicBool>,
}

impl<S: ControlPlaneStore> DeferredBootstrap<S>
where
    S::Watch: 'static,
{
    /// One attempt: requires the REPAIRED store to load cleanly at one
    /// consistent revision (ignoring the recomputed plan), then runs the
    /// idempotent bootstrap with [`Self::initial_plan`] while the bootstrap
    /// authorizer is raised by an RAII guard (lowered again on every path,
    /// including cancellation, drop, and panic). Returns `None` if `cancel` fired.
    async fn attempt(
        &self,
        config: &ServerConfig,
        cancel: &mut ShutdownSignal,
    ) -> Option<Option<BootstrapOutcome>> {
        match load_rbac_for_startup(&self.store).await {
            Ok(StartupRbac::Loaded(..)) => {}
            Ok(StartupRbac::Corrupt { .. }) | Err(_) => return Some(None),
        }
        let _active = self.gate.activate();
        tokio::select! {
            () = cancel.cancelled() => None,
            res = Box::pin(bootstrap_cluster_with_outcome(
                &self.loopback,
                &self.store,
                config,
                self.apiserver_port,
                self.initial_plan,
            )) => Some(res.ok()),
        }
    }

    /// Publishes an authoritative RBAC snapshot loaded AFTER the successful
    /// bootstrap (so it includes e.g. the stripped stale node subject), then
    /// raises `reconciled`. `false` once `cancel` fires.
    async fn publish_reconciled(&self, cancel: &mut ShutdownSignal) -> bool {
        let mut backoff = DEGRADED_RETRY_INITIAL;
        loop {
            let loaded = tokio::select! {
                () = cancel.cancelled() => return false,
                res = load_rbac_snapshot_from_store(&self.store) => res,
            };
            if let Ok((cache, rev)) = loaded {
                // A `false` (stale) result means the syncer already published a
                // NEWER revision, which equally includes the bootstrap writes.
                self.publisher.publish(&cache, rev);
                self.reconciled.store(true, Ordering::Release);
                return true;
            }
            if !backoff_or_cancel(cancel, &mut backoff).await {
                return false;
            }
        }
    }

    /// Retries [`Self::attempt`] with cancellable bounded backoff until it
    /// succeeds, then [`Self::publish_reconciled`]. `Some(outcome)` once
    /// external RBAC is reconciled; `None` if `cancel` fired.
    async fn run(
        &self,
        config: &ServerConfig,
        cancel: &mut ShutdownSignal,
    ) -> Option<BootstrapOutcome> {
        let mut backoff = DEGRADED_RETRY_INITIAL;
        let outcome = loop {
            match Box::pin(self.attempt(config, cancel)).await {
                None => return None,
                Some(Some(outcome)) => break outcome,
                Some(None) => {}
            }
            if !backoff_or_cancel(cancel, &mut backoff).await {
                return None;
            }
        };
        debug_assert!(!self.gate.is_active());
        self.publish_reconciled(cancel).await.then_some(outcome)
    }
}

/// Spawns the node controller until its initial abandoned-node
/// reconciliation succeeds (`true`), retrying with cancellable bounded
/// backoff; `false` once `cancel` fires. Every spawned task joins `tasks`.
async fn reconcile_nodes_with_retry<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    bg_signal: &ShutdownSignal,
    cancel: &mut ShutdownSignal,
    tasks: &mut Vec<JoinHandle<()>>,
) -> bool
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let mut backoff = DEGRADED_RETRY_INITIAL;
    loop {
        let (node_init_tx, node_init_rx) = oneshot::channel();
        tasks.push(spawn_node_controller(
            config,
            loopback,
            node_init_tx,
            bg_signal,
        ));
        let node_ok = tokio::select! {
            () = cancel.cancelled() => return false,
            res = node_init_rx => matches!(res, Ok(true)),
        };
        if node_ok {
            return true;
        }
        if !backoff_or_cancel(cancel, &mut backoff).await {
            return false;
        }
    }
}

/// Degraded-boot bringup: waits (unbounded, cancellable) for the live RBAC
/// syncer's first clean snapshot after the admin repair (external RBAC STILL
/// fails closed: `bootstrap_reconciled == false`), then runs the DEFERRED
/// cluster bootstrap over the internal bootstrap `Loopback`, publishes the
/// post-bootstrap RBAC snapshot and only then lifts the `bootstrap_reconciled`
/// gate, and starts the controllers, scheduler, and kubelet in the same gated
/// order as healthy startup, flipping `/readyz` to `200` once the Node is
/// schedulable (unless shutdown already began: readiness is terminal).
///
/// Every stage retries with cancellable bounded exponential backoff
/// ([`DEGRADED_RETRY_INITIAL`]..[`DEGRADED_RETRY_MAX`]) instead of giving up,
/// so a transient gap in the repair (e.g. `ClusterRole/system:node` deleted
/// but not yet recreated, making Node registration `403`) self-heals with no
/// restart. A failed attempt leaves nothing running: a failed node controller
/// exits on its own, and [`Kubelet::start`] fails before spawning any loop on
/// a Node-registration error (its only failure while its pod informer runs).
/// Stage 3 starts the SAME add-ons as healthy startup ([`Addons::start`]:
/// `rk-controller-manager` + `rk-proxy` initial sync) before the kubelet, so a
/// repaired degraded boot never marks ready without them.
/// Returns every task it spawned and the add-ons it started so
/// [`ServerHandle::shutdown`] can join and stop them.
#[allow(clippy::too_many_arguments)]
async fn degraded_bringup<S>(
    config: ServerConfig,
    loopback: AuditingLoopback<S>,
    deferred: DeferredBootstrap<S>,
    scheduler: Scheduler<AuditingLoopback<S>>,
    root_ca_pem: String,
    kubelet: Option<Arc<KubeletInstance<S>>>,
    pipeline: Arc<ApiPipeline<S>>,
    rbac_ready_rx: oneshot::Receiver<bool>,
    bg_signal: ShutdownSignal,
    mut cancel: ShutdownSignal,
) -> BringupOutput
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let mut tasks = Vec::new();
    let rbac_ok = tokio::select! {
        () = cancel.cancelled() => false,
        res = rbac_ready_rx => matches!(res, Ok(true)),
    };
    if !rbac_ok {
        return (tasks, Addons::none());
    }

    // Stage 1: deferred bootstrap (skipped before HTTPS on a degraded boot)
    // + post-bootstrap RBAC publication + `bootstrap_reconciled = true`.
    let Some(outcome) = Box::pin(deferred.run(&config, &mut cancel)).await else {
        return (tasks, Addons::none());
    };
    if let Some(pending) = outcome.pending_kubernetes_slice {
        let slice_loopback = kubernetes_slice_reconciler_loopback(&deferred.store, &deferred.audit);
        tasks.push(tokio::spawn(run_kubernetes_endpoint_slice_reconciler(
            deferred.store.clone(),
            slice_loopback,
            pending,
            bg_signal.clone(),
        )));
    }
    drop(deferred);

    // Stage 2: controllers + initial abandoned-node reconciliation (BEFORE the scheduler).
    tasks.push(spawn_sa_controller(&config, &loopback, &bg_signal));
    if (!config.disable_agent || config.agent_join.is_some())
        && !reconcile_nodes_with_retry(&config, &loopback, &bg_signal, &mut cancel, &mut tasks)
            .await
    {
        return (tasks, Addons::none());
    }
    let sched_sig = bg_signal.clone();
    tasks.push(tokio::spawn(async move {
        let _stats = scheduler.run(sched_sig).await;
    }));

    // Stage 3: shared add-ons (controller manager + rk-proxy initial sync),
    // retried with backoff; a failed attempt stops whatever it started.
    let mut backoff = DEGRADED_RETRY_INITIAL;
    let addons = loop {
        let deadline = tokio::time::Instant::now() + config.startup_timeout;
        match Box::pin(Addons::start(
            &config,
            &loopback,
            &root_ca_pem,
            &mut cancel,
            deadline,
        ))
        .await
        {
            Ok(a) => break a,
            Err(_) => {
                if !backoff_or_cancel(&mut cancel, &mut backoff).await {
                    return (tasks, Addons::none());
                }
            }
        }
    };

    // Stage 4: kubelet start (Node registration) + Node schedulable (skipped
    // when `--disable-agent` is set).
    let Some(kubelet) = kubelet else {
        pipeline.mark_ready();
        return (tasks, addons);
    };
    let mut backoff = DEGRADED_RETRY_INITIAL;
    loop {
        let started = tokio::select! {
            () = cancel.cancelled() => return (tasks, addons),
            res = Box::pin(kubelet.start()) => res.is_ok(),
        };
        if started {
            break;
        }
        if !backoff_or_cancel(&mut cancel, &mut backoff).await {
            return (tasks, addons);
        }
    }
    while !cancel.is_triggered() {
        let waited = Box::pin(wait_node_schedulable(
            &loopback,
            &kubelet,
            &config.node_name,
            config.startup_timeout,
            &mut cancel,
        ))
        .await;
        if waited.is_ok() {
            // `NOT_READY -> READY` only: a no-op once shutdown began.
            pipeline.mark_ready();
            break;
        }
    }
    (tasks, addons)
}

/// Parses the configured kubelet TLS-bootstrap tokens.
fn parse_bootstrap_tokens(
    config: &ServerConfig,
) -> Result<Vec<rk_authn::BootstrapToken>, ServerError> {
    let Some(join) = &config.agent_join else {
        return Ok(Vec::new());
    };
    join.bootstrap_tokens
        .iter()
        .map(|t| {
            rk_authn::BootstrapToken::parse(t)
                .map_err(|e| crate::error::err_config(format!("invalid bootstrap token: {e}")))
        })
        .collect()
}

fn new_pipeline<S>(store: &S, authz: impl rk_apiserver::Authorizer + 'static) -> ApiPipeline<S>
where
    S: KvStore + Clone,
{
    ApiPipeline::new(store.clone())
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::default()),
        })
        .with_authorizer(authz)
}

/// Private internal `Loopback` handed solely to
/// [`run_kubernetes_endpoint_slice_reconciler`]: authorized exclusively by
/// [`KubernetesSliceReconcilerAuthorizer`] (`get`/`create`/`update`/`delete`
/// on `discovery.k8s.io/endpointslices` `default/kubernetes`) and never
/// exposed to HTTPS or [`ServerHandle`].
pub(crate) fn kubernetes_slice_reconciler_loopback<S>(
    store: &S,
    audit: &Arc<AuditSink>,
) -> AuditingLoopback<S>
where
    S: KvStore + Clone + 'static,
    S::Watch: 'static,
{
    let slice_pipeline = Arc::new(new_pipeline(
        store,
        AuditingAuthorizer::new(KubernetesSliceReconcilerAuthorizer, Arc::clone(audit)),
    ));
    slice_pipeline.mark_not_ready();
    AuditingLoopback::new(LoopbackClient::new(slice_pipeline), Arc::clone(audit))
}

/// Private internal `Loopback` for the HA Lease-takeover reconciler of
/// `default/kubernetes` Service / Endpoints / EndpointSlice: authorized
/// exclusively by [`KubernetesServiceEndpointsAuthorizer`] and never exposed
/// to HTTPS or [`ServerHandle`] (callers additionally wrap it in a Lease-term
/// fence).
pub(crate) fn kubernetes_service_endpoints_loopback<S>(
    store: &S,
    audit: &Arc<AuditSink>,
) -> AuditingLoopback<S>
where
    S: KvStore + Clone + 'static,
    S::Watch: 'static,
{
    let pipeline = Arc::new(new_pipeline(
        store,
        AuditingAuthorizer::new(KubernetesServiceEndpointsAuthorizer, Arc::clone(audit)),
    ));
    pipeline.mark_not_ready();
    AuditingLoopback::new(LoopbackClient::new(pipeline), Arc::clone(audit))
}

pub(crate) async fn shutdown_store<S>(store: S)
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let _joined = tokio::task::spawn_blocking(move || {
        store.shutdown_blocking();
    })
    .await;
}

pub(crate) fn start_core_controllers<C>(
    loopback: &C,
    root_ca_pem: &str,
) -> Result<ManagerHandle, ServerError>
where
    C: RkClient + Clone + 'static,
{
    let cfg = ControllerManagerConfig {
        // NEVER `ServiceAccount`: `run_default_sa_controller` is the single
        // owner of `default` ServiceAccounts (see `CORE_CONTROLLERS`).
        controllers: CORE_CONTROLLERS.to_vec(),
        root_ca_pem: Some(root_ca_pem.to_owned()),
        request: RequestContext::new(controller_manager_identity()),
        ..ControllerManagerConfig::default()
    };
    ControllerManager::new(loopback.clone(), cfg)
        .start()
        .map_err(|e| err_server(format!("start rk-controller-manager: {e}")))
}

fn build_kubelet_config(config: &ServerConfig) -> KubeletConfig {
    let mut kcfg = KubeletConfig::new(&config.node_name);
    kcfg.internal_ips = vec![config.node_ip.to_string()];
    kcfg.root_dir = config.data_dir.join("kubelet");
    kcfg.log_root = config.data_dir.join("logs");
    kcfg.cluster_dns = vec![config.cluster_dns_ip().to_string()];
    kcfg.cluster_domain.clone_from(&config.cluster_domain);
    kcfg.resolv_conf_path.clone_from(&config.resolv_conf);
    kcfg.kubernetes_service_host = Some(config.kubernetes_service_ip().to_string());
    kcfg.kubernetes_service_port = Some(443);
    kcfg
}

fn build_kubelet<S>(
    config: &ServerConfig,
    loopback: AuditingLoopback<S>,
) -> Result<KubeletInstance<S>, ServerError>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let kcfg = build_kubelet_config(config);
    let clock = Arc::new(SystemClock);

    match &config.runtime {
        RuntimeMode::Fake => {
            let runtime = Arc::new(FakeRuntime::new(clock.clone()));
            let images = Arc::new(FakeImages::default());
            let volumes = Arc::new(FakeVolumes::default());
            let network = Arc::new(FakeNetwork::default());
            let deps = Deps::<FakeKubeletEnvFor<S>> {
                client: Arc::new(loopback),
                runtime: Arc::clone(&runtime),
                images: Arc::clone(&images),
                volumes: Arc::clone(&volumes),
                network: Arc::clone(&network),
                clock,
            };
            let kubelet = Kubelet::new(deps, kcfg)
                .map_err(|e| err_kubelet(format!("init fake kubelet: {e}")))?;
            Ok(KubeletInstance::Fake(
                kubelet,
                FakeKubeletHandles {
                    runtime,
                    images,
                    volumes,
                    network,
                },
            ))
        }
        RuntimeMode::Rt { socket } => {
            let run_dir = socket
                .parent()
                .map_or_else(|| PathBuf::from(DEFAULT_RUN_DIR), Path::to_path_buf);
            let rt_cfg = RtRuntimeConfig {
                socket: socket.clone(),
                run_dir,
                state_dir: config.data_dir.join("kubelet-rt"),
                event_buffer: 1024,
                pod_cgroup_parent: config.rt_pod_cgroup_parent.clone(),
                pod_cgroup_root: config.rt_pod_cgroup_root.clone(),
            };
            let runtime = Arc::new(RtPodRuntime::new(rt_cfg));
            let registry = RegistryConfig {
                insecure_registries: config.insecure_registries.clone(),
                ..RegistryConfig::default()
            };
            let images = Arc::new(
                OciImageService::new(config.data_dir.join("images"), registry)
                    .map_err(|e| err_kubelet(format!("init OCI image service: {e}")))?,
            );
            // Enable memory-backed (`tmpfs`) Secret/token/Memory volumes in production Rt mode.
            let volumes = Arc::new(build_rt_volume_manager(config));
            let cni_cfg = CniRuntimeConfig {
                conf_dir: config.cni.conf_dir.clone(),
                bin_dirs: config.cni.bin_dirs.clone(),
                state_dir: config.data_dir.join("cni"),
                ..CniRuntimeConfig::default()
            };
            let network = Arc::new(CniNetwork::new(CniRuntime::new(cni_cfg)));
            let deps = Deps::<RtKubeletEnvFor<S>> {
                client: Arc::new(loopback),
                runtime,
                images,
                volumes,
                network,
                clock,
            };
            let kubelet = Kubelet::new(deps, kcfg)
                .map_err(|e| err_kubelet(format!("init rt kubelet: {e}")))?;
            Ok(KubeletInstance::Rt(kubelet))
        }
    }
}

async fn wait_node_schedulable<S>(
    client: &AuditingLoopback<S>,
    kubelet: &KubeletInstance<S>,
    node_name: &str,
    timeout: Duration,
    shutdown: &mut ShutdownSignal,
) -> Result<(), ServerError>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let ctx = RequestContext::new(node_controller_identity());
    let deadline = Instant::now() + timeout;
    loop {
        if shutdown.is_triggered() {
            return Err(err_cancelled(
                "startup cancelled while waiting for node readiness",
            ));
        }
        if kubelet.is_healthy_and_published() {
            if let Ok(node) = Box::pin(client.get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            ))
            .await
            {
                if node_is_ready(&node.0) && !node_has_not_ready_taint(&node.0) {
                    return Ok(());
                }
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(err_kubelet(format!(
                "timed out after {}ms waiting for node {node_name:?} to report Ready=True and become schedulable",
                timeout.as_millis()
            )));
        }
        let sleep_for = (deadline - now).min(Duration::from_millis(10));
        // PERF-ALLOW(fast-polling-timer): bounded startup readiness wait
        tokio::select! {
            () = shutdown.cancelled() => {
                return Err(err_cancelled(
                    "startup cancelled while waiting for node readiness",
                ));
            }
            () = tokio::time::sleep(sleep_for) => {}
        }
    }
}
