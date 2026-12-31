//! `SingleNodeServer`, [`ControlPlaneServer`], and [`ServerHandle`]: orchestrates storage
//! (`rk-raft-store`), PKI, HTTPS API + metrics, `ApiPipeline` with full authn,
//! RBAC + node-scoped authz, built-in admission, and complete request-outcome
//! audit, cluster bootstrap, in-process controllers, `rk-scheduler`, and
//! `rk-kubelet` over `AuditingLoopback`.

use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rk_admission::{AdmissionChain, AdmissionConfig, PodSecurityExemptions};
use rk_apf::{ApfConfig, ApfController};
use rk_apiserver::{
    ApiPipeline, ChainAuthenticator, CompactionMetrics, CompactionStats, LoopbackClient,
    PipelineConfig, StorageCommit,
};
use rk_client_api::{
    GetOptions, Identity, NamespaceScope, RequestContext, RkClient,
    USER_AGENT_KUBE_CONTROLLER_MANAGER,
};
use rk_cni::{CniRuntime, CniRuntimeConfig};
#[cfg(feature = "embedded-controllers")]
use rk_controller_manager::ControllerManager;
use rk_controller_manager::{ControllerManagerConfig, ManagerHandle};
use rk_informer::{
    FactoryHandle, InformerConfig, SharedIndexInformer, SharedInformerFactory, ShutdownController,
    ShutdownSignal,
};
#[cfg(feature = "single-node-server")]
use rk_kubelet::KubeletEnv;
use rk_kubelet::adapters::{CniAddGate, CniNetwork, OciImageService};
use rk_kubelet::api::{NodeObj, ServiceObj};
use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::runtime::DEFAULT_RUN_DIR;
use rk_kubelet::volumes::HostVolumeManager;
use rk_kubelet::{Deps, Kubelet, KubeletConfig};
#[cfg(test)]
use rk_raft_store::OpenReport;
use rk_raft_store::ha::HaRaftStore;
use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
use rk_scheduler::{
    DraOptions, PreemptionOptions, Scheduler, SchedulerOptions, VolumeBindingOptions,
};
use rk_store_api::KvStore;
#[cfg(test)]
use rk_wal::{CacheMiss, CacheOutcome, CacheWrite, CheckFailure, ProbeOutcome};
use rk_wal::{Geometry, LinuxStoreConfig, MemStore, ProbeConfig, SyncChoice, SyncMode};
use rustkube_kubelet_rt::{RtPodRuntime, RtRuntimeConfig};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::addons::Addons;
use crate::admission_sync::{
    AdmissionLoadOutcome, load_admission_config_with_mask, run_admission_config_sync_with_mask,
};
use crate::audit::{AuditSink, AuditingAuthorizer, AuditingLoopback};
use crate::authz::{
    AuthorizerSet, BootstrapPhaseGate, BootstrapPlan, CORE_CONTROLLERS, CorednsAddonAuthorizer,
    DefaultServiceCidrReconcilerAuthorizer, KubernetesServiceEndpointsAuthorizer,
    KubernetesSliceReconcilerAuthorizer, MARKER_UPGRADE_PENDING, NodeConfigCreateGuard,
    StartupRbac, USER_CONTROLLER_MANAGER, USER_GARBAGE_COLLECTOR, controller_manager_identity,
    load_rbac_for_startup, load_rbac_snapshot_from_store, node_controller_identity,
    write_bootstrap_marker,
};
use crate::bootstrap::{
    BootstrapOutcome, bootstrap_cluster_with_outcome, run_default_service_cidr_reconciler,
    run_kubernetes_endpoint_slice_reconciler,
};
use crate::component_metrics::{
    ComponentMetricsContext, cleanup_bg_and_listeners, cleanup_listeners, ensure_control_plane,
    reserve_listeners, serve_component_listeners, shutdown_component_listeners,
};
use crate::config::{RuntimeMode, ServerConfig, StorageMode, WalSync};
use crate::controllers::{
    RbacSnapshotPublisher, RbacSnapshotSource, clear_ready_node_not_ready_taint,
    node_has_not_ready_taint, node_is_ready, run_default_sa_controller, run_dra_controllers,
    run_node_controller_with_join, run_rbac_syncer_with_source,
};
use crate::csi::LocalCsi;
use crate::error::{
    ErrorCode, ServerError, err_bootstrap, err_cancelled, err_config, err_kubelet, err_scheduler,
    err_server, err_storage,
};
use crate::ha_server::{
    HA_LEADER_RELEASE_TIMEOUT, HaBringupArgs, HaLeadersShutdown, RbacFreshness, StartupStatus,
    admit_encryption_marker, build_ha_electors, run_ha_bringup,
};
use crate::ha_voter::open_ha_replica_store;
use crate::https::{HttpsHandle, ListenerKind, bind_tcp_listener, serve_https};
use crate::kubelet_env::{
    NodeImageService, NodeKubeletEnv, NodePodNetwork, NodePodRuntime, NodeVolumeManager,
};
use crate::log;
use crate::mvcc_compactor::{spawn_compactor, wal_open_detail};
use crate::node_graph::run_node_graph_feeder;
use crate::node_ipam::SharedIpam;
use crate::node_proxy::{KubeletEndpoint, KubeletEndpointSetup};
use crate::node_stream::NodeRuntime;
use crate::pki::{ClusterPki, acquire_init_lock_cancellable, ensure_private_dir};
use crate::store::{ControlPlaneStore, ServerStore, build_encryption_config};
use crate::volume_controllers::StorageSnapshotSlot;
use rk_controller_manager::csr::run_csr_controller;
use rk_controller_manager::endpointslice::{
    endpointslice_controller_identity, run_endpointslice_controller,
};

/// In-process `RkClient` Loopback transport type used by single-node
/// components (`bootstrap`, controllers, `rk-scheduler`, `rk-kubelet`),
/// wrapped with complete request-outcome auditing and real latency metrics.
#[cfg(feature = "single-node-server")]
pub type SingleNodeLoopback = AuditingLoopback<RaftStore>;

/// In-process `RkClient` Loopback transport type for [`ControlPlaneServer`]
/// (single-node or HA Raft, plain or KMS-encrypted).
pub type ControlPlaneLoopback = AuditingLoopback<ServerStore>;

/// Production kubelet environment (`rustkube-rt` + `rustkube-oci` + `HostVolumeManager` + `rk-cni`).
#[cfg(feature = "single-node-server")]
#[derive(Debug)]
pub struct RtKubeletEnv;

#[cfg(feature = "single-node-server")]
impl KubeletEnv for RtKubeletEnv {
    type Client = SingleNodeLoopback;
    type Runtime = RtPodRuntime;
    type Images = OciImageService;
    type Volumes = HostVolumeManager;
    type Network = CniNetwork;
}

/// Hermetic in-memory kubelet environment (`FakeRuntime` + `FakeImages` + `FakeVolumes` + `FakeNetwork`).
#[cfg(feature = "single-node-server")]
#[derive(Debug)]
pub struct FakeKubeletEnv;

#[cfg(feature = "single-node-server")]
impl KubeletEnv for FakeKubeletEnv {
    type Client = SingleNodeLoopback;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

/// Opt-in CRI kubelet environment (`--features cri`, [`RuntimeMode::Cri`]):
/// `rustkube-cri-client`'s `CriPodRuntime` + `rustkube-oci` + `HostVolumeManager`
/// + the runtime-owned pod network.
#[cfg(all(feature = "cri", feature = "single-node-server"))]
#[derive(Debug)]
pub struct CriKubeletEnv;

#[cfg(all(feature = "cri", feature = "single-node-server"))]
impl KubeletEnv for CriKubeletEnv {
    type Client = SingleNodeLoopback;
    type Runtime = rustkube_cri_client::CriPodRuntime;
    type Images = OciImageService;
    type Volumes = HostVolumeManager;
    type Network = crate::cri::CriRuntimeNetwork;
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
    /// Shared kubelet Pod/status lookup (also held by `NodeLogBackend`).
    pub pods: rk_kubelet::KubeletPodLookup,
}

struct KubeletInstance<S: ControlPlaneStore>
where
    S::Watch: 'static,
{
    kubelet: Kubelet<NodeKubeletEnv<S::RuntimeClient>>,
    fake: Option<FakeKubeletHandles>,
}

impl<S: ControlPlaneStore> KubeletInstance<S>
where
    S::Watch: 'static,
{
    /// The kubelet's node health inputs.
    fn health(&self) -> &Arc<rk_kubelet::node::NodeHealth> {
        self.kubelet.health()
    }

    #[cfg(target_os = "linux")]
    fn lease(&self) -> &rk_kubelet::lease::LeaseController {
        self.kubelet.lease()
    }

    async fn start(&self) -> Result<(), ServerError> {
        Box::pin(self.kubelet.start())
            .await
            .map_err(|e| err_kubelet(format!("start kubelet: {e}")))
    }

    async fn shutdown(&self) {
        self.kubelet.shutdown().await;
    }

    /// [`Self::shutdown`], then — when the node runtime this process owns is
    /// about to be stopped (`--stop-runtime-on-exit`, or it died) — tears every pod's runtime
    /// state down through the still-running runtime and CNI plugins
    /// ([`Kubelet::teardown_all_pods_for_shutdown`]; Pod objects are kept).
    async fn stop(&self, owns_runtime: bool) -> Result<(), ServerError> {
        self.shutdown().await;
        if !owns_runtime {
            return Ok(());
        }
        self.kubelet
            .teardown_all_pods_for_shutdown()
            .await
            .map(|_n| ())
            .map_err(|e| err_kubelet(format!("tear down pods of the owned runtime: {e}")))
    }

    fn service_informer(&self) -> Option<SharedIndexInformer<ServiceObj>> {
        self.kubelet.service_informer()
    }

    /// Arms graceful node shutdown over systemd-logind for a real runtime
    /// (never the fake one). `release_after_drain == false` (the server owns
    /// a managed runtime): the inhibitor lock is kept until the server has
    /// fully stopped that runtime too (`entry.rs`), and the announcements
    /// stay observable after the kubelet stopped
    /// ([`crate::host_shutdown::tee`], F-179).
    fn arm_node_shutdown(&self, release_after_drain: bool) -> ArmedNodeShutdown {
        #[cfg(target_os = "linux")]
        {
            let logind = |cfg: &rk_kubelet::KubeletConfig| {
                let source: Box<dyn rk_kubelet::node_shutdown::ShutdownSource> =
                    Box::new(rk_kubelet::logind::LogindShutdownSource::new(
                        rk_kubelet::logind::LogindOptions::for_budget(cfg.node_shutdown.total()),
                    ));
                if release_after_drain {
                    (source, None)
                } else {
                    let (source, host) = crate::host_shutdown::tee(source);
                    (source, Some(host))
                }
            };
            let (handle, host) = if self.fake.is_some() {
                (None, None)
            } else {
                let (source, host) = logind(self.kubelet.config());
                (
                    self.kubelet
                        .start_node_shutdown(source, release_after_drain),
                    host,
                )
            };
            // Without a manager (grace period 0) nothing is announced.
            let host = host.filter(|_| handle.is_some());
            (handle, host)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = release_after_drain;
            (None, None)
        }
    }

    /// [`ServerHandle::arm_fake_node_shutdown`].
    fn arm_fake_node_shutdown(
        &self,
        source: Box<dyn rk_kubelet::node_shutdown::ShutdownSource>,
    ) -> Option<rk_kubelet::node_shutdown::NodeShutdownHandle> {
        if self.fake.is_some() {
            self.kubelet.start_node_shutdown(source, true)
        } else {
            None
        }
    }

    fn fake_handles(&self) -> Option<&FakeKubeletHandles> {
        self.fake.as_ref()
    }

    /// Returns `true` only when THIS kubelet process currently observes healthy
    /// runtime & network AND has committed at least one fresh `nodes/status`
    /// update reporting Ready=True (preventing stale persisted `Ready=True` from
    /// an earlier run from falsely satisfying readiness).
    fn is_healthy_and_published(&self) -> bool {
        self.readiness_blocker().is_none()
    }

    /// Why [`Self::is_healthy_and_published`] is `false` (the first unmet
    /// condition, as a diagnosis code plus a sentence), or `None` when it is
    /// `true`; feeds the startup node-readiness timeout.
    fn readiness_blocker(&self) -> Option<(ErrorCode, &'static str)> {
        let h = self.kubelet.health().snapshot();
        let updates = self.kubelet.stats().node_status_updates;
        let published = self.kubelet.last_published_ready();
        if !h.runtime_ready {
            Some((
                ErrorCode::RuntimeNotReady,
                "the kubelet cannot reach a ready container runtime",
            ))
        } else if !h.network_ready {
            Some((
                ErrorCode::NetworkNotReady,
                "the kubelet reports the pod network (CNI) is not ready",
            ))
        } else if updates == 0 {
            Some((
                ErrorCode::NodeNotReady,
                "the kubelet has not published a node status yet",
            ))
        } else if !published {
            Some((
                ErrorCode::NodeNotReady,
                "the kubelet's last published node status was not Ready",
            ))
        } else {
            None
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
    let local = LocalCsi::open(config);
    build_rt_volume_manager_with(config, &local)
}

/// [`build_rt_volume_manager`] using the same driver as the in-process provisioner.
#[must_use]
pub fn build_rt_volume_manager_with(config: &ServerConfig, local: &LocalCsi) -> HostVolumeManager {
    let kcfg = build_kubelet_config(config, None, 0);
    let volumes = HostVolumeManager::new(&kcfg.root_dir, true)
        .with_volume_plugin_dir(&kcfg.volume_plugin_dir);
    if matches!(local, LocalCsi::Disabled) {
        return volumes;
    }
    let (host, _) = crate::csi::node_csi_host_with(local, &kcfg.root_dir, &config.node_name);
    volumes.with_csi(host)
}

/// [`build_rt_volume_manager_with`] with synced `CSINode` and DRA registry.
fn build_rt_volume_manager_synced<S>(
    config: &ServerConfig,
    local: &LocalCsi,
    loopback: AuditingLoopback<S>,
) -> Result<(HostVolumeManager, Option<rk_csi_node::DraPluginRegistry>), ServerError>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let kcfg = build_kubelet_config(config, None, 0);
    let volumes = HostVolumeManager::new(&kcfg.root_dir, true)
        .with_volume_plugin_dir(&kcfg.volume_plugin_dir);
    let (host, dra) = crate::csi::node_kubelet_csi_host_synced_with_dra(
        local,
        &kcfg.root_dir,
        &config.data_dir,
        &config.node_name,
        loopback,
    )
    .map_err(err_config)?;
    Ok((volumes.with_csi(host), dra))
}

/// Spawns the in-process `local.csi.rustkube.io` / `rancher.io/local-path`
/// provisioner ([`crate::csi_provisioner`]) when the built-in driver is open.
fn spawn_local_csi_provisioner<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    local: &LocalCsi,
    bg_signal: &ShutdownSignal,
) -> Option<JoinHandle<()>>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let driver = local.driver()?.clone();
    Some(tokio::spawn(
        crate::csi_provisioner::run_local_csi_provisioner(
            S::wrap_runtime_client(loopback.clone()),
            driver,
            config.node_name.clone(),
            bg_signal.clone(),
        ),
    ))
}

/// Single-node RustKube server entry point (plain [`RaftStore`]).
#[cfg(feature = "single-node-server")]
#[derive(Debug)]
pub struct SingleNodeServer;

/// Unified RustKube control-plane server entry point supporting single-node
/// (`--single-node`), control-plane-only (`--disable-agent`), `rk-crypto-kms`
/// Secrets encryption at rest (`--kms-*`), and 3-voter HA consensus over
/// `HaRaftStore` (`--ha-cluster` / `--node-id` + `--initial-cluster`).
#[derive(Debug)]
pub struct ControlPlaneServer;

/// [`ServerHandle::node_shutdown`] plus, with a managed runtime,
/// [`ServerHandle::host_shutdown`].
type ArmedNodeShutdown = (
    Option<rk_kubelet::node_shutdown::NodeShutdownHandle>,
    Option<crate::host_shutdown::HostShutdownWatch>,
);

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
    compaction_metrics: Arc<CompactionMetrics>,
    rbac_syncer_healthy: Arc<AtomicBool>,
    admission_syncer_healthy: Arc<AtomicBool>,
    bootstrap_reconciled: Arc<AtomicBool>,
    bootstrap_gate: BootstrapPhaseGate,
    controllers_leading: Arc<AtomicBool>,
    scheduler_leading: Arc<AtomicBool>,
    api_https: HttpsHandle,
    metrics_https: Option<HttpsHandle>,
    /// Loopback HTTPS controller-manager `/metrics` listener (`--controller-manager-port`).
    controller_manager_https: Option<HttpsHandle>,
    /// Loopback HTTPS scheduler `/metrics` listener (`--scheduler-port`).
    scheduler_https: Option<HttpsHandle>,
    kubelet: Option<Arc<KubeletInstance<S>>>,
    /// The node's kubelet HTTPS endpoint (logs, exec, attach, port-forward,
    /// `nodes/proxy`), dialed by the API server's node proxy (`None` under
    /// `--disable-agent`).
    kubelet_endpoint: Option<KubeletEndpoint>,
    /// `--spawn-runtime --stop-runtime-on-exit` (or a managed runtime that
    /// died, see [`Self::shutdown_tearing_down_pods`]): the node runtime is
    /// stopped right after this server, so shutdown tears every pod's
    /// sandbox down first. By default the managed runtime is detached from
    /// instead and every pod keeps running.
    owns_runtime: bool,
    /// Graceful node shutdown (`--shutdown-grace-period`; `None` when off,
    /// without a kubelet, or with the fake runtime).
    node_shutdown: Option<rk_kubelet::node_shutdown::NodeShutdownHandle>,
    /// The host's shutdown announcements after the kubelet stopped (managed
    /// runtime only; F-179).
    host_shutdown: Option<crate::host_shutdown::HostShutdownWatch>,
    bg_shutdown: ShutdownController,
    /// HA-only shutdown handle for the controller-manager and scheduler Lease
    /// electors, cancelled before [`step_down_ha_leader`].
    ha_leaders: Option<HaLeadersShutdown>,
    bg_tasks: Vec<JoinHandle<()>>,
    /// In-process add-ons (`rk-controller-manager`, `rk-proxy`).
    addons: Addons<S>,
    /// The built-in `local.csi.rustkube.io` driver shared by the kubelet's
    /// CSI host and the in-process provisioner.
    local_csi: LocalCsi,
    /// Degraded-boot background bringup (cancel + task returning its spawned
    /// tasks and the add-ons it started).
    bringup: Option<(ShutdownController, JoinHandle<BringupOutput<S>>)>,
    /// Shared `Service` (and optional `EndpointSlice`) informer factory shared
    /// across the in-process kubelet and optional `rk-dns-wire` server.
    shared_service_informers: Option<SharedServiceInformerGuard<S>>,
    /// Optional in-process `rk-dns-wire` cluster DNS server (`--dns-mode=in-process`).
    #[cfg(unix)]
    in_process_dns: Option<crate::dns::InProcessDnsHandle>,
    /// Live per-component health tracker (`scheduler`, `controller-manager`, `etcd-0`).
    component_health: Arc<ComponentHealthTracker>,
}

/// What a degraded-boot bringup hands back to [`ServerHandle::shutdown`].
struct BringupOutput<S: ControlPlaneStore>
where
    S::Watch: 'static,
{
    tasks: Vec<JoinHandle<()>>,
    addons: Addons<S>,
    shared_service_informers: Option<SharedServiceInformerGuard<S>>,
    #[cfg(unix)]
    in_process_dns: Option<crate::dns::InProcessDnsHandle>,
}

impl<S: ControlPlaneStore> BringupOutput<S>
where
    S::Watch: 'static,
{
    fn empty(tasks: Vec<JoinHandle<()>>, addons: Addons<S>) -> Self {
        Self {
            tasks,
            addons,
            shared_service_informers: None,
            #[cfg(unix)]
            in_process_dns: None,
        }
    }
}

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

#[cfg(feature = "single-node-server")]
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
        crate::csi::check_startup_csi_preflight(&config)?;
        crate::pod_overlay::check_startup_port(&config)?;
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
        crate::csi::check_startup_csi_preflight(&config)?;
        crate::pod_overlay::check_startup_port(&config)?;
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
    install_process_sinks();
    let owns_runtime = config.tears_down_pods_on_stop();
    let disable_agent = config.disable_agent;

    // RC16FC-07-A2-1 / R3-4: without rk-proxy this run cannot reconcile a
    // table a previous run kept; retire it before serving anything (the
    // degraded path below returns its handle without ever starting the
    // add-ons), failing the start closed.
    if let Err(e) = crate::addons::retire_disabled_proxy_table(&config) {
        shutdown_store(store).await;
        return Err(e);
    }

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
        internal_controllers: controller_authz,
        internal_bootstrap: bootstrap_authz,
        node_graph,
    } = match crate::authz::build_authorizer_with_options(
        store.clone(),
        config.node_name.clone(),
        Arc::clone(&rbac_syncer_healthy),
        Arc::clone(&bootstrap_reconciled),
        agent_join,
        config.csr_controller_config().is_some(),
        config.effective_authorization_modes(),
        config.auth_audit_files.authorization_config.as_deref(),
        config
            .auth_audit_files
            .authorization_webhook_config_file
            .as_deref(),
    ) {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let (audit, audit_webhook) = match crate::external_auth::build_audit_sink_with_webhook(&config)
    {
        Ok(pair) => pair,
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
    let sa_issuer = match pki.service_account_token_authenticator_for(
        &config.service_account_issuers,
        config.service_account_jwks_uri.as_deref(),
    ) {
        Ok(i) => i,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let webhook_identity = match pki.webhook_client_identity(&config) {
        Ok(id) => id,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    // `apiextensions.k8s.io/v1` CustomResourceDefinitions and the custom
    // resources they declare, `resource.k8s.io/v1` (DRA), the two storage-less
    // legacy core resources (`bindings` and the deprecated `componentstatuses`),
    // the aggregation layer (`apiregistration.k8s.io/v1`: APIService storage +
    // discovery, the remote-APIService proxy with front-proxy client
    // certificate + `X-Remote-*` headers, and the
    // `kube-system/extension-apiserver-authentication` ConfigMap over the
    // persistent front-proxy PKI), and built-in `metrics.k8s.io/v1beta1`
    // (`node_metrics`) are served by the EXTERNAL pipeline only (bootstrap
    // never touches them).
    let metrics_api = config
        .enable_metrics_api
        .then(crate::node_metrics::metrics_api);
    let service_alloc = config.service_alloc_config();
    let controllers_enabled = config.enable_controllers;
    let component_health = Arc::new(ComponentHealthTracker::new(controllers_enabled));
    component_health.mark_etcd_running();
    // Live API Priority and Fairness: compiled from the stored
    // `flowcontrol.apiserver.k8s.io/v1` objects (bootstrap-maintained
    // below) and enforced by the API HTTPS listener.
    let apf = Arc::new(ApfController::with_bootstrap(ApfConfig::default()));
    let (external_admission_cfg, dynamic_admission_mask) = match config.resolved_admission_config()
    {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let pipeline = Arc::new_cyclic(|this: &std::sync::Weak<ApiPipeline<St>>| {
        let this = this.clone();
        let health = Arc::clone(&component_health);
        let mut external = new_pipeline_with_admission(
            &store,
            service_alloc,
            audited_authz,
            external_admission_cfg.clone(),
            config.event_ttl,
        )
        .with_watch_cache_max_bytes(config.memory_profile.watch_frame_cache_max_bytes())
        // F-225: the legacy-token last-used stamp is the server's own write;
        // upstream issues it through its audited loopback client.
        .with_internal_write_audit(Arc::clone(&audit) as Arc<dyn rk_apiserver::InternalWriteAudit>)
        // Read-your-writes RBAC (F-089): a committed RBAC write through this
        // pipeline is published into the live snapshot before the next request
        // is authorized (`ensure_rbac_fresh`), instead of waiting for the
        // watch-fed syncer — a grant answers 200 and, the security-relevant
        // half, a revocation answers 403 on the very next request. Both
        // publishers order against the store's one revision watermark.
        .with_rbac_snapshot_store(Arc::clone(&snapshot_store))
        // F-157: the reserved worker settings, on the decoded create name.
        .with_admission_plugin(Arc::new(NodeConfigCreateGuard))
        .with_auth_apis()
        .with_token_issuer(Arc::clone(&sa_issuer))
        .with_flowcontrol(Arc::clone(&apf))
        .with_webhook_options(rk_apiserver::WebhookOptions {
            client_identity: Some(webhook_identity),
            ..rk_apiserver::WebhookOptions::default()
        })
        .with_crds()
        .with_dynamic_resources()
        .with_resource_v1beta2(config.resource_v1beta2)
        .with_legacy_core_apis(Arc::new(move || {
            let store_fenced = this.upgrade().map(|p| p.store().is_fenced());
            health.snapshot(store_fenced)
        }));
        // Install the aggregation layer BEFORE the built-in metrics API so
        // `v1beta1.metrics.k8s.io` registers as a local `onstart` APIService
        // that a user APIService (metrics-server) can take over — and hand
        // back by deleting it.
        if config.enable_aggregation {
            let mut agg_cfg = pki
                .aggregation_config()
                .with_resync_interval(AGGREGATION_RESYNC_INTERVAL)
                .with_allow_insecure_skip_tls_verify(config.allow_insecure_apiservice_tls);
            if let Some(resolver) = &config.aggregation_resolver {
                agg_cfg.resolver = Arc::clone(resolver);
            }
            external = external.with_aggregation(agg_cfg);
        }
        if let Some(api) = &metrics_api {
            external = external.with_metrics_api(Arc::clone(api));
        }
        external
    });
    // The local node's source is installed at once; the background task
    // (`spawn_metrics_node_sources`) adds every other Node's kubelet (F-173).
    if let Some(api) = &metrics_api {
        if !disable_agent {
            api.set_sources(vec![local_node_metrics_source(&config, &pipeline)]);
        }
    }
    // Keep `/readyz` returning 503 throughout startup until bootstrap, RBAC,
    // kubelet health, and Node Ready=True all succeed.
    pipeline.mark_not_ready();
    // `strategy: Webhook` CRD conversion, as in a stock kube-apiserver:
    // without this transport every cross-version read or write of such a
    // CRD's objects (and any `Webhook` CRD whose storage version differs
    // from the requested one) fails closed with 500. Calls go through the
    // pipeline's webhook destination policy (strict `caBundle` TLS).
    if let Err(e) = pipeline.enable_conversion_webhooks() {
        shutdown_store(store).await;
        return Err(err_server(format!("enable CRD conversion webhooks: {e}")));
    }
    let external_loopback = AuditingLoopback::new(
        LoopbackClient::new(Arc::clone(&pipeline)),
        Arc::clone(&audit),
    );
    let loopback =
        if config.effective_authorization_modes() == crate::config::DEFAULT_AUTHORIZATION_MODES {
            external_loopback.clone()
        } else {
            // External `--authorization-mode` (e.g. `AlwaysDeny` or `RBAC,AlwaysAllow`)
            // must not break or widen long-running in-process controllers: give them
            // a dedicated Node+RBAC pipeline (no bootstrap phase gate) over the same store.
            let ctrl_pipeline = Arc::new(
                new_pipeline_with_admission(
                    &store,
                    service_alloc,
                    AuditingAuthorizer::new(controller_authz, Arc::clone(&audit)),
                    external_admission_cfg.clone(),
                    config.event_ttl,
                )
                .with_internal_write_audit(
                    Arc::clone(&audit) as Arc<dyn rk_apiserver::InternalWriteAudit>
                )
                .with_rbac_snapshot_store(Arc::clone(&snapshot_store))
                .with_admission_plugin(Arc::new(NodeConfigCreateGuard))
                .with_auth_apis()
                .with_token_issuer(Arc::clone(&sa_issuer))
                .with_crds()
                .with_dynamic_resources()
                .with_resource_v1beta2(config.resource_v1beta2)
                .with_shared_runtime(pipeline.as_ref()),
            );
            AuditingLoopback::new(LoopbackClient::new(ctrl_pipeline), Arc::clone(&audit))
        };
    // INTERNAL bootstrap pipeline over the SAME store (cross-pipeline write
    // safety comes from conditional `batch_txn`s): the ONLY holder of the
    // bootstrap authorizer, reachable solely through this in-process
    // `Loopback` (never handed to an HTTPS listener or exposed on the handle).
    let bootstrap_pipeline = Arc::new(new_pipeline(
        &store,
        service_alloc,
        AuditingAuthorizer::new(bootstrap_authz, Arc::clone(&audit)),
        &config.psa_exemptions,
        config.event_ttl,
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
        Ok(StartupRbac::Loaded(persisted_rbac, plan, _rev)) => {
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
    // Upstream builds the ServiceAccount issuer discovery `jwks_uri` from
    // `c.Generic.ExternalAddress` (`pkg/controlplane/apiserver/server.go:103`,
    // `staging/src/k8s.io/apiserver/pkg/server/config.go:730-740`) only when
    // `--service-account-jwks-uri` is unset (`openidmetadata.go:143-182`).
    // If building the default JWKS URL fails, upstream logs the error and
    // skips installing the OIDC endpoints without aborting startup
    // (`pkg/controlplane/apiserver/server.go:109-129`).
    if !sa_issuer.has_explicit_jwks_uri() {
        let external_address = config.external_address(actual_addr.port());
        if let Err(e) = sa_issuer.set_external_address(&external_address) {
            let msg = format!(
                "warning: could not construct ServiceAccountIssuerDiscovery default jwks_uri \
                 from external address {external_address:?} (OIDC endpoints disabled): {e}\n"
            );
            let _ignored = std::io::Write::write_all(&mut std::io::stderr().lock(), msg.as_bytes());
        }
    }
    pipeline
        .catalog()
        .set_oidc_discovery(sa_issuer.oidc_discovery().is_some());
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
    let storage_snapshot = StorageSnapshotSlot::new();
    let (controller_manager_listener, scheduler_listener) = match reserve_listeners(&config).await {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    // The kubelet endpoint's socket too: its port is published with the Node
    // (skipped when `--disable-agent` is set).
    let kubelet_listeners = if disable_agent {
        None
    } else {
        let streaming = match crate::node_proxy::reserve(&config).await {
            Ok(l) => l,
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        };
        let healthz = match crate::kubelet_healthz::reserve(config.healthz_port).await {
            Ok(l) => l,
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        };
        let read_only = match crate::kubelet_readonly::reserve(config.read_only_port).await {
            Ok(l) => l,
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        };
        Some((streaming, healthz, read_only))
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

    // Reload persisted CRDs (and resume interrupted CRD finalizations)
    // before any HTTPS accept. A failure does not abort startup: custom
    // resources and discovery answer `503` and the load is retried by
    // the next request, while built-in resources stay served.
    let _retried_lazily = pipeline.load_crds().await;

    // Refresh SnapshotStore atomically from storage at ONE single consistent revision
    // so persisted RBAC (including restrictions and deletions) is 100% authoritative.
    // A corrupt entry keeps `degraded_rbac` (empty snapshot, fail closed).
    let degraded_rbac = if boot_degraded {
        true
    } else {
        match load_rbac_for_startup(&store).await {
            Ok(StartupRbac::Loaded(authoritative_rbac, _, _)) => {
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

    // 6b. Install the persisted `admissionregistration.k8s.io/v1`
    //     configuration (admission policies + webhooks) into the external
    //     pipeline BEFORE any HTTPS accept: the first external request is
    //     already admitted under it. If ANY stored object fails to decode,
    //     NO partial snapshot is published and the server boots DEGRADED
    //     (`/readyz` 503) until `run_admission_config_sync` (step 8)
    //     decodes a complete usable snapshot cleanly.
    let degraded_admission =
        match load_admission_config_with_mask(&store, pipeline.as_ref(), dynamic_admission_mask)
            .await
        {
            Ok(AdmissionLoadOutcome::Loaded) => false,
            Ok(AdmissionLoadOutcome::Corrupt(_)) => true,
            Err(e) => {
                shutdown_store(store).await;
                return Err(err_storage(format!("load admission configuration: {e}")));
            }
        };
    let admission_syncer_healthy = Arc::new(AtomicBool::new(!degraded_admission));

    // 6c. Initialize any pre-existing ResourceQuotas whose `spec.hard` is
    //     populated while `status.hard` is empty (e.g. after an upgrade or
    //     restart) before accepting external HTTPS traffic. On-demand
    //     reconciliation inside `ApiPipeline::quota_charge` also enforces
    //     any quota that failed or arrived later.
    if let Err(e) = Box::pin(pipeline.reconcile_uninitialized_quotas()).await {
        let mut stderr = std::io::stderr().lock();
        let _ignored = std::io::Write::write_fmt(
            &mut stderr,
            format_args!("warning: startup ResourceQuota reconciliation failed: {e}\n"),
        );
    }

    // 7. Write admin.kubeconfig (0600, validated) and ONLY NOW start accepting external HTTPS.
    let server_url = format!("https://{}", config.server_authority(actual_addr.port()));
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
        .csr_controller_config()
        .map(|_| pki.signing_ca())
        .transpose()
    {
        Ok(ca) => ca,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let (authn_chain, extra_client_cas) =
        match pki.build_external_authn(&config, sa_issuer, bootstrap_tokens) {
            Ok(pair) => pair,
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        };
    let crate::external_auth::ExternalAuthSetup {
        authn_chain,
        oidc_chain,
        token_webhook,
        anonymous_conditions,
    } = match crate::external_auth::apply_external_auth_config(&config, authn_chain) {
        Ok(setup) => setup,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let bound_source: Arc<dyn rk_apiserver::BoundObjectSource> =
        Arc::clone(&pipeline) as Arc<dyn rk_apiserver::BoundObjectSource>;
    let chain_authn = Arc::new(ChainAuthenticator::new(authn_chain, bound_source));
    pipeline.set_token_authenticator(chain_authn.authenticator_chain());
    let authn = crate::external_auth::wrap_authenticator(chain_authn, token_webhook);
    pipeline.set_token_reviewer(Arc::downgrade(&authn));

    // Connect subresources (`pods/{log,exec,attach,portforward,proxy}`,
    // `services/proxy`, `nodes/proxy`): the API listener relays them to the
    // pod's node, whose kubelet endpoint starts with the kubelet (see
    // `node_proxy`), and discovery / OpenAPI advertise them.
    let node_proxy = match crate::node_proxy::build_node_proxy(&pki, &config) {
        Ok(p) => p,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let kubelet_setup = match kubelet_listeners {
        Some((listener, healthz_listener, read_only_listener)) => match KubeletEndpointSetup::new(
            &config,
            &pki,
            listener,
            healthz_listener,
            read_only_listener,
            Arc::clone(&authn),
            Arc::clone(&metrics_authz),
        ) {
            Ok(s) => Some(s),
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        },
        None => None,
    };
    pipeline.catalog().set_connect_subresources(true);

    // Maintain the bootstrap FlowSchemas / PriorityLevelConfigurations
    // and load them into APF before opening HTTPS, so the server never
    // admits tracked traffic under bootstrap placeholder UIDs or policy.
    let init_apf = tokio::select! {
        () = shutdown.cancelled() => {
            Err(err_cancelled("startup cancelled during APF policy load"))
        }
        res = Box::pin(pipeline.flowcontrol_pass(true)) => {
            res.map_err(|e| err_server(format!("initial APF policy load: {}", e.status().message)))
        }
    };
    if let Err(e) = init_apf {
        shutdown_store(store).await;
        return Err(e);
    }

    let api_https = match serve_https(
        api_listener,
        actual_addr,
        pki.tls_config_with_extra_client_cas(&extra_client_cas),
        Arc::clone(&pipeline),
        Arc::clone(&authn),
        Arc::clone(&metrics_authz),
        Arc::clone(&audit),
        Arc::clone(&rbac_authoritative),
        Arc::clone(&rbac_syncer_healthy),
        store.ha_store().cloned(),
        None,
        None,
        Arc::clone(&admission_syncer_healthy),
        ListenerKind::api(&config),
        Some(node_proxy),
        Some(Arc::clone(&apf)),
        crate::https::ScrapeConfig::with_storage_dir(config.store_dir())
            .with_memory_profile(config.memory_profile),
        anonymous_conditions.clone(),
    ) {
        Ok(h) => {
            log::info("apiserver", "started", format!("addr={actual_addr}"));
            h
        }
        Err(e) => {
            log::error(
                "apiserver",
                "start_failed",
                format!("error={}", log::quote_value(&e.to_string())),
            );
            shutdown_store(store).await;
            return Err(e);
        }
    };

    let metrics_https = match metrics_listener {
        Some((ml, maddr)) => match serve_https(
            ml,
            maddr,
            pki.tls_config_with_extra_client_cas(&extra_client_cas),
            Arc::clone(&pipeline),
            Arc::clone(&authn),
            Arc::clone(&metrics_authz),
            Arc::clone(&audit),
            Arc::clone(&rbac_authoritative),
            Arc::clone(&rbac_syncer_healthy),
            store.ha_store().cloned(),
            None,
            None,
            Arc::clone(&admission_syncer_healthy),
            ListenerKind::Metrics,
            None,
            None,
            crate::https::ScrapeConfig::with_storage_dir(config.store_dir())
                .with_memory_profile(config.memory_profile),
            anonymous_conditions.clone(),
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
    // `VolumeBinding` + `NodeVolumeLimits` (rk-controllers-storage): the
    // server serves `storage.k8s.io/v1`, so a pod's claims are matched
    // against PV node affinity, and `WaitForFirstConsumer` claims are
    // bound to the selected node in PreBind (completed by the in-process
    // PV binder) before the pod is bound.
    // Both default-on upstream plugins run under the bootstrap
    // `system:kube-scheduler` role: DefaultPreemption (PDB-aware; pod
    // priority comes from the Priority admission plugin, the role grants
    // nothing on `priorityclasses`) and DynamicResources.
    // The built-in CSI driver, opened once (crash recovery included) and
    // shared by the kubelet's CSI host and the in-process provisioner.
    let local_csi = LocalCsi::open(&config);
    if let LocalCsi::Failed(why) = &local_csi {
        log::warn(
            "csi-local",
            "startup_refused",
            format!("reason={}", log::quote_value(why)),
        );
    }
    let sched_opts = SchedulerOptions {
        allowed_node: (!agent_join && !disable_agent).then(|| config.node_name.clone()),
        volume_binding: Some(VolumeBindingOptions::default()),
        preemption: Some(PreemptionOptions {
            watch_pdbs: true,
            watch_priority_classes: false,
        }),
        dra: Some(DraOptions::default()),
        ..SchedulerOptions::default()
    };
    let scheduler = match Scheduler::new(St::wrap_runtime_client(loopback.clone()), sched_opts) {
        Ok(s) => s,
        Err(e) => {
            cleanup_listeners(api_https, metrics_https, store).await;
            return Err(err_scheduler(format!("configure scheduler: {e}")));
        }
    };
    let rbac_source = make_rbac_source(&store);
    let rbac_publisher = Arc::new(RbacSnapshotPublisher::new(snapshot_store));
    let (rbac_ready_tx, rbac_ready_rx) = oneshot::channel();
    let (admission_ready_tx, admission_ready_rx) = oneshot::channel();
    let (node_init_tx, node_init_rx) = oneshot::channel();
    let bg_shutdown = ShutdownController::new();
    let compaction_metrics = Arc::new(CompactionMetrics::new());
    let mut bg_tasks = vec![tokio::spawn(run_rbac_syncer_with_source(
        store.clone(),
        rbac_source,
        Arc::clone(&rbac_publisher),
        Arc::clone(&rbac_syncer_healthy),
        Some(rbac_ready_tx),
        bg_shutdown.signal(),
    ))];
    crate::external_auth::spawn_background_tasks(
        &mut bg_tasks,
        audit_webhook,
        oidc_chain,
        &bg_shutdown,
    );
    bg_tasks.push(tokio::spawn(run_admission_config_sync_with_mask(
        store.clone(),
        Arc::clone(&pipeline),
        Arc::clone(&admission_syncer_healthy),
        Some(admission_ready_tx),
        bg_shutdown.signal(),
        dynamic_admission_mask,
    )));
    // Built here, not held from the early install above: nothing new lives
    // across the start future's awaits (`large_futures`).
    bg_tasks.extend(spawn_metrics_node_sources(
        metrics_api.as_ref(),
        &pipeline,
        (!disable_agent).then(|| local_node_metrics_source(&config, &pipeline)),
        &pki,
        config.allow_loopback_kubelet_metrics,
        bg_shutdown.signal(),
    ));
    let node_graph_sig = bg_shutdown.signal();
    let node_graph_store = store.clone();
    bg_tasks.push(tokio::spawn(async move {
        log::info("node-graph-feeder", "started", "");
        run_node_graph_feeder(node_graph_store, node_graph, node_graph_sig).await;
        log::info("node-graph-feeder", "stopped", "");
    }));
    if config.compaction.is_enabled() {
        bg_tasks.push(spawn_compactor(
            store.clone(),
            config.compaction,
            Arc::clone(&compaction_metrics),
            bg_shutdown.signal(),
        ));
    }
    bg_tasks.extend(crate::snapshot_scheduler::spawn_snapshot_scheduler(
        store.clone(),
        &config.snapshot_schedule,
        &config.data_dir,
        bg_shutdown.signal(),
    ));
    bg_tasks.extend(crate::mvcc_stats::spawn_if_enabled(
        &store,
        bg_shutdown.signal(),
    ));
    if bootstrap_outcome.needs_slice_follow_up() {
        let pending = bootstrap_outcome.pending_kubernetes_slice;
        let slice_loopback = kubernetes_slice_reconciler_loopback_shared(&loopback, &audit);
        // F-252: the per-port slice clean-up retry runs on the existing
        // endpoints loopback (exact owned-slice `list` + canonical deletes).
        let cleanup_loopback = kubernetes_service_endpoints_loopback_shared(&loopback, &audit);
        let slice_store = store.clone();
        let slice_sig = bg_shutdown.signal();
        bg_tasks.push(tokio::spawn(async move {
            log::info("kubernetes-slice-reconciler", "started", "");
            Box::pin(run_kubernetes_endpoint_slice_reconciler(
                slice_store,
                slice_loopback,
                cleanup_loopback,
                pending,
                slice_sig,
            ))
            .await;
            log::info("kubernetes-slice-reconciler", "stopped", "");
        }));
    }
    if !degraded_rbac {
        let cidr_loopback = default_service_cidr_reconciler_loopback(&loopback, &audit);
        bg_tasks.push(tokio::spawn(run_default_service_cidr_reconciler(
            store.clone(),
            cidr_loopback,
            config.default_service_cidrs(),
            bg_shutdown.signal(),
        )));
    }
    // Aggregation controllers (upstream `autoregister` +
    // `AvailableConditionController` + `ClusterAuthenticationTrustController`):
    // local APIServices registered, remote ones health-checked over verified
    // mTLS (`Available`), routes and merged discovery published, and the
    // extension authentication ConfigMap kept current.
    if config.enable_aggregation {
        bg_tasks.push(spawn_aggregation_controller(
            Arc::clone(&pipeline),
            bg_shutdown.signal(),
        ));
    }
    bg_tasks.push(tokio::spawn(run_flowcontrol(
        Arc::clone(&pipeline),
        bg_shutdown.signal(),
    )));
    bg_tasks.push(tokio::spawn(run_legacy_token_tracking_controller(
        Arc::clone(&pipeline),
        bg_shutdown.signal(),
    )));
    // The reserved control-plane node name is part of the controller's
    // config from its very first reconcile, so a bootstrap CSR for it is
    // Denied even if it was created before the local Node registers.
    if let (Some(ca), Some(csr_cfg)) = (csr_ca, config.csr_controller_config()) {
        let csr_loopback = St::wrap_runtime_client(loopback.clone());
        let csr_sig = bg_shutdown.signal();
        bg_tasks.push(tokio::spawn(async move {
            log::info("csr-controller", "started", "");
            Box::pin(run_csr_controller(csr_loopback, ca, csr_cfg, None, csr_sig)).await;
            log::info("csr-controller", "stopped", "");
        }));
    }
    // Agent-join mode: joined workers' `rk-proxy` programs Services from
    // EndpointSlices, maintained by the in-process EndpointSlice
    // controller under its own least-privilege identity
    // (`system:controller:endpointslice-controller`, see
    // `AgentJoinAuthorizer`); the core manager then runs none (F-113).
    if runs_standalone_endpointslice(&config) {
        let es_loopback = St::wrap_runtime_client(loopback.clone());
        let es_sig = bg_shutdown.signal();
        bg_tasks.push(tokio::spawn(async move {
            log::info("endpointslice-controller", "started", "");
            run_endpointslice_controller(
                es_loopback,
                RequestContext::new(endpointslice_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
                ENDPOINTSLICE_WORKERS,
                None,
                es_sig,
            )
            .await;
            log::info("endpointslice-controller", "stopped", "");
        }));
    }

    let hpa_metrics = match resolve_hpa_metrics(&config, &pki, actual_addr) {
        Ok(f) => f,
        Err(e) => {
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
    };

    let controllers_leading = Arc::new(AtomicBool::new(true));
    let scheduler_leading = Arc::new(AtomicBool::new(true));

    // Degraded (corrupt RBAC or corrupt admission configuration at boot):
    // HTTPS is already serving; return the not-ready handle NOW and finish
    // bringup in the background once both syncers load clean snapshots after
    // admin repair.
    if degraded_rbac || degraded_admission {
        let reason = match (degraded_rbac, degraded_admission) {
            (true, true) => {
                "reason=\"corrupt persisted RBAC and admission configuration; /readyz 503 until repaired\""
            }
            (true, false) => "reason=\"corrupt persisted RBAC; /readyz 503 until repaired\"",
            (false, true) => {
                "reason=\"corrupt persisted admission configuration; /readyz 503 until repaired\""
            }
            (false, false) => "",
        };
        log::warn("server", "degraded", reason);
        // RC16FC-07: no rk-proxy runs until the repair; retire a kept table
        // now (fail closed), see `retire_for_degraded_boot`.
        if let Err(e) = crate::addons::retire_for_degraded_boot(&config) {
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
        // F-158: no new pod is attached until `degraded_bringup` checked the
        // claim and the embedded network watcher confirmed it.
        let add_gate = embedded_add_gate(&config);
        let (kubelet, kubelet_endpoint) = match kubelet_setup {
            // The node controller has not run yet: no podCIDR claim (an
            // existing default CNI config is reused, none is written, and
            // ADD stays gated).
            Some(setup) => {
                match Box::pin(build_kubelet(
                    &config,
                    loopback.clone(),
                    setup,
                    &local_csi,
                    None,
                    None,
                    add_gate.as_ref(),
                ))
                .await
                {
                    Ok((k, endpoint)) => (Some(Arc::new(k)), Some(endpoint)),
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
            }
            None => (None, None),
        };
        let deferred = degraded_rbac.then(|| DeferredBootstrap {
            store: store.clone(),
            loopback: bootstrap_loopback,
            audit: Arc::clone(&audit),
            gate: bootstrap_gate.clone(),
            apiserver_port: actual_addr.port(),
            initial_plan: bootstrap_plan,
            publisher: rbac_publisher,
            reconciled: Arc::clone(&bootstrap_reconciled),
        });
        let bringup_ctl = ShutdownController::new();
        let bringup = tokio::spawn(degraded_bringup(
            config.clone(),
            loopback.clone(),
            deferred,
            scheduler,
            local_csi.clone(),
            pki.ca_cert_pem().to_owned(),
            hpa_metrics,
            storage_snapshot.clone(),
            kubelet.clone(),
            add_gate,
            Arc::clone(&pipeline),
            Arc::clone(&component_health),
            rbac_ready_rx,
            admission_ready_rx,
            bg_shutdown.signal(),
            bringup_ctl.signal(),
        ));
        let (node_shutdown, host_shutdown) = kubelet.as_ref().map_or((None, None), |k| {
            k.arm_node_shutdown(config.managed_runtime.is_none())
        });
        let component_ctx = ComponentMetricsContext {
            pki: &pki,
            extra_client_cas: &extra_client_cas,
            pipeline: &pipeline,
            authn: &authn,
            authz: &metrics_authz,
            audit: &audit,
            rbac_authoritative: &rbac_authoritative,
            rbac_syncer_healthy: &rbac_syncer_healthy,
            admission_syncer_healthy: &admission_syncer_healthy,
            storage_snapshot: &storage_snapshot,
            anonymous_conditions: anonymous_conditions.clone(),
        };
        let (controller_manager_https, scheduler_https) = match serve_component_listeners(
            &component_ctx,
            controller_manager_listener,
            scheduler_listener,
            None,
            None,
            None,
        )
        .await
        {
            Ok(pair) => pair,
            Err(e) => {
                cleanup_listeners(api_https, metrics_https, store).await;
                return Err(e);
            }
        };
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
            loopback: external_loopback,
            audit,
            compaction_metrics,
            rbac_syncer_healthy,
            admission_syncer_healthy,
            bootstrap_reconciled,
            bootstrap_gate,
            controllers_leading,
            scheduler_leading,
            api_https,
            metrics_https,
            controller_manager_https,
            scheduler_https,
            kubelet,
            kubelet_endpoint,
            owns_runtime,
            node_shutdown,
            host_shutdown,
            bg_shutdown,
            ha_leaders: None,
            bg_tasks,
            addons: Addons::none(),
            local_csi,
            bringup: Some((bringup_ctl, bringup)),
            shared_service_informers: None,
            #[cfg(unix)]
            in_process_dns: None,
            component_health,
        });
    }

    // Wait for the live RBAC syncer's initial consistent snapshot FIRST (the
    // RBAC authorizer fails closed while the syncer is unhealthy, e.g. during
    // transient initial-sync retries), THEN wait for the admission config
    // syncer, THEN start the node/SA controllers and wait for the initial
    // abandoned-node reconciliation (all cancellable and bounded by
    // `startup_timeout`).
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
        log::error(
            "rbac-syncer",
            "start_failed",
            format!("error={}", log::quote_value(&e.to_string())),
        );
        cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
        return Err(e);
    }
    let admission_ready = tokio::select! {
        () = shutdown.cancelled() => Err(err_cancelled("startup cancelled during admission config sync")),
        () = tokio::time::sleep_until(init_deadline) => Err(err_server("timed out waiting for admission config initial snapshot sync")),
        res = admission_ready_rx => if matches!(res, Ok(true)) {
            Ok(())
        } else {
            Err(err_server("admission config sync failed initial snapshot sync"))
        },
    };
    if let Err(e) = admission_ready {
        log::error(
            "admission-syncer",
            "start_failed",
            format!("error={}", log::quote_value(&e.to_string())),
        );
        cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
        return Err(e);
    }
    bg_tasks.push(spawn_sa_controller(
        &config,
        &loopback,
        &bg_shutdown.signal(),
    ));
    bg_tasks.push(spawn_dra_controllers(&loopback, &bg_shutdown.signal()));
    let node_ipam = SharedIpam::for_config(&config);
    if !disable_agent || agent_join {
        bg_tasks.push(spawn_node_controller(
            &config,
            &loopback,
            node_ipam.clone(),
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
            log::error(
                "node-controller",
                "start_failed",
                format!("error={}", log::quote_value(&e.to_string())),
            );
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
    } else {
        drop((node_init_tx, node_init_rx));
    }
    // `--disable-agent` with joined workers: route their pod CIDRs.
    if crate::node_network::route_only_peer(&config) {
        let net = crate::node_network::route_only_config(&config);
        // F-209: no apiserver leases here: it publishes its own VTEP record
        // (an overlay backend only; host-gw has no advert).
        if let (Some(ip), Some(advert)) = (net.underlay, net.advert.clone()) {
            bg_tasks.push(tokio::spawn(Box::pin(
                crate::apiserver_leases::run_single_vtep_publisher(
                    kubernetes_service_endpoints_loopback_shared(&loopback, &audit),
                    ip,
                    actual_addr.port(),
                    advert,
                    bg_shutdown.signal(),
                ),
            )));
        }
        bg_tasks.push(tokio::spawn(Box::pin(crate::node_network::run(
            St::wrap_runtime_client(loopback.clone()),
            net,
            bg_shutdown.signal(),
        ))));
    }

    // Only now that all abandoned former Nodes are durably tainted, start `rk-scheduler`.
    let sched_sig = bg_shutdown.signal();
    let sched_alive = component_health.start_scheduler();
    let sched_node = config.node_name.clone();
    bg_tasks.push(tokio::spawn(async move {
        let _guard = ComponentTaskGuard(sched_alive);
        log::info(
            "scheduler",
            "started",
            format!("node={}", log::quote_value(&sched_node)),
        );
        let _stats = scheduler.run(sched_sig).await;
        log::info("scheduler", "stopped", "");
    }));
    // The built-in CSI driver's provisioner (PVC -> CreateVolume -> PV,
    // Released `Delete` PV -> DeleteVolume) under its own identity.
    bg_tasks.extend(spawn_local_csi_provisioner(
        &config,
        &loopback,
        &local_csi,
        &bg_shutdown.signal(),
    ));

    // 8b. Start the shared add-ons (Phase-1 `rk-controller-manager` core
    //     controllers and, in production `RuntimeMode::Rt` / `Cri` when the
    //     local agent is enabled, the `rk-proxy` nftables Service proxy,
    //     waiting for its initial sync). The same wiring runs in
    //     `degraded_bringup`; a failed start stops whatever it started
    //     (removing the owned nftables table).
    let mut addons = match Box::pin(Addons::start(
        &config,
        &loopback,
        pki.ca_cert_pem(),
        hpa_metrics,
        storage_snapshot.clone(),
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
    if config.enable_controllers {
        component_health.attach_controller_manager(addons.controller_liveness());
    }

    // 8c. Start one shared Service (+ optional EndpointSlice) informer factory
    //     for the in-process kubelet and optional in-process `rk-dns-wire` DNS
    //     server so `Kubelet` reuses the shared Service cache without spawning
    //     a duplicate Service watch or issuing per-container Service LISTs.
    let want_in_process_dns = config.dns_mode == crate::dns::DnsMode::InProcess;
    let shared_svc = if kubelet_setup.is_some() || want_in_process_dns {
        match start_shared_service_informers(&config, &loopback, want_in_process_dns) {
            Ok(s) => Some(s),
            Err(e) => {
                let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
                cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store)
                    .await;
                return Err(e);
            }
        }
    } else {
        None
    };
    let (shared_svc_for_kubelet, shared_eps_for_dns, shared_service_informers) = match shared_svc {
        Some(s) => (Some(s.service), s.endpointslices, Some(s.handle)),
        None => (None, None, None),
    };
    #[cfg(not(unix))]
    let _ = &shared_eps_for_dns;
    #[cfg(unix)]
    let in_process_dns = if want_in_process_dns {
        let bind_addr = config.effective_in_process_dns_bind();
        let (Some(svc_inf), Some(eps_inf), Some(guard)) = (
            shared_svc_for_kubelet.clone(),
            shared_eps_for_dns,
            shared_service_informers.as_ref(),
        ) else {
            if let Some(h) = shared_service_informers {
                h.shutdown_and_join().await;
            }
            let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(err_server(
                "shared service/endpointslice informers missing for in-process DNS",
            ));
        };
        match crate::dns::start_in_process_dns(
            bind_addr,
            config.node_ip,
            config.cluster_domain.clone(),
            Some(config.resolv_conf.as_path()),
            svc_inf,
            eps_inf,
            &guard.handle,
            config.startup_timeout,
            &mut shutdown,
            bg_shutdown.signal(),
        )
        .await
        {
            Ok(h) => {
                log::info(
                    "in-process-dns",
                    "started",
                    format!("udp={}", h.udp_local_addr()),
                );
                Some(h)
            }
            Err(e) => {
                if let Some(h) = shared_service_informers {
                    h.shutdown_and_join().await;
                }
                let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
                cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store)
                    .await;
                return Err(e);
            }
        }
    } else {
        None
    };

    // 9–10. Start in-process kubelet over authenticated Loopback and wait
    //       for Node Ready=True (skipped when `--disable-agent` is set).
    let (kubelet, kubelet_endpoint) = match kubelet_setup {
        None => (None, None),
        Some(setup) => {
            // Node IPAM: the local Node's block, claimed after the node
            // controller recorded every existing Node (its own podCIDR on
            // a restart; the first free block on a fresh cluster).
            let local_pod_cidr = node_ipam.allocate(&config.node_name);
            // F-131: a pre-IPAM install's Node holds the whole pod CIDR; it
            // keeps working, but no other node can join until it is
            // re-registered with one block.
            if let Some(steps) = node_ipam.with(|a| a.multi_block_hint(&config.node_name)) {
                // F-223: name the DaemonSets on this node that tolerate the
                // migration taint (read-only lists; the text keeps the
                // listing command when this fails or goes stale).
                let read = RequestContext::new(controller_manager_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
                let scan = Box::pin(crate::pod_cidr_migration::scan_tolerating_daemonsets(
                    &loopback,
                    &read,
                    &config.node_name,
                ))
                .await;
                let steps = node_ipam
                    .with(|a| a.multi_block_hint_with(&config.node_name, Some(&scan)))
                    .unwrap_or(steps);
                log::warn(
                    "node-ipam",
                    "multi_block_pod_cidr",
                    format!(
                        "node={} steps={}",
                        log::quote_value(&config.node_name),
                        log::quote_value(&steps)
                    ),
                );
            }
            if local_pod_cidr.is_none() {
                let e = err_config(format!(
                    "no free /{} pod CIDR block left in --pod-cidr {} for node {:?}: delete \
                     unused Nodes or use a larger --pod-cidr / --node-cidr-mask-size",
                    node_ipam.with(|a| a.policy().mask),
                    config.pod_cidr,
                    config.node_name
                ));
                #[cfg(unix)]
                if let Some(dns) = in_process_dns {
                    dns.shutdown().await;
                }
                if let Some(h) = shared_service_informers {
                    h.shutdown_and_join().await;
                }
                let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
                cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store)
                    .await;
                return Err(e);
            }
            // F-158: fail closed: a stale default config that cannot be
            // removed would keep handing out the invalid range.
            let local_pod_cidr =
                match quiesce_invalid_local_claim(&config, &node_ipam, local_pod_cidr.as_deref()) {
                    Ok(true) => None,
                    Ok(false) => local_pod_cidr,
                    Err(e) => {
                        #[cfg(unix)]
                        if let Some(dns) = in_process_dns {
                            dns.shutdown().await;
                        }
                        if let Some(h) = shared_service_informers {
                            h.shutdown_and_join().await;
                        }
                        let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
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
                };
            // F-158: ADD waits for the embedded network watcher's first
            // authoritative pass (and closes whenever a pass quiesces).
            let add_gate = embedded_add_gate(&config);
            let (kubelet, kubelet_endpoint) = match Box::pin(build_kubelet(
                &config,
                loopback.clone(),
                setup,
                &local_csi,
                local_pod_cidr.as_deref(),
                shared_svc_for_kubelet,
                add_gate.as_ref(),
            ))
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    log::error(
                        "kubelet",
                        "start_failed",
                        format!(
                            "node={} error={}",
                            log::quote_value(&config.node_name),
                            log::quote_value(&e.to_string())
                        ),
                    );
                    #[cfg(unix)]
                    if let Some(dns) = in_process_dns {
                        dns.shutdown().await;
                    }
                    if let Some(h) = shared_service_informers {
                        h.shutdown_and_join().await;
                    }
                    let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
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
            };
            addons.report_netpol_degraded(&config.node_name, kubelet.health());
            #[cfg(target_os = "linux")]
            addons.track_lb_speaker(kubelet.lease());
            addons.hold_pod_network_until_netpol_verified(&config.node_name, kubelet.health());
            let kubelet_start_res = tokio::select! {
                () = shutdown.cancelled() => Err(err_cancelled("startup cancelled during kubelet start")),
                res = Box::pin(kubelet.start()) => res,
            };
            if let Err(e) = kubelet_start_res {
                log::error(
                    "kubelet",
                    "start_failed",
                    format!(
                        "node={} error={}",
                        log::quote_value(&config.node_name),
                        log::quote_value(&e.to_string())
                    ),
                );
                kubelet_endpoint.shutdown().await;
                let _stopped = kubelet.stop(owns_runtime).await;
                #[cfg(unix)]
                if let Some(dns) = in_process_dns {
                    dns.shutdown().await;
                }
                if let Some(h) = shared_service_informers {
                    h.shutdown_and_join().await;
                }
                let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
                cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store)
                    .await;
                return Err(e);
            }
            log::info(
                "kubelet",
                "started",
                format!("node={}", log::quote_value(&config.node_name)),
            );
            if kubelet.fake.is_none() {
                bg_tasks.push(crate::iptables_hint::spawn(bg_shutdown.signal()));
            }
            bg_tasks.extend(spawn_embedded_network(
                &config,
                &loopback,
                local_pod_cidr.as_deref(),
                add_gate,
                &bg_shutdown.signal(),
            ));
            if let Err(e) = Box::pin(wait_node_schedulable(
                &loopback,
                &kubelet,
                &config.node_name,
                config.startup_timeout,
                config.enable_controllers,
                &mut shutdown,
            ))
            .await
            {
                log::error(
                    "kubelet",
                    "ready_failed",
                    format!(
                        "node={} error={}",
                        log::quote_value(&config.node_name),
                        log::quote_value(&e.to_string())
                    ),
                );
                kubelet_endpoint.shutdown().await;
                let _stopped = kubelet.stop(owns_runtime).await;
                #[cfg(unix)]
                if let Some(dns) = in_process_dns {
                    dns.shutdown().await;
                }
                if let Some(h) = shared_service_informers {
                    h.shutdown_and_join().await;
                }
                let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
                cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store)
                    .await;
                return Err(e);
            }
            log::info(
                "kubelet",
                "ready",
                format!("node={}", log::quote_value(&config.node_name)),
            );
            (Some(Arc::new(kubelet)), Some(kubelet_endpoint))
        }
    };

    // 10b. The local aggregation bootstrap gates `/readyz`: a client that
    //      waited for readiness sees the local APIServices `Available`
    //      and `kube-system/extension-apiserver-authentication`. It never
    //      dials an extension (remote APIServices are probed by the
    //      background controller); a failure is retried within the
    //      budget, then fails startup with full cleanup.
    let aggregation_res = tokio::select! {
        () = shutdown.cancelled() => {
            Err(err_cancelled("startup cancelled during aggregation bootstrap"))
        }
        res = Box::pin(bootstrap_aggregation(&pipeline, AGGREGATION_READY_BUDGET)) => res,
    };
    if let Err(e) = aggregation_res {
        if let Some(ep) = kubelet_endpoint {
            ep.shutdown().await;
        }
        if let Some(k) = kubelet {
            let _stopped = k.stop(owns_runtime).await;
        }
        #[cfg(unix)]
        if let Some(dns) = in_process_dns {
            dns.shutdown().await;
        }
        if let Some(h) = shared_service_informers {
            h.shutdown_and_join().await;
        }
        let _teardown = Box::pin(addons.stop_failed_start(owns_runtime)).await;
        cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
        return Err(e);
    }

    // 11. All startup gates succeeded: flip `/readyz` from 503 -> 200 ok!
    drop(bootstrap_loopback);
    pipeline.mark_ready();

    ensure_control_plane(&St::wrap_runtime_client(loopback.clone()), &config).await;
    let component_ctx = ComponentMetricsContext {
        pki: &pki,
        extra_client_cas: &extra_client_cas,
        pipeline: &pipeline,
        authn: &authn,
        authz: &metrics_authz,
        audit: &audit,
        rbac_authoritative: &rbac_authoritative,
        rbac_syncer_healthy: &rbac_syncer_healthy,
        admission_syncer_healthy: &admission_syncer_healthy,
        storage_snapshot: &storage_snapshot,
        anonymous_conditions: anonymous_conditions.clone(),
    };
    let (controller_manager_https, scheduler_https) = match serve_component_listeners(
        &component_ctx,
        controller_manager_listener,
        scheduler_listener,
        None,
        None,
        None,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
    };

    let boot_duration = boot_started.elapsed();
    let (node_shutdown, host_shutdown) = kubelet.as_ref().map_or((None, None), |k| {
        k.arm_node_shutdown(config.managed_runtime.is_none())
    });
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
        loopback: external_loopback,
        audit,
        compaction_metrics,
        rbac_syncer_healthy,
        admission_syncer_healthy,
        bootstrap_reconciled,
        bootstrap_gate,
        controllers_leading,
        scheduler_leading,
        api_https,
        metrics_https,
        controller_manager_https,
        scheduler_https,
        kubelet,
        kubelet_endpoint,
        owns_runtime,
        node_shutdown,
        host_shutdown,
        bg_shutdown,
        ha_leaders: None,
        bg_tasks,
        addons,
        local_csi,
        bringup: None,
        shared_service_informers,
        #[cfg(unix)]
        in_process_dns,
        component_health,
    })
}

impl<S: ControlPlaneStore> ServerHandle<S>
where
    S::Watch: 'static,
{
    /// State of the built-in `local.csi.rustkube.io` driver (`Disabled`,
    /// `Ready`, or `Failed` with the startup refusal reason).
    #[must_use]
    pub const fn local_csi(&self) -> &LocalCsi {
        &self.local_csi
    }

    /// The built-in `local.csi.rustkube.io` driver (`None` with
    /// `--no-local-csi`, `--disable-agent`, or when it could not be opened).
    #[must_use]
    pub const fn local_csi_driver(&self) -> Option<&rk_csi_local::LocalDriver> {
        self.local_csi.driver()
    }
    /// Bound HTTPS API server address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.api_https.local_addr()
    }

    /// Where the node's kubelet HTTPS endpoint listens (`--node-ip`,
    /// `--kubelet-port`); `None` when the node IP is not an address of this
    /// host. The API server reaches it through the Node's published address
    /// and port for `pods/{log,exec,attach,portforward}` and `nodes/proxy`.
    #[must_use]
    pub fn kubelet_addr(&self) -> Option<SocketAddr> {
        self.kubelet_endpoint
            .as_ref()
            .and_then(KubeletEndpoint::local_addr)
    }

    /// Where the node's loopback-only (`127.0.0.1`) kubelet HTTP `/healthz`
    /// listener listens (`--healthz-port`); `None` when disabled (`0`) or
    /// `--disable-agent` is set.
    #[must_use]
    pub fn kubelet_healthz_addr(&self) -> Option<SocketAddr> {
        self.kubelet_endpoint
            .as_ref()
            .and_then(KubeletEndpoint::healthz_addr)
    }

    /// Where the node's loopback-only (`127.0.0.1`) restricted kubelet HTTP
    /// read-only listener listens (`--read-only-port`); `None` when disabled.
    #[must_use]
    pub fn kubelet_read_only_addr(&self) -> Option<SocketAddr> {
        self.kubelet_endpoint
            .as_ref()
            .and_then(KubeletEndpoint::read_only_addr)
    }

    /// Bound HTTPS metrics listener address, if enabled.
    #[must_use]
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_https.as_ref().map(HttpsHandle::local_addr)
    }

    /// Bound loopback controller-manager `/metrics` listener address, if enabled.
    #[must_use]
    pub fn controller_manager_addr(&self) -> Option<SocketAddr> {
        self.controller_manager_https
            .as_ref()
            .map(HttpsHandle::local_addr)
    }

    /// Bound loopback scheduler `/metrics` listener address, if enabled.
    #[must_use]
    pub fn scheduler_addr(&self) -> Option<SocketAddr> {
        self.scheduler_https.as_ref().map(HttpsHandle::local_addr)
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

    /// Structured in-process audit sink recording every HTTPS and `Loopback`
    /// request. Its ring is only populated with `ServerConfig::audit_ring`
    /// on (`ServerConfig::for_tests`, or an explicit `--audit-capacity`).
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

    /// Live cumulative counters for the periodic MVCC compactor task.
    #[must_use]
    pub fn compaction_stats(&self) -> CompactionStats {
        self.compaction_metrics.snapshot()
    }

    /// Health flag controlled by the live RBAC snapshot syncer (`false` degrades `/readyz` to `503`).
    #[must_use]
    pub fn rbac_syncer_healthy(&self) -> &Arc<AtomicBool> {
        &self.rbac_syncer_healthy
    }

    /// Health flag controlled by the live admission configuration syncer (`false` degrades `/readyz` to `503`).
    #[must_use]
    pub fn admission_syncer_healthy(&self) -> &Arc<AtomicBool> {
        &self.admission_syncer_healthy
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

    /// Shared `v1/Service` informer injected into the in-process kubelet (when
    /// the local agent is enabled).
    #[must_use]
    pub fn kubelet_service_informer(&self) -> Option<SharedIndexInformer<ServiceObj>> {
        self.kubelet
            .as_deref()
            .and_then(KubeletInstance::service_informer)
    }

    /// Bound UDP socket address of the in-process `rk-dns-wire` cluster DNS
    /// server when started with `--dns-mode=in-process`.
    #[cfg(unix)]
    #[must_use]
    pub fn in_process_dns_addr(&self) -> Option<SocketAddr> {
        self.in_process_dns
            .as_ref()
            .map(crate::dns::InProcessDnsHandle::udp_local_addr)
    }

    /// Coordinated graceful shutdown: enters the TERMINAL `SHUTTING_DOWN`
    /// readiness state FIRST (`/readyz` `503` forever: a degraded bringup that
    /// finishes concurrently can no longer flip it back to `200`), cancels and
    /// drains HA controller-manager and scheduler Lease electors so their
    /// Leases release locally on the Raft leader (bounded by
    /// `HA_LEADER_RELEASE_TIMEOUT`), hands Raft leadership of an HA leader to
    /// the most caught-up reachable voter (bounded by `HA_STEP_DOWN_TIMEOUT`;
    /// writes still arriving on this voter follow the new leader through write
    /// forwarding until its listeners close), then ends every kubelet-endpoint
    /// stream (exec'd processes are killed), drains kubelet and any remaining
    /// controllers, closes HTTPS listeners, and flushes/closes the backing
    /// Raft store (releasing the WAL lock).
    ///
    /// # Errors
    /// [`ServerError`] if storage or kubelet/addon shutdown fails.
    pub async fn shutdown(self) -> Result<(), ServerError> {
        Box::pin(self.shutdown_inner()).await
    }

    /// Graceful node shutdown, when armed (`--shutdown-grace-period` with a
    /// real runtime): its phase, drain notification and inhibitor lock.
    #[must_use]
    pub fn node_shutdown(&self) -> Option<&rk_kubelet::node_shutdown::NodeShutdownHandle> {
        self.node_shutdown.as_ref()
    }

    /// The host's shutdown announcements, still observed after the kubelet
    /// stopped (armed with a managed runtime only; F-179): a cancel after the
    /// drained stop must bring the server back.
    #[must_use]
    pub fn host_shutdown(&self) -> Option<&crate::host_shutdown::HostShutdownWatch> {
        self.host_shutdown.as_ref()
    }

    /// Arms graceful node shutdown on a FAKE-runtime kubelet with a
    /// caller-driven `source` (tests announce `PrepareForShutdown` through a
    /// [`rk_kubelet::node_shutdown::ChannelShutdownSource`] instead of
    /// logind). `None` for real runtimes (they arm logind at start), without
    /// a kubelet, or when the configured grace period is zero.
    #[must_use]
    pub fn arm_fake_node_shutdown(
        &self,
        source: Box<dyn rk_kubelet::node_shutdown::ShutdownSource>,
    ) -> Option<rk_kubelet::node_shutdown::NodeShutdownHandle> {
        self.kubelet
            .as_deref()
            .and_then(|k| k.arm_fake_node_shutdown(source))
    }

    /// [`Self::shutdown`] that also tears every pod's runtime state down
    /// (CNI `DEL`, sandbox removal; offline when the runtime is already
    /// gone) because the server-owned runtime is about to be stopped — e.g.
    /// its anchor died — even without `--stop-runtime-on-exit`.
    ///
    /// # Errors
    /// See [`Self::shutdown`].
    pub async fn shutdown_tearing_down_pods(mut self) -> Result<(), ServerError> {
        self.owns_runtime = true;
        Box::pin(self.shutdown_inner()).await
    }

    #[allow(clippy::cognitive_complexity)]
    async fn shutdown_inner(mut self) -> Result<(), ServerError> {
        self.pipeline.begin_shutdown();

        // HA: cancel and drain the controller-manager and scheduler Lease
        // electors FIRST (bounded) so their Leases release locally while this
        // voter is still the Raft leader — avoiding post-handoff forwarded
        // writes and letting the successor acquire both Leases on its first
        // attempt instead of sleeping a `retry_period` — then hand Raft
        // leadership over BEFORE anything else stops so the quorum never waits
        // out an election timeout.
        if let Some(ha_leaders) = self.ha_leaders.take() {
            let is_raft_leader = self
                .store
                .ha_store()
                .is_some_and(|ha| !ha.is_closed() && ha.leader_hint() == ha.id());
            ha_leaders.shutdown_and_wait(is_raft_leader).await;
        }
        if let Some(ha) = self.store.ha_store() {
            step_down_ha_leader(ha).await;
        }

        // 0. Cancel any degraded-boot bringup and adopt the tasks/handles it spawned.
        if let Some((ctl, task)) = self.bringup.take() {
            ctl.shutdown();
            if let Ok(out) = task.await {
                self.bg_tasks.extend(out.tasks);
                self.addons = out.addons;
                if self.shared_service_informers.is_none() {
                    self.shared_service_informers = out.shared_service_informers;
                }
                #[cfg(unix)]
                if self.in_process_dns.is_none() {
                    self.in_process_dns = out.in_process_dns;
                }
            }
        }

        // 1. Stop the kubelet endpoint first: every exec / attach /
        //    port-forward / log stream ends (an exec'd process is killed), so
        //    no streaming session can hold runtime resources or delay the
        //    kubelet's own teardown below.
        if let Some(ep) = self.kubelet_endpoint.take() {
            ep.shutdown().await;
        }

        // 2. Stop kubelet (drains workers & lease/status loops); with an
        //    owned runtime, also tear every sandbox down (CNI DEL, netns
        //    unpin, overlay unmount) while rt and the CNI plugins still run.
        let teardown = match self.kubelet {
            Some(k) => {
                let res = k.stop(self.owns_runtime).await;
                match &res {
                    Ok(()) => log::info(
                        "kubelet",
                        "stopped",
                        format!("node={}", log::quote_value(&self.node_name)),
                    ),
                    Err(e) => log::error(
                        "kubelet",
                        "stop_failed",
                        format!(
                            "node={} error={}",
                            log::quote_value(&self.node_name),
                            log::quote_value(&e.to_string())
                        ),
                    ),
                }
                res
            }
            None => Ok(()),
        };

        // 3. Stop the in-process DNS server (if enabled) and shared Service
        //    informers, then add-ons (controller manager, rk-proxy), then
        //    scheduler and in-process controllers. RC16FC-07: rk-proxy's owned
        //    nftables table is removed only when the pods go too
        //    (`--stop-runtime-on-exit`, a dead anchor, a node shutdown); a
        //    default stop leaves it serving the pods the detached runtime
        //    keeps running, for the next start to re-adopt.
        #[cfg(unix)]
        if let Some(dns) = self.in_process_dns.take() {
            dns.shutdown().await;
            log::info("in-process-dns", "stopped", "");
        }
        if let Some(handle) = self.shared_service_informers.take() {
            handle.shutdown_and_join().await;
        }
        let on_stop = crate::addons::ProxyTableOnStop::for_stop(self.owns_runtime);
        let held_proxy = self.addons.has_proxy();
        let mut addons_stopped = Box::pin(core::mem::take(&mut self.addons).stop(on_stop)).await;
        // R3-4: no run removed the table (bringup never started rk-proxy, or
        // it was off): a stop taking the pods retires a kept one itself.
        if on_stop == crate::addons::ProxyTableOnStop::Remove && !held_proxy {
            addons_stopped =
                addons_stopped.and(crate::addons::retire_after_terminal_stop(&self.data_dir));
        }
        self.bg_shutdown.shutdown();
        for task in self.bg_tasks {
            let _joined = task.await;
        }

        // 4. Stop the HTTPS listeners (every relayed stream ends).
        shutdown_component_listeners(
            &mut self.controller_manager_https,
            &mut self.scheduler_https,
        )
        .await;
        if let Some(m) = self.metrics_https {
            m.shutdown().await;
        }
        self.api_https.shutdown().await;

        // 5. Flush and close the backing store (releases exclusive WAL flock).
        self.component_health.mark_etcd_stopped();
        shutdown_store(self.store).await;
        teardown.and(addons_stopped)
    }
}

/// Process-wide sinks shared by every server mode (single node and each HA
/// voter, F-320 audit2 R5-4): the CRD controller's operational warnings (a
/// stored CRD not served, a failed report Event) go to this process's log.
fn install_process_sinks() {
    rk_apiserver::set_warn_sink(|component, event, detail: String| {
        crate::log::warn(component, event, detail);
    });
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn start_ha_control_plane(
    config: ServerConfig,
    ha_cfg: crate::config::HaClusterConfig,
    boot_started: Instant,
    mut shutdown: ShutdownSignal,
) -> Result<ServerHandle<ServerStore>, ServerError> {
    // Reject unsupported in-process DNS mode explicitly in HA control-plane-only mode.
    if config.dns_mode == crate::dns::DnsMode::InProcess {
        return Err(crate::error::err_config(
            "--dns-mode=in-process is not supported in HA control-plane mode; use --dns-mode=coredns",
        ));
    }
    install_process_sinks();
    // F-043: refuse a restored data dir before the init lock or any store is created.
    crate::restore_gate::refuse_restored_for_ha(&config.data_dir)?;
    // F-060: and a seeded one seeded for another cluster ID, voter set or voter (checked
    // again, then consumed, when the replica opens under the init lock).
    {
        let v = ha_cfg.to_voter_config(&config.data_dir, &config.pki_dir(), config.wal);
        crate::restore_gate::check_ha_seed(
            &config.data_dir,
            v.cluster_id(),
            &v.voters(),
            v.node_id,
        )?;
    }
    let disable_agent = config.disable_agent;
    let owns_runtime = config.tears_down_pods_on_stop();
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
        let mut voter_cfg =
            ha_open.to_voter_config(&cfg_open.data_dir, &cfg_open.pki_dir(), cfg_open.wal);
        voter_cfg.history = cfg_open.voter_history();
        voter_cfg.memory_profile = cfg_open.memory_profile;
        // Re-check under the initialization lock. Both pending and consumed
        // seeds carry existing history, even when the archive is empty.
        let unseeded = crate::restore_gate::check_ha_seed(
            &cfg_open.data_dir,
            voter_cfg.cluster_id(),
            &voter_cfg.voters(),
            voter_cfg.node_id,
        )?
        .is_none();
        let (ha_store, raft_addr) = open_ha_replica_store(&voter_cfg, &stalls)?;
        let store = ServerStore::ha(ha_store, encryption);
        Ok::<_, ServerError>((pki, store, raft_addr, unseeded))
    });
    let (pki, store, raft_addr, unseeded) = tokio::select! {
        () = shutdown.cancelled() => {
            if let Ok(Ok((_, store, _, _))) = open_task.await {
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
    //
    //     This is ALSO the post-boot catch-up gate: admission succeeds only
    //     after a `read_index()` barrier resolves, and `HaRaftStore` resolves a
    //     barrier only once this replica has applied up to the leader's
    //     confirmed commit index (a current-term index; `ha/replica.rs`
    //     `resolve_reads`). A replica restarted after `kill -9` replays just up
    //     to its (possibly lagging) durable WAL commit hint, so HTTPS must not
    //     bind before this point: applied >= every revision the cluster served
    //     before the crash. Per-request staleness after boot (a follower that
    //     falls behind later) is covered by the apiserver's own `read_index()`
    //     for linearizable reads and unset-RV watches.
    if let Err(e) = admit_encryption_marker(&store, &ha_store, unseeded, &mut shutdown).await {
        shutdown_store(store).await;
        return Err(e);
    }

    // 2. Build fail-closed authorizers, audit sink, and `ApiPipeline<ServerStore>`
    //    with `with_auth_apis()` + `with_crds()` + shared SA token issuer.
    let rbac_syncer_healthy = Arc::new(AtomicBool::new(false));
    let admission_syncer_healthy = Arc::new(AtomicBool::new(false));
    let bootstrap_reconciled = Arc::new(AtomicBool::new(false));
    let agent_join = config.agent_join.is_some();
    let AuthorizerSet {
        snapshot_store,
        bootstrap_gate,
        external: rbac_authz,
        internal_controllers: controller_authz,
        internal_bootstrap: bootstrap_authz,
        node_graph,
    } = match crate::authz::build_authorizer_with_options(
        store.clone(),
        config.node_name.clone(),
        Arc::clone(&rbac_syncer_healthy),
        Arc::clone(&bootstrap_reconciled),
        agent_join,
        config.csr_controller_config().is_some(),
        config.effective_authorization_modes(),
        config.auth_audit_files.authorization_config.as_deref(),
        config
            .auth_audit_files
            .authorization_webhook_config_file
            .as_deref(),
    ) {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let (audit, audit_webhook) = match crate::external_auth::build_audit_sink_with_webhook(&config)
    {
        Ok(pair) => pair,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let audited_authz = AuditingAuthorizer::new(rbac_authz.clone(), Arc::clone(&audit));
    let metrics_authz: Arc<dyn rk_apiserver::Authorizer> =
        Arc::new(AuditingAuthorizer::new(rbac_authz, Arc::clone(&audit)));
    let sa_issuer = match pki.service_account_token_authenticator_for(
        &config.service_account_issuers,
        config.service_account_jwks_uri.as_deref(),
    ) {
        Ok(i) => i,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let webhook_identity = match pki.webhook_client_identity(&config) {
        Ok(id) => id,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let metrics_api = config
        .enable_metrics_api
        .then(crate::node_metrics::metrics_api);
    let service_alloc = config.service_alloc_config();
    let controllers_enabled = config.enable_controllers;
    let component_health = Arc::new(ComponentHealthTracker::new(controllers_enabled));
    component_health.mark_etcd_running();
    let apf = Arc::new(ApfController::with_bootstrap(ApfConfig::default()));
    let (ha_admission_cfg, _) = match config.resolved_admission_config() {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let pipeline = Arc::new_cyclic(|this: &std::sync::Weak<ApiPipeline<ServerStore>>| {
        let this = this.clone();
        let health = Arc::clone(&component_health);
        let mut external = new_pipeline_with_admission(
            &store,
            service_alloc,
            audited_authz,
            ha_admission_cfg.clone(),
            config.event_ttl,
        )
        .with_watch_cache_max_bytes(config.memory_profile.watch_frame_cache_max_bytes())
        // F-157: the reserved worker settings, on the decoded create name.
        .with_admission_plugin(Arc::new(NodeConfigCreateGuard))
        // F-225: the legacy-token last-used stamp is the server's own write;
        // upstream issues it through its audited loopback client.
        .with_internal_write_audit(Arc::clone(&audit) as Arc<dyn rk_apiserver::InternalWriteAudit>)
        .with_auth_apis()
        .with_token_issuer(Arc::clone(&sa_issuer))
        .with_flowcontrol(Arc::clone(&apf))
        .with_webhook_options(rk_apiserver::WebhookOptions {
            client_identity: Some(webhook_identity),
            ..rk_apiserver::WebhookOptions::default()
        })
        .with_crds()
        .with_dynamic_resources()
        .with_resource_v1beta2(config.resource_v1beta2)
        .with_legacy_core_apis(Arc::new(move || {
            let store_fenced = this.upgrade().map(|p| p.store().is_fenced());
            health.snapshot(store_fenced)
        }));
        if config.enable_aggregation {
            let mut agg_cfg = pki
                .aggregation_config()
                .with_resync_interval(AGGREGATION_RESYNC_INTERVAL)
                .with_allow_insecure_skip_tls_verify(config.allow_insecure_apiservice_tls);
            if let Some(resolver) = &config.aggregation_resolver {
                agg_cfg.resolver = Arc::clone(resolver);
            }
            external = external.with_aggregation(agg_cfg);
        }
        if let Some(api) = &metrics_api {
            external = external.with_metrics_api(Arc::clone(api));
        }
        external
    });
    pipeline.mark_not_ready();
    if let Err(e) = pipeline.enable_conversion_webhooks() {
        shutdown_store(store).await;
        return Err(err_server(format!("enable CRD conversion webhooks: {e}")));
    }
    let external_loopback = AuditingLoopback::new(
        LoopbackClient::new(Arc::clone(&pipeline)),
        Arc::clone(&audit),
    );
    let loopback =
        if config.effective_authorization_modes() == crate::config::DEFAULT_AUTHORIZATION_MODES {
            external_loopback.clone()
        } else {
            // External `--authorization-mode` (e.g. `AlwaysDeny` or `RBAC,AlwaysAllow`)
            // must not break or widen long-running in-process controllers: give them
            // a dedicated Node+RBAC pipeline (no bootstrap phase gate) over the same store.
            let ctrl_pipeline = Arc::new(
                new_pipeline_with_admission(
                    &store,
                    service_alloc,
                    AuditingAuthorizer::new(controller_authz, Arc::clone(&audit)),
                    ha_admission_cfg.clone(),
                    config.event_ttl,
                )
                .with_internal_write_audit(
                    Arc::clone(&audit) as Arc<dyn rk_apiserver::InternalWriteAudit>
                )
                .with_rbac_snapshot_store(Arc::clone(&snapshot_store))
                .with_admission_plugin(Arc::new(NodeConfigCreateGuard))
                .with_auth_apis()
                .with_token_issuer(Arc::clone(&sa_issuer))
                .with_crds()
                .with_dynamic_resources()
                .with_resource_v1beta2(config.resource_v1beta2)
                .with_shared_runtime(pipeline.as_ref()),
            );
            AuditingLoopback::new(LoopbackClient::new(ctrl_pipeline), Arc::clone(&audit))
        };
    let bootstrap_pipeline = Arc::new(new_pipeline(
        &store,
        service_alloc,
        AuditingAuthorizer::new(bootstrap_authz, Arc::clone(&audit)),
        &config.psa_exemptions,
        config.event_ttl,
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
    if !sa_issuer.has_explicit_jwks_uri() {
        let external_address = config.external_address(actual_addr.port());
        if let Err(e) = sa_issuer.set_external_address(&external_address) {
            let msg = format!(
                "warning: could not construct ServiceAccountIssuerDiscovery default jwks_uri \
                 from external address {external_address:?} (OIDC endpoints disabled): {e}\n"
            );
            let _ignored = std::io::Write::write_all(&mut std::io::stderr().lock(), msg.as_bytes());
        }
    }
    pipeline
        .catalog()
        .set_oidc_discovery(sa_issuer.oidc_discovery().is_some());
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
    let storage_snapshot = StorageSnapshotSlot::new();
    let (controller_manager_listener, scheduler_listener) = match reserve_listeners(&config).await {
        Ok(v) => v,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let server_url = format!("https://{}", config.server_authority(actual_addr.port()));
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
        .csr_controller_config()
        .map(|_| pki.signing_ca())
        .transpose()
    {
        Ok(ca) => ca,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let (authn_chain, extra_client_cas) =
        match pki.build_external_authn(&config, sa_issuer, bootstrap_tokens) {
            Ok(pair) => pair,
            Err(e) => {
                shutdown_store(store).await;
                return Err(e);
            }
        };
    let crate::external_auth::ExternalAuthSetup {
        authn_chain,
        oidc_chain,
        token_webhook,
        anonymous_conditions,
    } = match crate::external_auth::apply_external_auth_config(&config, authn_chain) {
        Ok(setup) => setup,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    let bound_source: Arc<dyn rk_apiserver::BoundObjectSource> =
        Arc::clone(&pipeline) as Arc<dyn rk_apiserver::BoundObjectSource>;
    let chain_authn = Arc::new(ChainAuthenticator::new(authn_chain, bound_source));
    pipeline.set_token_authenticator(chain_authn.authenticator_chain());
    let authn = crate::external_auth::wrap_authenticator(chain_authn, token_webhook);
    pipeline.set_token_reviewer(Arc::downgrade(&authn));

    let node_proxy = match crate::node_proxy::build_node_proxy(&pki, &config) {
        Ok(p) => p,
        Err(e) => {
            shutdown_store(store).await;
            return Err(e);
        }
    };
    pipeline.catalog().set_connect_subresources(true);

    // HTTPS starts accepting immediately with `/readyz` returning `503` and
    // external RBAC failing closed (`rbac_syncer_healthy = false`,
    // `bootstrap_reconciled = false`) until Raft quorum + bootstrap + RBAC sync
    // complete asynchronously.
    let rbac_authoritative = Arc::new(AtomicBool::new(true));
    let rbac_publisher = Arc::new(RbacSnapshotPublisher::new(snapshot_store));
    // Followers authorize mutations only against an RBAC snapshot at least as new as
    // a linearizable read (`RbacFreshness`).
    let admission_installed = Arc::new(AtomicBool::new(false));
    let startup_status = Arc::new(StartupStatus::new());
    let rbac_fresh = Arc::new(RbacFreshness::new(
        Arc::clone(&ha_store),
        Arc::clone(&rbac_publisher),
        Arc::clone(&admission_installed),
    ));
    let api_https = match serve_https(
        api_listener,
        actual_addr,
        pki.tls_config_with_extra_client_cas(&extra_client_cas),
        Arc::clone(&pipeline),
        Arc::clone(&authn),
        Arc::clone(&metrics_authz),
        Arc::clone(&audit),
        Arc::clone(&rbac_authoritative),
        Arc::clone(&rbac_syncer_healthy),
        Some(Arc::clone(&ha_store)),
        Some(Arc::clone(&rbac_fresh)),
        Some(Arc::clone(&startup_status)),
        Arc::clone(&admission_syncer_healthy),
        ListenerKind::api(&config),
        Some(node_proxy),
        Some(Arc::clone(&apf)),
        crate::https::ScrapeConfig::with_storage_dir(config.data_dir.join("ha"))
            .with_memory_profile(config.memory_profile),
        anonymous_conditions.clone(),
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
            pki.tls_config_with_extra_client_cas(&extra_client_cas),
            Arc::clone(&pipeline),
            Arc::clone(&authn),
            Arc::clone(&metrics_authz),
            Arc::clone(&audit),
            Arc::clone(&rbac_authoritative),
            Arc::clone(&rbac_syncer_healthy),
            Some(Arc::clone(&ha_store)),
            // F-072: a `/metrics` scrape is an RBAC-authorized read like any other —
            // it passes the same linearizable RBAC freshness barrier (health probes
            // stay open), so a lagging voter never serves it on a revoked grant.
            Some(Arc::clone(&rbac_fresh)),
            Some(Arc::clone(&startup_status)),
            Arc::clone(&admission_syncer_healthy),
            ListenerKind::Metrics,
            None,
            None,
            crate::https::ScrapeConfig::with_storage_dir(config.data_dir.join("ha"))
                .with_memory_profile(config.memory_profile),
            anonymous_conditions.clone(),
        ) {
            Ok(h) => Some(h),
            Err(e) => {
                cleanup_listeners(api_https, None, store).await;
                return Err(e);
            }
        },
        None => None,
    };
    // The resolved HPA metrics transport travels with the config into every
    // Lease term's controller manager.
    let mut ha_config = config.clone();
    ha_config.hpa_metrics = match resolve_hpa_metrics(&config, &pki, actual_addr) {
        Ok(f) => f,
        Err(e) => {
            cleanup_listeners(api_https, metrics_https, store).await;
            return Err(e);
        }
    };

    let bg_shutdown = ShutdownController::new();
    let compaction_metrics = Arc::new(CompactionMetrics::new());
    let controllers_leading = Arc::new(AtomicBool::new(false));
    let scheduler_leading = Arc::new(AtomicBool::new(false));

    let mut bg_tasks = vec![crate::node_graph::spawn_ha_node_graph_feeder(
        store.clone(),
        node_graph,
        bg_shutdown.signal(),
    )];
    crate::external_auth::spawn_background_tasks(
        &mut bg_tasks,
        audit_webhook,
        oidc_chain,
        &bg_shutdown,
    );
    if config.compaction.is_enabled() {
        bg_tasks.push(spawn_compactor(
            store.clone(),
            config.compaction,
            Arc::clone(&compaction_metrics),
            bg_shutdown.signal(),
        ));
    }
    bg_tasks.extend(crate::snapshot_scheduler::spawn_snapshot_scheduler(
        store.clone(),
        &config.snapshot_schedule,
        &config.data_dir,
        bg_shutdown.signal(),
    ));
    bg_tasks.extend(crate::mvcc_stats::spawn_if_enabled(
        &store,
        bg_shutdown.signal(),
    ));
    // HA voters run no kubelet: every Node is a remote source (F-173).
    bg_tasks.extend(spawn_metrics_node_sources(
        metrics_api.as_ref(),
        &pipeline,
        None,
        &pki,
        config.allow_loopback_kubelet_metrics,
        bg_shutdown.signal(),
    ));
    if config.enable_aggregation {
        bg_tasks.push(spawn_aggregation_controller(
            Arc::clone(&pipeline),
            bg_shutdown.signal(),
        ));
    }
    let (ha_leaders, ha_leaders_tracker) = HaLeadersShutdown::new();
    bg_tasks.push(tokio::spawn(Box::pin(run_ha_bringup(Box::new(
        HaBringupArgs {
            config: ha_config,
            ha_store,
            store: store.clone(),
            pipeline: Arc::clone(&pipeline),
            loopback: loopback.clone(),
            bootstrap_loopback,
            audit: Arc::clone(&audit),
            bootstrap_gate: bootstrap_gate.clone(),
            rbac_publisher,
            rbac_syncer_healthy: Arc::clone(&rbac_syncer_healthy),
            admission_syncer_healthy: Arc::clone(&admission_syncer_healthy),
            bootstrap_reconciled: Arc::clone(&bootstrap_reconciled),
            startup_status: Arc::clone(&startup_status),
            admission_installed,
            controllers_leading: Arc::clone(&controllers_leading),
            scheduler_leading: Arc::clone(&scheduler_leading),
            component_health: Arc::clone(&component_health),
            root_ca_pem: pki.ca_cert_pem().to_owned(),
            csr_ca,
            apiserver_port: actual_addr.port(),
            electors,
            storage_snapshot: storage_snapshot.clone(),
            bg_signal: bg_shutdown.signal(),
            leaders: ha_leaders_tracker,
        },
    )))));

    ensure_control_plane(&loopback, &config).await;
    let component_ctx = ComponentMetricsContext {
        pki: &pki,
        extra_client_cas: &extra_client_cas,
        pipeline: &pipeline,
        authn: &authn,
        authz: &metrics_authz,
        audit: &audit,
        rbac_authoritative: &rbac_authoritative,
        rbac_syncer_healthy: &rbac_syncer_healthy,
        admission_syncer_healthy: &admission_syncer_healthy,
        storage_snapshot: &storage_snapshot,
        anonymous_conditions: anonymous_conditions.clone(),
    };
    let (controller_manager_https, scheduler_https) = match serve_component_listeners(
        &component_ctx,
        controller_manager_listener,
        scheduler_listener,
        store.ha_store().cloned(),
        Some(rbac_fresh),
        Some(startup_status),
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            drop(ha_leaders);
            cleanup_bg_and_listeners(bg_shutdown, bg_tasks, api_https, metrics_https, store).await;
            return Err(e);
        }
    };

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
        loopback: external_loopback,
        audit,
        compaction_metrics,
        rbac_syncer_healthy,
        admission_syncer_healthy,
        bootstrap_reconciled,
        bootstrap_gate,
        controllers_leading,
        scheduler_leading,
        api_https,
        metrics_https,
        controller_manager_https,
        scheduler_https,
        kubelet: None,
        kubelet_endpoint: None,
        owns_runtime,
        node_shutdown: None,
        host_shutdown: None,
        bg_shutdown,
        ha_leaders: Some(ha_leaders),
        bg_tasks,
        addons: Addons::none(),
        local_csi: LocalCsi::Disabled,
        bringup: None,
        shared_service_informers: None,
        #[cfg(unix)]
        in_process_dns: None,
        component_health,
    })
}

async fn prepare_pki_and_server_store(
    config: &ServerConfig,
    shutdown: &mut ShutdownSignal,
) -> Result<(ClusterPki, ServerStore), ServerError> {
    let init_lock = acquire_init_lock_cancellable(&config.data_dir, shutdown).await?;
    let cfg = config.clone();
    let stop = shutdown.clone();
    let mut handle = tokio::task::spawn_blocking(move || {
        let _init_lock = init_lock;
        // F-043: a restored data dir is verified and opened before anything is written.
        let early = open_restored_storage_first(&cfg, &stop)?;
        let fresh = claim_new_native_store(&cfg, early.is_some())?;
        let init = init_dirs_and_pki(&cfg).and_then(|pki| {
            let encryption = cfg.kms.as_ref().map(build_encryption_config).transpose()?;
            Ok((pki, encryption))
        });
        let (pki, encryption) = shutdown_early_on_err(init, early.as_ref())?;
        let raft = match early {
            Some(store) => store,
            None => open_storage_blocking(&cfg)?,
        };
        // RC16FA-05: an imported store's durable encryption marker must match
        // this server's KMS configuration before anything is served.
        shutdown_early_on_err(
            crate::store::verify_single_encryption_marker(&raft, encryption.as_ref()),
            Some(&raft),
        )?;
        if fresh {
            shutdown_early_on_err(record_empty_native_baseline(&raft), Some(&raft))?;
        }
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

#[cfg(feature = "single-node-server")]
async fn prepare_pki_and_storage(
    config: &ServerConfig,
    shutdown: &mut ShutdownSignal,
) -> Result<(ClusterPki, RaftStore), ServerError> {
    // Acquire `<data-dir>/.init.lock` non-blockingly so SIGINT/SIGTERM cancels
    // immediately even when another process holds `.init.lock`.
    let init_lock = acquire_init_lock_cancellable(&config.data_dir, shutdown).await?;

    let cfg = config.clone();
    let stop = shutdown.clone();
    let mut handle = tokio::task::spawn_blocking(move || {
        // Hold `_init_lock` across PKI init + storage open (`0700` dirs).
        let _init_lock = init_lock;
        // F-043: a restored data dir is verified and opened before anything is written.
        let early = open_restored_storage_first(&cfg, &stop)?;
        let fresh = claim_new_native_store(&cfg, early.is_some())?;
        let pki = shutdown_early_on_err(init_dirs_and_pki(&cfg), early.as_ref())?;
        let store = match early {
            Some(store) => store,
            None => open_storage_blocking(&cfg)?,
        };
        // RC16FA-05: never serve a KMS-encrypted import without its KMS.
        shutdown_early_on_err(
            crate::store::verify_single_encryption_marker(&store, None),
            Some(&store),
        )?;
        if fresh {
            shutdown_early_on_err(record_empty_native_baseline(&store), Some(&store))?;
        }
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

/// F-043: for a restored data dir ([`crate::restore_gate::is_restored`]), opens (and so
/// fully verifies) the restored store **before** the private dirs or the PKI are
/// created; `None` for any other data dir, whose store opens after the PKI as before.
/// A wait for a busy snapshot lock (F-061) ends early once `shutdown` triggers.
fn open_restored_storage_first(
    cfg: &ServerConfig,
    shutdown: &ShutdownSignal,
) -> Result<Option<RaftStore>, ServerError> {
    crate::restore_gate::refuse_ha_seeded_for_single(&cfg.data_dir)?;
    if crate::restore_gate::is_restored(&cfg.data_dir)? {
        open_storage_inner(cfg, &|| shutdown.is_triggered()).map(Some)
    } else {
        Ok(None)
    }
}

/// F-061: how long a restored data dir's open waits while a concurrent snapshot
/// operation (a cold save, restore or restored-store open of it or of a sibling under
/// the same parent) holds the non-blocking lock it needs.
const RESTORED_LOCK_WAIT: Duration = Duration::from_secs(120);
/// Longest sleep between two attempts (bounds the reaction to a shutdown request).
const RESTORED_LOCK_MAX_BACKOFF: Duration = Duration::from_millis(250);

/// What [`rk_raft_store_snapshot::open_restored_single_voter`] returns.
type RestoredOpen = (
    rk_raft_store_snapshot::ClusterManifest,
    RaftStore,
    rk_raft_store::OpenReport,
);

/// [`rk_raft_store_snapshot::open_restored_single_voter`], retried with a bounded
/// backoff (at most [`RESTORED_LOCK_WAIT`]) while it is refused **only** for a busy
/// snapshot lock ([`rk_raft_store_snapshot::Error::is_lock_busy`]: nothing was
/// touched). Every other failure, and a lock still held at the deadline, fails startup
/// as before; `cancelled()` ends the wait as a cancelled startup.
fn open_restored_retrying(
    data_dir: &Path,
    wal_cfg: &LinuxStoreConfig,
    raft_cfg: RaftConfig,
    cancelled: &dyn Fn() -> bool,
) -> Result<RestoredOpen, ServerError> {
    let deadline = Instant::now() + RESTORED_LOCK_WAIT;
    let mut backoff = Duration::from_millis(10);
    let mut waiting = false;
    loop {
        let e = match rk_raft_store_snapshot::open_restored_single_voter_with_options(
            data_dir,
            wal_cfg.clone(),
            raft_cfg.with_secondary_index(crate::store::default_secondary_index_config()),
        ) {
            Ok(opened) => return Ok(opened),
            Err(e) => e,
        };
        let now = Instant::now();
        if !e.is_lock_busy() || now >= deadline {
            return Err(err_storage(format!(
                "refusing restored data dir {}: {e}",
                data_dir.display()
            )));
        }
        if !waiting {
            waiting = true;
            let _ignored = writeln!(
                io::stderr().lock(),
                "info: restored data dir {} is busy, waiting for the lock (up to {}s): {e}",
                data_dir.display(),
                RESTORED_LOCK_WAIT.as_secs(),
            );
        }
        if cancelled() {
            return Err(err_cancelled(
                "startup cancelled while waiting for the restored data dir lock",
            ));
        }
        // PERF-ALLOW(fast-polling-timer): bounded, cancellable retry of a non-blocking flock
        std::thread::sleep(backoff.min(deadline - now));
        backoff = (backoff * 2).min(RESTORED_LOCK_MAX_BACKOFF);
    }
}

/// Under the data-dir init lock, only a successful exclusive mkdir
/// establishes a new native store. A retry after a crash, even with an
/// empty directory, has no such proof. Restores are opened separately.
fn claim_new_native_store(cfg: &ServerConfig, restored: bool) -> Result<bool, ServerError> {
    use std::os::unix::fs::DirBuilderExt as _;
    if restored || cfg.storage != StorageMode::Durable {
        return Ok(false);
    }
    match std::fs::DirBuilder::new()
        .mode(0o700)
        .create(cfg.store_dir())
    {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(err_storage(format!("create private store directory: {e}"))),
    }
}

/// A new native store has a known empty pre-bootstrap baseline. Never
/// manufacture one for an old archive or a newly joined HA replica.
fn record_empty_native_baseline(store: &RaftStore) -> Result<(), ServerError> {
    use rk_store_api::{BatchOp, BatchTxnRequest, ExpectRev, INITIAL_REVISION};
    let snapshot = store.mvcc().snapshot();
    let head = snapshot.revision();
    if head.get() != INITIAL_REVISION || !snapshot.is_empty() {
        return Err(err_storage("new store was not empty before bootstrap"));
    }
    let op = BatchOp::put(crate::store::BASELINE_KEY, crate::store::EMPTY_BASELINE)
        .with_expect(ExpectRev::Absent);
    store
        .batch_txn_blocking(BatchTxnRequest::new(vec![op]).with_expect_head(head))
        .map_err(|e| err_storage(format!("commit empty native rollback baseline: {e}")))?;
    Ok(())
}

/// The private `0700` dirs, then the PKI (loaded, or bootstrapped on first start).
fn init_dirs_and_pki(cfg: &ServerConfig) -> Result<ClusterPki, ServerError> {
    ensure_private_dir(&cfg.pki_dir())?;
    ensure_private_dir(&cfg.store_dir())?;
    if cfg.storage == StorageMode::Durable {
        ensure_private_dir(&cfg.store_dir().join("wal"))?;
        ensure_private_dir(&cfg.store_dir().join("checkpoints"))?;
    }
    ClusterPki::load_or_bootstrap_locked(cfg)
}

/// Shuts an already opened (restored) store down when the startup step after it failed.
fn shutdown_early_on_err<T>(
    res: Result<T, ServerError>,
    early: Option<&RaftStore>,
) -> Result<T, ServerError> {
    if res.is_err() {
        if let Some(store) = early {
            store.shutdown();
        }
    }
    res
}

pub(crate) fn open_storage_blocking(config: &ServerConfig) -> Result<RaftStore, ServerError> {
    open_storage_inner(config, &|| false)
}

fn open_storage_inner(
    config: &ServerConfig,
    cancelled: &dyn Fn() -> bool,
) -> Result<RaftStore, ServerError> {
    let store_dir = config.store_dir();
    let wal_tuning = config.wal;
    let retention = config.history_retention();
    config.history.install("single-node", retention);
    let raft_cfg = RaftConfig {
        mvcc: config
            .history
            .mvcc_for_profile(retention, config.memory_profile.is_low()),
        ..RaftConfig::default()
    };
    match config.storage {
        StorageMode::Durable => {
            let wal_dir = store_dir.join("wal");
            let ckpt_dir = store_dir.join("checkpoints");
            let configured = Geometry {
                segment_len: wal_tuning.segment_bytes,
                slots: wal_tuning.slots,
            };
            let existing_sidecar = crate::store_repair::read_wal_geometry_sidecar(&store_dir)?;
            if let Some(recorded) = existing_sidecar {
                if recorded != configured {
                    return Err(err_storage(format!(
                        "WAL geometry sidecar {} records {} slots x {} bytes, which disagrees with configured {} slots x {} bytes",
                        store_dir
                            .join(crate::store_repair::WAL_GEOMETRY_SIDECAR)
                            .display(),
                        recorded.slots,
                        recorded.segment_len,
                        configured.slots,
                        configured.segment_len
                    )));
                }
            }
            let mut wal_cfg = LinuxStoreConfig::new(wal_dir);
            wal_cfg.geometry = configured;
            wal_cfg.sync = match wal_tuning.sync {
                WalSync::Probe => SyncChoice::Probe(ProbeConfig::default()),
                WalSync::Fdatasync => SyncChoice::Fixed(SyncMode::BufferedFdatasync),
            };
            wal_cfg.allow_volatile = wal_tuning.allow_volatile;
            let (store, report) = if crate::restore_gate::is_restored(&config.data_dir)? {
                // F-043: one voter, the restore checkpoint's exact SHA-256 and the
                // recovered head are verified; a missing or unreadable checkpoint fails
                // startup instead of opening an empty store.
                let (manifest, store, report) =
                    open_restored_retrying(&config.data_dir, &wal_cfg, raft_cfg, cancelled)?;
                let _ignored = writeln!(
                    io::stderr().lock(),
                    "info: opened restored data dir {}: cluster {} restore index {} checkpoint {:?} last replayed index {}",
                    config.data_dir.display(),
                    manifest.cluster_id,
                    manifest.restore_index,
                    report.checkpoint_index,
                    report.last_replayed_index,
                );
                (store, report)
            } else {
                RaftStore::open_linux_with_options(
                    wal_cfg,
                    ckpt_dir,
                    raft_cfg.with_secondary_index(crate::store::default_secondary_index_config()),
                )
                .map_err(|e| err_storage(format!("open durable RaftStore: {e}")))?
            };
            log::info("storage", "wal_opened", wal_open_detail(&report));
            if existing_sidecar.is_none() {
                if let Err(e) =
                    crate::store_repair::write_wal_geometry_sidecar(&store_dir, configured)
                {
                    store.shutdown();
                    return Err(e);
                }
            }
            Ok(store)
        }
        StorageMode::Ephemeral => {
            crate::restore_gate::refuse_restored_for_ephemeral(&config.data_dir)?;
            let geo = Geometry {
                segment_len: 4 << 20,
                slots: 4,
            };
            let mem_wal =
                MemStore::new(geo).map_err(|e| err_storage(format!("create MemStore: {e}")))?;
            let (store, _report) = RaftStore::open_with_options(
                mem_wal,
                MemCheckpointStore::default(),
                raft_cfg.with_secondary_index(crate::store::default_secondary_index_config()),
            )
            .map_err(|e| err_storage(format!("open ephemeral RaftStore: {e}")))?;
            Ok(store)
        }
    }
}

/// Spawns the node-lifecycle controller, reporting its initial
/// abandoned-node reconciliation on `node_init_tx` (it exits after reporting
/// `false`, so a failed attempt may simply be respawned).
fn spawn_node_controller<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    ipam: SharedIpam,
    node_init_tx: oneshot::Sender<bool>,
    bg_signal: &ShutdownSignal,
) -> JoinHandle<()>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    // With the controller manager running, node health is the NodeLifecycle
    // controller's (see `CORE_CONTROLLERS`).
    let health = if config.enable_controllers {
        crate::controllers::NodeHealthOwner::NodeLifecycle
    } else {
        crate::controllers::NodeHealthOwner::Server
    };
    let local_name = if config.disable_agent {
        String::new()
    } else {
        config.node_name.clone()
    };
    tokio::spawn(run_node_controller_with_join(
        S::wrap_runtime_client(loopback.clone()),
        local_name,
        ipam,
        config.agent_join.as_ref().map(|j| j.node_lease_grace),
        health,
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
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    tokio::spawn(run_default_sa_controller(
        S::wrap_runtime_client(loopback.clone()),
        config.automount_default_sa_token,
        bg_signal.clone(),
    ))
}

/// Concurrent EndpointSlice syncs of agent-join mode.
pub(crate) const ENDPOINTSLICE_WORKERS: usize = 2;

/// Every `rk-controller-manager` controller the in-process core manager runs
/// for `config` ([`start_core_controllers`], single-node and HA alike, when
/// `enable_controllers`): [`CORE_CONTROLLERS`], the REST controllers and the
/// StorageVersionMigrator, except EndpointSlice in agent-join mode, which
/// [`standalone_controllers`] owns there.
pub(crate) fn core_manager_controllers(
    config: &ServerConfig,
) -> Vec<rk_controller_manager::ControllerName> {
    use rk_controller_manager::ControllerName;
    let standalone = standalone_controllers(config);
    CORE_CONTROLLERS
        .into_iter()
        .chain(crate::authz::REST_CONTROLLERS)
        .chain([ControllerName::StorageVersionMigrator])
        .filter(|c| !standalone.contains(c))
        .collect()
}

/// The `rk-controller-manager` controllers the server runs itself, outside
/// the core manager, for `config` (single-node and HA alike): the
/// default-ServiceAccount and ResourceClaim controllers always, and in
/// agent-join mode (workers' `rk-proxy` programs Services from
/// EndpointSlices) the EndpointSlice controller under its own
/// least-privilege identity, statically authorized by `AgentJoinAuthorizer`
/// so slices stay current even while a degraded boot holds the core manager
/// back.
///
/// F-113 (rc2 conformance 461/462, `endpointslice.go:776`): agent-join mode
/// used to run this EndpointSlice controller next to the core manager's own,
/// and both re-created a deleted slice (`generateName`, no conflict),
/// publishing two slices for one Pod. Each controller runs exactly once
/// (`f113_every_controller_runs_exactly_once_in_every_mode`).
pub(crate) fn standalone_controllers(
    config: &ServerConfig,
) -> Vec<rk_controller_manager::ControllerName> {
    use rk_controller_manager::ControllerName;
    let mut out = vec![
        ControllerName::ServiceAccount,
        ControllerName::ResourceClaim,
    ];
    if config.agent_join.is_some() {
        out.push(ControllerName::EndpointSlice);
    }
    out
}

/// Whether the server starts its standalone EndpointSlice controller
/// ([`standalone_controllers`]).
pub(crate) fn runs_standalone_endpointslice(config: &ServerConfig) -> bool {
    standalone_controllers(config).contains(&rk_controller_manager::ControllerName::EndpointSlice)
}

/// Spawns both DRA controllers (`resourceclaim-controller` +
/// `device-taint-eviction-controller`) on one shared informer factory.
fn spawn_dra_controllers<S>(
    loopback: &AuditingLoopback<S>,
    bg_signal: &ShutdownSignal,
) -> JoinHandle<()>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    tokio::spawn(run_dra_controllers(
        S::wrap_runtime_client(loopback.clone()),
        bg_signal.clone(),
    ))
}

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
/// reconciliation succeeds (`Some`: the running controller's node IPAM,
/// which the local claim must come from), retrying with cancellable bounded
/// backoff; `None` once `cancel` fires. Every spawned task joins `tasks`.
async fn reconcile_nodes_with_retry<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    bg_signal: &ShutdownSignal,
    cancel: &mut ShutdownSignal,
    tasks: &mut Vec<JoinHandle<()>>,
) -> Option<SharedIpam>
where
    S: ControlPlaneStore + 'static,
    S::Watch: 'static,
{
    let mut backoff = DEGRADED_RETRY_INITIAL;
    loop {
        let (node_init_tx, node_init_rx) = oneshot::channel();
        let ipam = SharedIpam::for_config(config);
        tasks.push(spawn_node_controller(
            config,
            loopback,
            ipam.clone(),
            node_init_tx,
            bg_signal,
        ));
        let node_ok = tokio::select! {
            () = cancel.cancelled() => return None,
            res = node_init_rx => matches!(res, Ok(true)),
        };
        if node_ok {
            return Some(ipam);
        }
        if !backoff_or_cancel(cancel, &mut backoff).await {
            return None;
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
#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
async fn degraded_bringup<S>(
    config: ServerConfig,
    loopback: AuditingLoopback<S>,
    deferred: Option<DeferredBootstrap<S>>,
    scheduler: Scheduler<S::RuntimeClient>,
    local_csi: LocalCsi,
    root_ca_pem: String,
    hpa_metrics: Option<rk_controller_manager::podautoscaler::metrics::MetricsFetch>,
    storage_snapshot: StorageSnapshotSlot,
    kubelet: Option<Arc<KubeletInstance<S>>>,
    add_gate: Option<CniAddGate>,
    pipeline: Arc<ApiPipeline<S>>,
    component_health: Arc<ComponentHealthTracker>,
    rbac_ready_rx: oneshot::Receiver<bool>,
    admission_ready_rx: oneshot::Receiver<bool>,
    bg_signal: ShutdownSignal,
    mut cancel: ShutdownSignal,
) -> BringupOutput<S>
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
        return BringupOutput::empty(tasks, Addons::none());
    }
    let admission_ok = tokio::select! {
        () = cancel.cancelled() => false,
        res = admission_ready_rx => matches!(res, Ok(true)),
    };
    if !admission_ok {
        return BringupOutput::empty(tasks, Addons::none());
    }

    // Stage 1: deferred bootstrap (skipped before HTTPS on a corrupt-RBAC boot)
    // + post-bootstrap RBAC publication + `bootstrap_reconciled = true`.
    if let Some(deferred) = deferred {
        let Some(outcome) = Box::pin(deferred.run(&config, &mut cancel)).await else {
            return BringupOutput::empty(tasks, Addons::none());
        };
        if outcome.needs_slice_follow_up() {
            let slice_loopback =
                kubernetes_slice_reconciler_loopback_shared(&loopback, &deferred.audit);
            // F-252: per-port slice clean-up retry (see the healthy path).
            let cleanup_loopback =
                kubernetes_service_endpoints_loopback_shared(&loopback, &deferred.audit);
            tasks.push(tokio::spawn(run_kubernetes_endpoint_slice_reconciler(
                deferred.store.clone(),
                slice_loopback,
                cleanup_loopback,
                outcome.pending_kubernetes_slice,
                bg_signal.clone(),
            )));
        }
        {
            let cidr_loopback =
                default_service_cidr_reconciler_loopback(&loopback, &deferred.audit);
            tasks.push(tokio::spawn(run_default_service_cidr_reconciler(
                deferred.store.clone(),
                cidr_loopback,
                config.default_service_cidrs(),
                bg_signal.clone(),
            )));
        }
        drop(deferred);
    }

    // Stage 2: controllers + initial abandoned-node reconciliation (BEFORE the scheduler).
    tasks.push(spawn_sa_controller(&config, &loopback, &bg_signal));
    tasks.push(spawn_dra_controllers(&loopback, &bg_signal));
    let node_ipam = if !config.disable_agent || config.agent_join.is_some() {
        let Some(ipam) =
            reconcile_nodes_with_retry(&config, &loopback, &bg_signal, &mut cancel, &mut tasks)
                .await
        else {
            return BringupOutput::empty(tasks, Addons::none());
        };
        Some(ipam)
    } else {
        None
    };
    let sched_sig = bg_signal.clone();
    let sched_alive = component_health.start_scheduler();
    let sched_node = config.node_name.clone();
    tasks.push(tokio::spawn(async move {
        let _guard = ComponentTaskGuard(sched_alive);
        log::info(
            "scheduler",
            "started",
            format!("node={}", log::quote_value(&sched_node)),
        );
        let _stats = scheduler.run(sched_sig).await;
        log::info("scheduler", "stopped", "");
    }));
    tasks.extend(spawn_local_csi_provisioner(
        &config, &loopback, &local_csi, &bg_signal,
    ));

    // Stage 3: shared add-ons (controller manager + rk-proxy initial sync),
    // retried with backoff; a failed attempt stops whatever it started.
    let mut backoff = DEGRADED_RETRY_INITIAL;
    let mut addons = loop {
        let deadline = tokio::time::Instant::now() + config.startup_timeout;
        match Box::pin(Addons::start(
            &config,
            &loopback,
            &root_ca_pem,
            hpa_metrics.clone(),
            storage_snapshot.clone(),
            &mut cancel,
            deadline,
        ))
        .await
        {
            Ok(a) => break a,
            Err(_) => {
                if !backoff_or_cancel(&mut cancel, &mut backoff).await {
                    return BringupOutput::empty(tasks, Addons::none());
                }
            }
        }
    };
    if config.enable_controllers {
        component_health.attach_controller_manager(addons.controller_liveness());
    }
    ensure_control_plane(&S::wrap_runtime_client(loopback.clone()), &config).await;

    // Stage 3b: start in-process DNS if configured (`--dns-mode=in-process`)
    // before marking the node ready so degraded recovery never skips DNS.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut shared_service_informers = None;
    #[cfg(unix)]
    let mut in_process_dns = None;
    #[cfg(unix)]
    if config.dns_mode == crate::dns::DnsMode::InProcess {
        let mut dns_backoff = DEGRADED_RETRY_INITIAL;
        loop {
            if let Ok(shared) = start_shared_service_informers(&config, &loopback, true) {
                let bind_addr = config.effective_in_process_dns_bind();
                if let Some(eps_inf) = shared.endpointslices {
                    match crate::dns::start_in_process_dns(
                        bind_addr,
                        config.node_ip,
                        config.cluster_domain.clone(),
                        Some(config.resolv_conf.as_path()),
                        shared.service,
                        eps_inf,
                        &shared.handle.handle,
                        config.startup_timeout,
                        &mut cancel,
                        bg_signal.clone(),
                    )
                    .await
                    {
                        Ok(dns) => {
                            log::info(
                                "in-process-dns",
                                "started",
                                format!("udp={}", dns.udp_local_addr()),
                            );
                            shared_service_informers = Some(shared.handle);
                            in_process_dns = Some(dns);
                            break;
                        }
                        Err(_) => {
                            shared.handle.shutdown_and_join().await;
                        }
                    }
                } else {
                    shared.handle.shutdown_and_join().await;
                }
            }
            if !backoff_or_cancel(&mut cancel, &mut dns_backoff).await {
                return BringupOutput {
                    tasks,
                    addons,
                    shared_service_informers,
                    in_process_dns,
                };
            }
        }
    }

    // Stage 4: kubelet start (Node registration) + Node schedulable (skipped
    // when `--disable-agent` is set).
    let Some(kubelet) = kubelet else {
        pipeline.mark_ready();
        return BringupOutput {
            tasks,
            addons,
            shared_service_informers,
            #[cfg(unix)]
            in_process_dns,
        };
    };
    // F-158: the same ownership check and network watcher as healthy
    // startup, BEFORE the kubelet starts (its ADDs stay gated until the
    // watcher's first authoritative pass); a withheld claim is retried.
    match (node_ipam, add_gate) {
        (Some(ipam), Some(gate)) => {
            let claim = degraded_local_claim(&config, &ipam);
            tasks.push(tokio::spawn(Box::pin(run_embedded_network_reclaiming(
                config.clone(),
                loopback.clone(),
                ipam,
                claim,
                gate,
                bg_signal.clone(),
            ))));
        }
        (_, gate) => tasks.extend(spawn_embedded_network(
            &config, &loopback, None, gate, &bg_signal,
        )),
    }
    addons.report_netpol_degraded(&config.node_name, kubelet.health());
    #[cfg(target_os = "linux")]
    addons.track_lb_speaker(kubelet.lease());
    addons.hold_pod_network_until_netpol_verified(&config.node_name, kubelet.health());
    let mut backoff = DEGRADED_RETRY_INITIAL;
    let mut logged_kubelet_err = false;
    loop {
        let res = tokio::select! {
            () = cancel.cancelled() => return BringupOutput {
                tasks,
                addons,
                shared_service_informers,
                #[cfg(unix)]
                in_process_dns,
            },
            res = Box::pin(kubelet.start()) => res,
        };
        match res {
            Ok(()) => {
                log::info(
                    "kubelet",
                    "started",
                    format!("node={}", log::quote_value(&config.node_name)),
                );
                if kubelet.fake.is_none() {
                    tasks.push(crate::iptables_hint::spawn(bg_signal.clone()));
                }
                break;
            }
            Err(e) => {
                if !logged_kubelet_err {
                    logged_kubelet_err = true;
                    log::warn(
                        "kubelet",
                        "start_failed",
                        format!(
                            "node={} error={}",
                            log::quote_value(&config.node_name),
                            log::quote_value(&e.to_string())
                        ),
                    );
                }
            }
        }
        if !backoff_or_cancel(&mut cancel, &mut backoff).await {
            return BringupOutput {
                tasks,
                addons,
                shared_service_informers,
                #[cfg(unix)]
                in_process_dns,
            };
        }
    }
    while !cancel.is_triggered() {
        let waited = Box::pin(wait_node_schedulable(
            &loopback,
            &kubelet,
            &config.node_name,
            config.startup_timeout,
            config.enable_controllers,
            &mut cancel,
        ))
        .await;
        if waited.is_ok() {
            // `NOT_READY -> READY` only: a no-op once shutdown began.
            pipeline.mark_ready();
            log::info(
                "kubelet",
                "ready",
                format!("node={}", log::quote_value(&config.node_name)),
            );
            break;
        }
    }
    BringupOutput {
        tasks,
        addons,
        shared_service_informers,
        #[cfg(unix)]
        in_process_dns,
    }
}

fn percent_encode_query(input: &str, out: &mut String) {
    use core::fmt::Write as _;
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ignored = write!(out, "%{b:02X}");
        }
    }
}

/// Validates and decodes a Kubernetes metrics list response (`PodMetricsList`,
/// `MetricValueList`, or `ExternalMetricValueList`) from an adapter or
/// built-in metrics API. Never coerces arbitrary JSON objects into a single
/// zero-valued item.
fn decode_metrics_list_response(api: &str, bytes: &[u8]) -> Result<Vec<serde_json::Value>, String> {
    let expected_kind = match api {
        "resource" => "PodMetricsList",
        "custom" => "MetricValueList",
        "external" => "ExternalMetricValueList",
        other => return Err(format!("unknown metrics API class {other:?}")),
    };
    let val: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("decode metrics JSON: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err(format!(
            "malformed metrics response: expected JSON object with kind {expected_kind}"
        ));
    };
    let kind = obj
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if kind != expected_kind {
        return Err(format!(
            "unexpected metrics response kind {kind:?} (expected {expected_kind:?})"
        ));
    }
    match obj.get("items") {
        Some(serde_json::Value::Array(items)) => Ok(items.clone()),
        Some(serde_json::Value::Null) => Ok(Vec::new()),
        _ => Err(format!(
            "malformed {expected_kind} response: missing or non-array items field"
        )),
    }
}

/// RAII guard that aborts a spawned background driver task on drop (e.g.
/// hyper HTTP connection driver), preventing detached task leaks on early `?`
/// errors or caller timeouts.
#[cfg(test)]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

#[cfg(test)]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The HPA metrics transport of the in-process controller manager: the
/// configured [`ServerConfig::hpa_metrics`], else — when the controllers run —
/// [`build_hpa_metrics_fetch`] against this server's own API listener.
fn resolve_hpa_metrics(
    config: &ServerConfig,
    pki: &ClusterPki,
    api_addr: SocketAddr,
) -> Result<Option<rk_controller_manager::podautoscaler::metrics::MetricsFetch>, ServerError> {
    match (&config.hpa_metrics, config.enable_controllers) {
        (Some(f), _) => Ok(Some(f.clone())),
        (None, true) => build_hpa_metrics_fetch(pki, api_addr).map(Some),
        (None, false) => Ok(None),
    }
}

/// Default HPA metrics transport for the shipped server: sends authenticated
/// mTLS HTTPS `GET`s as `system:rk-controller-manager` to the server's own
/// HTTPS listener so aggregated `metrics.k8s.io`, `custom.metrics.k8s.io`, and
/// `external.metrics.k8s.io` `APIService`s are reachable through the full
/// authn -> RBAC -> aggregation-proxy path.
fn build_hpa_metrics_fetch(
    pki: &ClusterPki,
    api_addr: SocketAddr,
) -> Result<rk_controller_manager::podautoscaler::metrics::MetricsFetch, ServerError> {
    use rk_controller_manager::podautoscaler::metrics::{
        CustomVersionFuture, MetricsFetch, MetricsFetchFuture, MetricsQuery,
        select_custom_metrics_version,
    };
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let leaf = pki.issue_client_cert(USER_CONTROLLER_MANAGER, Vec::new())?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(pki.ca_cert_der().to_vec()))
        .map_err(|e| err_server(format!("hpa metrics client CA: {e}")))?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| err_server(format!("hpa metrics TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
        )
        .map_err(|e| err_server(format!("hpa metrics client cert: {e}")))?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let connect_ip = match api_addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let connect_addr = SocketAddr::new(connect_ip, api_addr.port());
    let client = Arc::new(crate::hpa_metrics::HpaMetricsClient::new(
        connector,
        connect_addr,
    ));
    let disc_client = Arc::clone(&client);

    Ok(MetricsFetch::new(move |q: MetricsQuery| {
        let client = Arc::clone(&client);
        let fut: MetricsFetchFuture = Box::pin(async move {
            let mut uri = if q.namespace.is_empty() {
                format!("/apis/{}/{}/{}", q.group, q.version, q.path)
            } else {
                format!(
                    "/apis/{}/{}/namespaces/{}/{}",
                    q.group, q.version, q.namespace, q.path
                )
            };
            let mut sep = '?';
            if !q.label_selector.is_empty() {
                uri.push(sep);
                uri.push_str("labelSelector=");
                percent_encode_query(&q.label_selector, &mut uri);
                sep = '&';
            }
            if !q.metric_label_selector.is_empty() {
                uri.push(sep);
                uri.push_str("metricLabelSelector=");
                percent_encode_query(&q.metric_label_selector, &mut uri);
            }
            let bytes = tokio::time::timeout(Duration::from_secs(10), client.get_json(&uri))
                .await
                .map_err(|e| format!("metrics API request timed out: {e}"))??;
            decode_metrics_list_response(q.api, &bytes)
        });
        fut
    })
    .with_custom_version_discovery(move || {
        let client = Arc::clone(&disc_client);
        let fut: CustomVersionFuture = Box::pin(async move {
            let bytes = tokio::time::timeout(
                Duration::from_secs(10),
                client.get_json("/apis/custom.metrics.k8s.io"),
            )
            .await
            .map_err(|e| format!("custom metrics discovery timed out: {e}"))??;
            let doc: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| format!("decode custom metrics discovery JSON: {e}"))?;
            select_custom_metrics_version(&doc)
        });
        fut
    }))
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

/// Background aggregation reconcile interval: how quickly a remote
/// `APIService` follows its Service / Endpoints health (`Available`) without
/// an `APIService` write waking the controller.
const AGGREGATION_RESYNC_INTERVAL: Duration = Duration::from_secs(10);

/// Bound of the local aggregation bootstrap (retries included) before
/// `/readyz` flips; startup fails beyond it.
const AGGREGATION_READY_BUDGET: Duration = Duration::from_secs(15);
/// Grace for an in-flight aggregation pass at shutdown.
const AGGREGATION_STOP_GRACE: Duration = Duration::from_secs(2);
/// Pause between local aggregation bootstrap attempts.
const AGGREGATION_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// [`ApiPipeline::bootstrap_aggregation`] until it succeeds within `budget`
/// (an attempt cut by the budget is cancelled; its routes are left unloaded,
/// never stale). The last error is reported, never discarded.
async fn bootstrap_aggregation<S>(
    pipeline: &ApiPipeline<S>,
    budget: Duration,
) -> Result<(), ServerError>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let last =
            match tokio::time::timeout(left, Box::pin(pipeline.bootstrap_aggregation())).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => e.message().to_owned(),
                Err(_elapsed) => "attempt timed out".to_owned(),
            };
        if tokio::time::Instant::now() + AGGREGATION_RETRY_INTERVAL >= deadline {
            return Err(err_bootstrap(format!(
                "aggregation bootstrap (local APIServices + \
                 kube-system/extension-apiserver-authentication) did not complete within \
                 {budget:?}: {last}"
            )));
        }
        tokio::time::sleep(AGGREGATION_RETRY_INTERVAL).await;
    }
}

/// Runs [`ApiPipeline::run_aggregation_controller`] until `signal` fires.
fn spawn_aggregation_controller<S>(
    pipeline: Arc<ApiPipeline<S>>,
    mut signal: ShutdownSignal,
) -> JoinHandle<()>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    tokio::spawn(async move {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(None);
        let controller = pipeline.run_aggregation_controller(stop_rx);
        tokio::pin!(controller);
        tokio::select! {
            () = &mut controller => {}
            () = signal.cancelled() => {
                stop_tx.send_replace(Some(tokio::time::Instant::now()));
                // A pass in flight gets a short grace to finish (the loop then
                // observes the stop deadline); one stuck probing an
                // unresponsive extension is dropped after it — safely: a
                // pass cancelled before it publishes leaves the routes
                // unloaded, never stale.
                drop(tokio::time::timeout(AGGREGATION_STOP_GRACE, controller).await);
            }
        }
    })
}

/// An API pipeline over `store` with the default admission chain plus the
/// operator's Pod Security Admission exemptions (`psa`); every pipeline over
/// the shared store allocates Service ClusterIPs from the SAME
/// `--service-cidr` / `--service-node-port-range` configuration.
fn new_pipeline<S>(
    store: &S,
    service_alloc: rk_apiserver::alloc::ServiceAllocConfig,
    authz: impl rk_apiserver::Authorizer + 'static,
    psa: &PodSecurityExemptions,
    event_ttl: Duration,
) -> ApiPipeline<S>
where
    S: KvStore + Clone,
{
    let mut admission = AdmissionConfig::default();
    if *psa != PodSecurityExemptions::default() {
        admission = admission.with_pod_security_exemptions(psa.clone());
    }
    new_pipeline_with_admission(store, service_alloc, authz, admission, event_ttl)
}

fn new_pipeline_with_admission<S>(
    store: &S,
    service_alloc: rk_apiserver::alloc::ServiceAllocConfig,
    authz: impl rk_apiserver::Authorizer + 'static,
    admission: AdmissionConfig,
    event_ttl: Duration,
) -> ApiPipeline<S>
where
    S: KvStore + Clone,
{
    ApiPipeline::new(store.clone())
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(admission)),
        })
        .with_event_ttl(event_ttl)
        .with_service_alloc(service_alloc)
        .with_authorizer(authz)
        // The in-process garbage collector holds `patch` / `update` on RBAC
        // objects and APIServices ONLY to clear `foregroundDeletion` /
        // `orphan` finalizers (and dangling ownerReferences): any other RBAC
        // write by it (rules, aggregationRule, subjects, roleRef, a create)
        // is rejected, and its `patch` / `update` on APIServices can never
        // change their `spec` (aggregated backend, caBundle). The controller
        // manager identity gets the same confinement.
        .with_gc_only_rbac_writer(USER_GARBAGE_COLLECTOR)
        .with_gc_only_rbac_writer(USER_CONTROLLER_MANAGER)
        .with_commit_observer(record_storage_commit)
}

/// [`rk_apiserver::CommitObserver`] of EVERY production pipeline (external,
/// bootstrap and internal reconciler pipelines alike): each committed store
/// mutation lands in `etcd_request_duration_seconds{operation,group,resource}`
/// of the global registry that `/metrics` encodes, so the served histogram is
/// the real storage commit latency (the control-plane soak gate's p95 input).
fn record_storage_commit(
    kind: StorageCommit,
    gr: rk_api_meta::GroupResource<'_>,
    latency: Duration,
) {
    let op = match kind {
        StorageCommit::Create => rk_metrics::EtcdOp::Create,
        StorageCommit::Update => rk_metrics::EtcdOp::Update,
        StorageCommit::Delete => rk_metrics::EtcdOp::Delete,
        StorageCommit::Txn => rk_metrics::EtcdOp::Txn,
    };
    rk_metrics::global()
        .etcd()
        .observe_request(op, gr.group, gr.resource, latency);
}

/// F-173: keeps the built-in `metrics.k8s.io` covering every Node
/// ([`crate::node_metrics::remote`]); `local` is this server's own node,
/// `None` on an HA voter. Without the API, or when the kubelet scrape
/// client cannot be built (logged), only `local` is served.
fn spawn_metrics_node_sources<S: KvStore + 'static>(
    api: Option<&Arc<rk_metrics_api::MetricsApi>>,
    pipeline: &Arc<ApiPipeline<S>>,
    local: Option<Arc<dyn rk_metrics_api::MetricsSource>>,
    pki: &ClusterPki,
    allow_loopback: bool,
    signal: ShutdownSignal,
) -> Option<JoinHandle<()>> {
    use crate::node_metrics::remote::{kubelet_scrape_tls, spawn_node_sources};
    let api = api?;
    match kubelet_scrape_tls(pki) {
        Ok(tls) => Some(spawn_node_sources(
            Arc::clone(api),
            Arc::downgrade(pipeline),
            local,
            tls,
            allow_loopback,
            signal,
        )),
        Err(e) => {
            log::warn(
                "metrics-api",
                "remote nodes disabled",
                format!("kubelet scrape client: {e}; serving the local node only"),
            );
            None
        }
    }
}

/// The local node's `metrics.k8s.io` source: cgroup v2 usage under
/// `rustkube-rt`'s cgroup parent ([`crate::node_metrics::usage_mode`]: the
/// managed runtime's owned subtree with `--spawn-runtime`, an external
/// runtime's `--rt-cgroup-parent`, else `rustkube-rt`'s default parent), or
/// synthetic request-sized usage with `--fake-runtime`.
fn local_node_metrics_source<S: KvStore + 'static>(
    config: &ServerConfig,
    pipeline: &Arc<ApiPipeline<S>>,
) -> Arc<dyn rk_metrics_api::MetricsSource> {
    use crate::node_metrics::{CGROUP_V2_ROOT, LocalNodeSource, pipeline_pod_lister, usage_mode};
    Arc::new(LocalNodeSource::new(
        config.node_name.clone(),
        PathBuf::from(CGROUP_V2_ROOT),
        usage_mode(config),
        pipeline_pod_lister(Arc::downgrade(pipeline), config.node_name.clone()),
    ))
}

/// Private internal `Loopback` handed solely to
/// [`run_kubernetes_endpoint_slice_reconciler`]: authorized exclusively by
/// [`KubernetesSliceReconcilerAuthorizer`] (`get`/`create`/`update`/`delete`
/// on `discovery.k8s.io/endpointslices` `default/kubernetes`) and never
/// exposed to HTTPS or [`ServerHandle`]. Shares the main [`ApiPipeline`]'s
/// catalog, admission chain, and allocators via `with_authorizer_override`.
pub(crate) fn kubernetes_slice_reconciler_loopback_shared<S>(
    loopback: &AuditingLoopback<S>,
    audit: &Arc<AuditSink>,
) -> AuditingLoopback<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    AuditingLoopback::new(
        loopback
            .inner()
            .with_authorizer_override(AuditingAuthorizer::new(
                KubernetesSliceReconcilerAuthorizer,
                Arc::clone(audit),
            )),
        Arc::clone(audit),
    )
}

/// Standalone store-backed variant used by unit tests in `apiserver_leases`
/// that construct a reconciler without a full `SingleNodeServer`.
#[cfg(test)]
pub(crate) fn kubernetes_slice_reconciler_loopback<S>(
    store: &S,
    audit: &Arc<AuditSink>,
) -> AuditingLoopback<S>
where
    S: KvStore + Clone + 'static,
    S::Watch: 'static,
{
    let pipeline = Arc::new(new_pipeline(
        store,
        rk_apiserver::alloc::ServiceAllocConfig::default(),
        AuditingAuthorizer::new(KubernetesSliceReconcilerAuthorizer, Arc::clone(audit)),
        &PodSecurityExemptions::default(),
        crate::config::DEFAULT_EVENT_TTL,
    ));
    pipeline.mark_not_ready();
    AuditingLoopback::new(LoopbackClient::new(pipeline), Arc::clone(audit))
}

/// Private internal `Loopback` handed solely to
/// [`run_default_service_cidr_reconciler`]: authorized exclusively by
/// [`DefaultServiceCidrReconcilerAuthorizer`] (`get`/`create`/`update` on
/// `networking.k8s.io/servicecidrs` `kubernetes` and `get`/`update`/`patch` on
/// its `/status` subresource) and never exposed to HTTPS or [`ServerHandle`].
/// Shares the main [`ApiPipeline`]'s catalog, admission chain, and allocators.
pub(crate) fn default_service_cidr_reconciler_loopback<S>(
    loopback: &AuditingLoopback<S>,
    audit: &Arc<AuditSink>,
) -> AuditingLoopback<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    AuditingLoopback::new(
        loopback
            .inner()
            .with_authorizer_override(AuditingAuthorizer::new(
                DefaultServiceCidrReconcilerAuthorizer,
                Arc::clone(audit),
            )),
        Arc::clone(audit),
    )
}

/// Private internal `Loopback` for the HA Lease-takeover reconciler of
/// `default/kubernetes` Service / Endpoints / EndpointSlice: authorized
/// exclusively by [`KubernetesServiceEndpointsAuthorizer`] and never exposed
/// to HTTPS or [`ServerHandle`] (callers additionally wrap it in a Lease-term
/// fence). Shares the main [`ApiPipeline`]'s catalog, admission chain, and
/// service allocators.
pub(crate) fn kubernetes_service_endpoints_loopback_shared<S>(
    loopback: &AuditingLoopback<S>,
    audit: &Arc<AuditSink>,
) -> AuditingLoopback<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    AuditingLoopback::new(
        loopback
            .inner()
            .with_authorizer_override(AuditingAuthorizer::new(
                KubernetesServiceEndpointsAuthorizer,
                Arc::clone(audit),
            )),
        Arc::clone(audit),
    )
}

/// Standalone store-backed variant used by unit tests in `apiserver_leases`
/// that construct a reconciler without a full `SingleNodeServer`.
#[cfg(test)]
pub(crate) fn kubernetes_service_endpoints_loopback<S>(
    store: &S,
    service_alloc: rk_apiserver::alloc::ServiceAllocConfig,
    audit: &Arc<AuditSink>,
    event_ttl: Duration,
) -> AuditingLoopback<S>
where
    S: KvStore + Clone + 'static,
    S::Watch: 'static,
{
    let pipeline = Arc::new(new_pipeline(
        store,
        service_alloc,
        AuditingAuthorizer::new(KubernetesServiceEndpointsAuthorizer, Arc::clone(audit)),
        &PodSecurityExemptions::default(),
        event_ttl,
    ));
    pipeline.mark_not_ready();
    AuditingLoopback::new(LoopbackClient::new(pipeline), Arc::clone(audit))
}

/// Private internal `Loopback` for the HA controller-manager term's CoreDNS
/// add-on reconcile ([`crate::coredns::reconcile_for_term`]): authorized
/// exclusively by [`CorednsAddonAuthorizer`] and never exposed to HTTPS or
/// [`ServerHandle`] (callers additionally wrap it in a Lease-term fence).
/// Shares the main [`ApiPipeline`]'s catalog, admission chain, and allocators,
/// omitting ONLY [`crate::authz::NODE_CONFIG_CREATE_GUARD`] (the external-only
/// create guard for `kube-system/rustkube-node-config`) so the HA publisher
/// can create and reconcile worker settings on startup and leader changes
/// while every external/HTTPS pipeline keeps the guard intact.
pub(crate) fn coredns_addon_loopback<S>(
    loopback: &AuditingLoopback<S>,
    audit: &Arc<AuditSink>,
) -> AuditingLoopback<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    AuditingLoopback::new(
        loopback
            .inner()
            .with_authorizer_override_without_admission_plugin(
                AuditingAuthorizer::new(CorednsAddonAuthorizer, Arc::clone(audit)),
                crate::authz::NODE_CONFIG_CREATE_GUARD,
            ),
        Arc::clone(audit),
    )
}

/// Runs the `flowcontrol.apiserver.k8s.io/v1` controller (bootstrap
/// maintenance + live APF reload + `FlowSchema` / `PriorityLevelConfiguration`
/// status) until `shutdown`.
pub(crate) async fn run_flowcontrol<S>(pipeline: Arc<ApiPipeline<S>>, mut shutdown: ShutdownSignal)
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(None);
    let ctl = tokio::spawn(pipeline.run_flowcontrol_controller(stop_rx));
    shutdown.cancelled().await;
    stop_tx.send_replace(Some(tokio::time::Instant::now()));
    let _joined = ctl.await;
}

/// Runs the legacy ServiceAccount token tracking controller (upstream
/// `start-legacy-token-tracking-controller`:
/// [`ApiPipeline::run_legacy_token_tracking`] creates
/// `kube-system/kube-apiserver-legacy-service-account-token-tracking` when
/// absent, retrying in the background) until `shutdown`. Startup never
/// waits for it.
pub(crate) async fn run_legacy_token_tracking_controller<S>(
    pipeline: Arc<ApiPipeline<S>>,
    mut shutdown: ShutdownSignal,
) where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(None);
    let ctl = tokio::spawn(pipeline.run_legacy_token_tracking(stop_rx));
    shutdown.cancelled().await;
    stop_tx.send_replace(Some(tokio::time::Instant::now()));
    let _joined = ctl.await;
}

/// Bound on the graceful Raft leadership handoff of a stopping HA leader (a
/// caught-up target takes over in about one round trip; a transfer the target
/// never completes is abandoned by the leader after two election timeouts).
pub(crate) const HA_STEP_DOWN_TIMEOUT: Duration = Duration::from_secs(3);
// F-181 (Savant S-23): after a graceful node shutdown drained the pods, the
// server steps down as HA leader and stops the managed runtime before it
// releases the logind lock; those bounds must fit the kubelet's reserve for
// them, or logind's `InhibitDelayMaxSec` expires mid-stop. (Moved here from
// managed_rt when it became its own crate.)
#[cfg(target_os = "linux")]
const _: () = assert!(
    HA_LEADER_RELEASE_TIMEOUT.as_secs()
        + HA_STEP_DOWN_TIMEOUT.as_secs()
        + crate::managed_rt::STOP_GRACE.as_secs()
        + crate::managed_rt::KILL_CONFIRM.as_secs()
        <= rk_kubelet::logind::RUNTIME_STOP_ALLOWANCE.as_secs()
);

/// Graceful stop of an HA voter: if it is the Raft leader, transfers leadership
/// to the reachable voter with the highest match index and waits (bounded) for
/// it to take over. A follower, a closed replica, or a failed / timed-out
/// transfer only logs: shutdown always proceeds (the remaining voters then elect
/// a leader after one election timeout, exactly as on a crash).
pub(crate) async fn step_down_ha_leader(ha: &HaRaftStore) {
    if ha.is_closed() || ha.leader_hint() != ha.id() {
        return;
    }
    let started = Instant::now();
    let from = ha.id();
    match tokio::time::timeout(HA_STEP_DOWN_TIMEOUT, ha.step_down()).await {
        Ok(Ok(to)) => log::info(
            "raft-ha",
            "leadership_transferred",
            format!(
                "from={from} to={to} elapsed_ms={}",
                started.elapsed().as_millis()
            ),
        ),
        Ok(Err(e)) => log::warn(
            "raft-ha",
            "leadership_transfer_failed",
            format!("from={from} error={}", log::quote_value(&e.to_string())),
        ),
        Err(_elapsed) => log::warn(
            "raft-ha",
            "leadership_transfer_timeout",
            format!(
                "from={from} timeout_ms={}",
                HA_STEP_DOWN_TIMEOUT.as_millis()
            ),
        ),
    }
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

pub(crate) struct ComponentTaskGuard(pub(crate) Arc<AtomicBool>);

impl Drop for ComponentTaskGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Debug)]
enum ComponentProbe {
    /// Component has not started or its probe is unavailable (`Unknown`).
    Unknown(String),
    /// Component is disabled or explicitly unhealthy (`False`).
    Unhealthy(String),
    /// Live task liveness flags: healthy iff every flag stays `true`.
    Live(Vec<Arc<AtomicBool>>, &'static str),
}

impl ComponentProbe {
    fn evaluate(&self, name: &str) -> rk_apiserver::ComponentHealth {
        match self {
            Self::Unknown(why) => rk_apiserver::ComponentHealth {
                name: name.to_owned(),
                healthy: None,
                message: String::new(),
                error: why.clone(),
            },
            Self::Unhealthy(why) => rk_apiserver::ComponentHealth {
                name: name.to_owned(),
                healthy: Some(false),
                message: String::new(),
                error: why.clone(),
            },
            Self::Live(flags, exit_reason) => {
                if flags.is_empty() {
                    rk_apiserver::ComponentHealth {
                        name: name.to_owned(),
                        healthy: None,
                        message: String::new(),
                        error: "component liveness probe unavailable".to_owned(),
                    }
                } else if flags.iter().all(|f| f.load(Ordering::Acquire)) {
                    rk_apiserver::ComponentHealth {
                        name: name.to_owned(),
                        healthy: Some(true),
                        message: "ok".to_owned(),
                        error: String::new(),
                    }
                } else {
                    rk_apiserver::ComponentHealth {
                        name: name.to_owned(),
                        healthy: Some(false),
                        message: String::new(),
                        error: (*exit_reason).to_owned(),
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct ComponentHealthState {
    scheduler: ComponentProbe,
    controller_manager: ComponentProbe,
    etcd: ComponentProbe,
}

/// Live per-component health tracker for `v1` `componentstatuses`
/// (`scheduler`, `controller-manager`, `etcd-0`): reports `Healthy` while a
/// component's tasks are alive, `Unhealthy` if any component task exits (or is
/// disabled/fenced), and `Unknown` when a probe is not yet attached or
/// unavailable.
#[derive(Debug)]
pub(crate) struct ComponentHealthTracker {
    state: std::sync::Mutex<ComponentHealthState>,
}

impl ComponentHealthTracker {
    pub(crate) fn new(controllers_enabled: bool) -> Self {
        let controller_manager = if controllers_enabled {
            ComponentProbe::Unknown("controller-manager probe unavailable: not started".to_owned())
        } else {
            ComponentProbe::Unhealthy(
                "the in-process controller manager is disabled (--no-controllers)".to_owned(),
            )
        };
        Self {
            state: std::sync::Mutex::new(ComponentHealthState {
                scheduler: ComponentProbe::Unknown(
                    "scheduler probe unavailable: not started".to_owned(),
                ),
                controller_manager,
                etcd: ComponentProbe::Unknown("storage probe unavailable: not started".to_owned()),
            }),
        }
    }

    pub(crate) fn start_scheduler(&self) -> Arc<AtomicBool> {
        let alive = Arc::new(AtomicBool::new(true));
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.scheduler = ComponentProbe::Live(vec![Arc::clone(&alive)], "scheduler task exited");
        alive
    }

    pub(crate) fn attach_controller_manager(&self, flags: Vec<Arc<AtomicBool>>) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.controller_manager = ComponentProbe::Live(flags, "controller-manager task exited");
    }

    pub(crate) fn mark_etcd_running(&self) {
        let alive = Arc::new(AtomicBool::new(true));
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.etcd = ComponentProbe::Live(vec![alive], "storage engine stopped");
    }

    pub(crate) fn mark_etcd_stopped(&self) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.etcd = ComponentProbe::Unhealthy("storage engine shut down".to_owned());
    }

    /// Evaluates live health for `scheduler`, `controller-manager` and `etcd-0`.
    /// `store_fenced`: `None` when the storage probe handle is unavailable
    /// (`Unknown`), `Some(true)` when fenced (`Unhealthy`), `Some(false)` when
    /// healthy.
    pub(crate) fn snapshot(
        &self,
        store_fenced: Option<bool>,
    ) -> Vec<rk_apiserver::ComponentHealth> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let etcd = match (&st.etcd, store_fenced) {
            (ComponentProbe::Unhealthy(_), _) | (_, Some(false)) => st.etcd.evaluate("etcd-0"),
            (_, None) => rk_apiserver::ComponentHealth {
                name: "etcd-0".to_owned(),
                healthy: None,
                message: String::new(),
                error: "storage probe unavailable".to_owned(),
            },
            (_, Some(true)) => rk_apiserver::ComponentHealth {
                name: "etcd-0".to_owned(),
                healthy: Some(false),
                message: String::new(),
                error: "storage engine is fenced".to_owned(),
            },
        };
        vec![
            st.scheduler.evaluate("scheduler"),
            st.controller_manager.evaluate("controller-manager"),
            etcd,
        ]
    }
}

/// Every resource the external pipeline serves that a controller can list,
/// watch and delete — built-in groups and established custom resources, in
/// every served version — as the controller manager's authoritative
/// discovery ([`rk_controller_manager::ResourceRegistry::set_discovery_source`]).
///
/// Upstream's namespace deleter and garbage collector read exactly this
/// from discovery (`ServerPreferredNamespacedResources` /
/// `GetDeletableResources`, filtered by verbs). A surface that cannot be
/// read (CRDs not loaded or not reconciled) is an error, never "empty".
async fn served_deletable_resources<S>(
    pipeline: &ApiPipeline<S>,
    last_snapshot: &std::sync::Mutex<Option<Arc<rk_apiserver::catalog::CatalogSnapshot>>>,
) -> Result<rk_controller_manager::DiscoveryPoll, String>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let snapshot = Box::pin(pipeline.discovery_snapshot())
        .await
        .map_err(|e| format!("unable to read the served API resources: {}", e.message()))?;
    {
        let prev = last_snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if prev.as_ref().is_some_and(|p| Arc::ptr_eq(p, &snapshot)) {
            return Ok(rk_controller_manager::DiscoveryPoll::NotModified);
        }
    }
    let mut out = Vec::new();
    for group in snapshot.served_groups() {
        for version in &group.versions {
            for r in &version.resources {
                let has = |verb: &str| r.verbs.iter().any(|v| v == verb);
                if !r.resource.contains('/') && has("delete") && has("list") && has("watch") {
                    out.push(rk_controller_manager::ResourceInfo::new(
                        &group.name,
                        &version.version,
                        &r.resource,
                        &r.kind,
                        r.namespaced,
                    ));
                }
            }
        }
    }
    *last_snapshot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot);
    Ok(rk_controller_manager::DiscoveryPoll::Modified(out))
}

pub(crate) fn start_core_controllers<C, S>(
    config: &ServerConfig,
    loopback: &C,
    pipeline: &Arc<ApiPipeline<S>>,
    root_ca_pem: &str,
    hpa_metrics: Option<rk_controller_manager::podautoscaler::metrics::MetricsFetch>,
) -> Result<ManagerHandle, ServerError>
where
    C: RkClient + Clone + 'static,
    S: KvStore + 'static,
    S::Watch: 'static,
{
    use rk_controller_manager::ControllerName;
    // The registry starts from the built-in kinds and follows what the
    // server really serves (other groups, custom resources): at start-up, on
    // every CustomResourceDefinition change, and before each namespace
    // deletion pass.
    let registry = rk_controller_manager::ResourceRegistry::builtin();
    // `resource.k8s.io/v1` is always served by this server; register
    // `ResourceClaim` up front so `ResourceQuota` builds its shared informer
    // immediately rather than falling back to uncached polling.
    registry.register(rk_controller_manager::ResourceInfo::new(
        "resource.k8s.io",
        "v1",
        "resourceclaims",
        "ResourceClaim",
        true,
    ));
    let pipeline = Arc::clone(pipeline);
    let weak_scale = Arc::downgrade(&pipeline);
    registry.set_scale_lookup(Arc::new(move |gvr| {
        let pipe = weak_scale.upgrade()?;
        let snap = pipe.catalog().snapshot();
        let v = snap.served_version(&gvr.group, &gvr.version)?;
        let r = v.resources.iter().find(|r| r.resource == gvr.resource)?;
        Some(r.subresources.iter().any(|s| s.name == "scale"))
    }));
    // The tokens controller signs legacy Secret tokens with the server's
    // own ServiceAccount key (skipped without one).
    let sa_token_issuer = pipeline.token_issuer().cloned();
    let vap_schema = crate::vap_schema::policy_schema_source(&pipeline);
    let last_snapshot = Arc::new(std::sync::Mutex::new(None));
    registry.set_conditional_discovery_source(Arc::new(move || {
        let pipeline = Arc::clone(&pipeline);
        let last_snapshot = Arc::clone(&last_snapshot);
        Box::pin(async move { served_deletable_resources(&pipeline, &last_snapshot).await })
    }));
    let cfg = ControllerManagerConfig {
        // NEVER `ServiceAccount`: `run_default_sa_controller` is the single
        // owner of `default` ServiceAccounts (see `CORE_CONTROLLERS`).
        // F-113: never a controller the server also runs standalone.
        controllers: core_manager_controllers(config),
        root_ca_pem: Some(root_ca_pem.to_owned()),
        request: RequestContext::new(controller_manager_identity())
            .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
        // The two controllers that act on every served resource run under
        // their own upstream-shaped roles (wildcard rules no other
        // controller holds).
        controller_requests: vec![
            (
                ControllerName::GarbageCollector,
                RequestContext::new(crate::authz::garbage_collector_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
            (
                ControllerName::Namespace,
                RequestContext::new(crate::authz::namespace_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
            // KEP-4192 (GA, default-on upstream in v1.37): upstream's own
            // `storage-version-migrator-controller` identity (V13 grant).
            (
                ControllerName::StorageVersionMigrator,
                RequestContext::new(crate::authz::storage_version_migrator_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
            // Upstream's `ephemeral-volume-controller` identity (V15 grant).
            (
                ControllerName::EphemeralVolume,
                RequestContext::new(crate::authz::ephemeral_volume_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
            // Upstream's `clusterrole-aggregation-controller` identity (V16 grant).
            (
                ControllerName::ClusterRoleAggregation,
                RequestContext::new(crate::authz::clusterrole_aggregation_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
            // `service-lb-controller` (V18 grant).
            (
                ControllerName::ServiceLb,
                RequestContext::new(crate::authz::service_lb_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
            // Upstream's `validatingadmissionpolicy-status-controller`
            // identity (V19 grant).
            (
                ControllerName::ValidatingAdmissionPolicyStatus,
                RequestContext::new(crate::authz::vap_status_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
            // Upstream's `resourcequota-controller` identity (V20 grant).
            (
                ControllerName::ResourceQuota,
                RequestContext::new(crate::authz::resourcequota_controller_identity())
                    .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ),
        ],
        registry,
        // Match upstream `kube-controller-manager` default `GCIgnoredResources`
        // (`cmd/kube-controller-manager/app/options/options.go:241-246`,
        // `pkg/controller/garbagecollector/graph_builder.go:411-421`): GC
        // neither monitors nor graphs `""/events` or `events.k8s.io/events`,
        // while `registry` (and therefore Namespace deletion) keeps them.
        gc_ignored_resources: rk_controller_manager::default_ignored_resources(),
        node_lifecycle: node_lifecycle_config(config),
        hpa_metrics,
        sa_token_issuer,
        service_lb: crate::lb::controller_config(config)?,
        // RC16FB-03-A: policies are type checked against the served schemas.
        vap_schema: Some(vap_schema),
        ..ControllerManagerConfig::default()
    };
    #[cfg(feature = "embedded-controllers")]
    {
        ControllerManager::new(loopback.clone(), cfg)
            .start()
            .map_err(|e| err_server(format!("start rk-controller-manager: {e}")))
    }
    #[cfg(not(feature = "embedded-controllers"))]
    {
        let starter = CONTROLLER_STARTER
            .get()
            .copied()
            .ok_or_else(|| err_server("controller starter not registered"))?;
        let client = (loopback as &dyn std::any::Any)
            .downcast_ref::<crate::NodeClient>()
            .ok_or_else(|| err_server("external controller starter requires NodeClient"))?;
        starter(client.clone(), cfg)
            .map_err(|e| err_server(format!("start rk-controller-manager: {e}")))
    }
}

/// Callback that starts `rk-controller-manager` when `embedded-controllers` is disabled.
pub type ControllerStarter =
    fn(crate::NodeClient, ControllerManagerConfig) -> Result<ManagerHandle, String>;

static CONTROLLER_STARTER: std::sync::OnceLock<ControllerStarter> = std::sync::OnceLock::new();

/// Registers the external `rk-controller-manager` starter (used by the `rustkube`
/// multicall binary when built without `embedded-controllers`).
pub fn register_controller_starter(starter: ControllerStarter) {
    CONTROLLER_STARTER.get_or_init(|| starter);
}

/// NodeLifecycle tuning: upstream v1.37 defaults, except that
///
/// * in agent-join mode a joined worker is declared unreachable after the
///   server's `node_lease_grace` (the `node-monitor-grace-period` it has
///   always promised its agents; never below
///   [`crate::config::MIN_CONTROLLER_NODE_LEASE_GRACE`]) instead of
///   upstream's 50s;
/// * the controller restarts with the whole control plane, so a node that
///   predates it is judged on its PERSISTED heartbeat age instead of a
///   fresh grace period (a worker that died during the outage is not
///   schedulable again after the restart) — except the server's own Node,
///   whose in-process kubelet only starts renewing after the controller
///   manager is up.
fn node_lifecycle_config(
    config: &ServerConfig,
) -> rk_controller_manager::workloads::NodeLifecycleConfig {
    let mut nl = rk_controller_manager::workloads::NodeLifecycleConfig::default();
    if let Some(join) = &config.agent_join {
        nl.grace_period = join
            .node_lease_grace
            .max(crate::config::MIN_CONTROLLER_NODE_LEASE_GRACE);
    }
    nl.seed_persisted_heartbeat = true;
    nl.unseeded_nodes = vec![config.node_name.clone()];
    nl
}
/// Opens the kubelet's durable checkpoint directory: allocations, actuated
/// resources, user-namespace ranges and container history (F-340) survive
/// a kubelet restart (containers keep running in the runtime). A real
/// runtime (rt, CRI) never runs on volatile history: failing to open it
/// fails startup.
fn open_kubelet_checkpoints(kcfg: &mut KubeletConfig) -> Result<(), ServerError> {
    let checkpoints =
        rk_kubelet::checkpoint::CheckpointDir::open(&kcfg.root_dir.join("checkpoints"))
            .map_err(|e| err_kubelet(format!("open kubelet checkpoint directory: {e}")))?;
    kcfg.checkpoints = Some(Arc::new(checkpoints));
    Ok(())
}

fn build_kubelet_config(
    config: &ServerConfig,
    kubelet_port: Option<u16>,
    healthz_port: u16,
) -> KubeletConfig {
    let mut kcfg = KubeletConfig::new(&config.node_name);
    kcfg.internal_ips = vec![config.node_ip.to_string()];
    if let Some(net) = config.ipv6_node_network {
        kcfg.internal_ips.push(net.address.to_string());
        kcfg.secondary_pod_cidr = Some(net.pods.to_string());
    }
    // `daemonEndpoints.kubeletEndpoint.Port`: where the endpoint really listens.
    if let Some(port) = kubelet_port {
        kcfg.kubelet_port = i32::from(port);
    }
    kcfg.healthz_port = healthz_port;
    kcfg.root_dir = config.data_dir.join("kubelet");
    kcfg.pod_resources_socket = Some(kcfg.root_dir.join("pod-resources").join("kubelet.sock"));
    kcfg.set_log_layout(&config.log_layout());
    kcfg.static_pod_path.clone_from(&config.pod_manifest_path);
    kcfg.volume_plugin_dir = config.effective_volume_plugin_dir();
    kcfg.enable_system_log_query = config.enable_system_log_query;
    if config.local_csi {
        kcfg.labels.insert(
            rk_csi_local::TOPOLOGY_KEY.to_owned(),
            config.node_name.clone(),
        );
    }
    // `--lb-mode=l2`: the lease is the liveness signal layer-2 failover
    // waits on, so it renews faster than the 10 s default.
    if let Some(every) = config.lb.lease_renew_interval() {
        kcfg.lease_renew_interval = kcfg.lease_renew_interval.min(every);
    }
    let mut resources = rk_kubelet::allocation::detect_host_resources(
        &config.data_dir,
        config.rt_pod_cgroup_parent.as_deref(),
    );
    config.node_resources.apply_to(&mut resources);
    kcfg.resources = resources;
    kcfg.cluster_dns = vec![config.effective_cluster_dns_ip().to_string()];
    kcfg.cluster_domain.clone_from(&config.cluster_domain);
    kcfg.resolv_conf_path.clone_from(&config.resolv_conf);
    kcfg.kubernetes_service_host = Some(config.kubernetes_service_ip().to_string());
    kcfg.kubernetes_service_port = Some(443);
    kcfg.eviction = config.eviction.clone();
    kcfg.node_shutdown = config.node_shutdown.clone();
    kcfg
}

/// Annotation carrying a pod's memory working set (a quantity) for the
/// **fake** runtime only: it has no cgroups to read, so hermetic gates
/// state the usage the eviction ranking should see.
pub const FAKE_MEMORY_USAGE_ANNOTATION: &str = "fake.rustkube.io/memory-working-set";

/// Per-pod usage for the eviction manager.
fn eviction_pod_usage(
    cgroup_root: Option<&rustkube_kubelet_rt::PinnedDir>,
    rt_state_dir: &Path,
    kubelet_root: &Path,
    log_root: &Path,
    fake: bool,
    pod: &rk_api_core::core_v1::Pod,
) -> Option<rk_kubelet::eviction::PodUsage> {
    let names = || {
        let spec = &pod.spec;
        spec.containers
            .iter()
            .flatten()
            .chain(&spec.init_containers)
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
    };
    if !fake {
        return rustkube_kubelet_rt::pod_eviction_usage(
            cgroup_root,
            rt_state_dir,
            kubelet_root,
            log_root,
            &pod.metadata.namespace,
            &pod.metadata.name,
            &pod.metadata.uid,
            &names(),
        );
    }
    let raw = pod
        .metadata
        .annotations
        .as_ref()?
        .get(FAKE_MEMORY_USAGE_ANNOTATION)?;
    let used = rk_api_meta::Quantity::parse(raw).ok()?.as_bytes_i64()?;
    let used = u64::try_from(used).ok()?;
    Some(rk_kubelet::eviction::PodUsage {
        memory_working_set: used,
        containers: names().into_iter().map(|n| (n.to_owned(), used)).collect(),
        ..rk_kubelet::eviction::PodUsage::default()
    })
}

/// Installs the host stats source of the eviction manager: `/proc`, the
/// kubelet root (`nodefs`) and the image store (`imagefs` — always observed
/// even on a shared filesystem so `imagefs.*` thresholds stay active); per-pod
/// memory/PID usage from pod cgroups and disk bytes/inodes from the pod's
/// runtime/volume/log directories.
fn install_eviction_provider(
    config: &ServerConfig,
    eviction: &rk_kubelet::eviction::EvictionManager,
    fake: bool,
) {
    let node_fs = config.data_dir.join("kubelet");
    let images = config.data_dir.join("images");
    // Ensure nodefs/imagefs directories resolve to a live path even in fake
    // mode before OciImageService creates `images/`: always populate both
    // `nodefs.*` and `imagefs.*` observations, even on a shared filesystem.
    let node_fs_stat = if node_fs.exists() {
        node_fs.clone()
    } else {
        config.data_dir.clone()
    };
    let image_fs_stat = if images.exists() {
        images
    } else {
        node_fs_stat.clone()
    };
    let rt_state_dir = config.data_dir.join("kubelet-rt");
    let log_root = config.effective_log_root();
    let root = if fake {
        None
    } else {
        config.rt_pod_cgroup_root.clone()
    };
    let provider = rk_kubelet::eviction::HostSummaryProvider::new(
        node_fs_stat,
        Some(image_fs_stat),
        move |pod| eviction_pod_usage(root.as_ref(), &rt_state_dir, &node_fs, &log_root, fake, pod),
    );
    eviction.set_provider(Arc::new(provider));
}

/// Pre-creates the standard kubelet subdirectories (`pods`, `plugins`,
/// `plugins_registry`) beneath `root_dir`, matching upstream kubelet
/// `setupDataDirs` (`pkg/kubelet/kubelet.go`).
///
/// CSI driver pods (`csi-hostpath`, CSI mock driver, `node-driver-registrar`)
/// mount these hostPaths with `type: Directory`, which fails pod creation if
/// absent. Idempotent: existing directories, mounts, and files are untouched.
fn ensure_kubelet_dirs(root_dir: &Path) -> Result<(), ServerError> {
    for sub in ["pods", "plugins", "plugins_registry"] {
        let dir = root_dir.join(sub);
        std::fs::create_dir_all(&dir)
            .map_err(|e| err_kubelet(format!("create kubelet directory {}: {e}", dir.display())))?;
    }
    Ok(())
}

/// Builds the `RuntimeMode::Rt` kubelet and its HTTPS endpoint.
#[allow(clippy::too_many_arguments)]
async fn build_rt_kubelet<S>(
    config: &ServerConfig,
    socket: &Path,
    mut kcfg: KubeletConfig,
    loopback: AuditingLoopback<S>,
    endpoint: KubeletEndpointSetup,
    local_csi: &LocalCsi,
    clock: Arc<SystemClock>,
    add_gate: Option<&CniAddGate>,
) -> Result<(KubeletInstance<S>, KubeletEndpoint), ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let log_root = kcfg.log_root.clone();
    ensure_kubelet_dirs(&kcfg.root_dir)?;
    rk_kubelet::log_layout::ensure_log_dirs(&config.log_layout())
        .map_err(|e| err_kubelet(format!("create kubelet log directories: {e}")))?;
    open_kubelet_checkpoints(&mut kcfg)?;
    kcfg.device_plugins = config.device_plugin_dir.clone().map(|dir| {
        rk_kubelet::devices::DevicePluginsHandle::serve_dir_with_cleanup(
            dir,
            config.clear_device_plugin_sockets,
        )
    });
    let run_dir = socket
        .parent()
        .map_or_else(|| PathBuf::from(DEFAULT_RUN_DIR), Path::to_path_buf);
    let rt_cfg = RtRuntimeConfig {
        socket: socket.to_path_buf(),
        run_dir,
        state_dir: config.data_dir.join("kubelet-rt"),
        event_buffer: 1024,
        pod_cgroup_parent: config.rt_pod_cgroup_parent.clone(),
        pod_cgroup_root: config.rt_pod_cgroup_root.clone(),
        // Managed rt runs `--isolation full` in the instance-owned
        // cgroup subtree; external rt negotiates capability via Version.
        resource_update: config.managed_runtime.is_some(),
        // `managed_rt::anchor_argv`'s `--volume-root`: non-hostPath pod
        // volumes stay confined beneath it; kubelet-authorized hostPath
        // volumes are passed as pinned `O_PATH` fds over `SCM_RIGHTS`
        // (while legacy pre-upgrade `rustkube-rt-staging` mounts are still
        // detached on pod deletion).
        volume_root: Some(kcfg.root_dir.join("pods")),
        // External CSI `NodePublishVolume` targets
        // (`crate::csi::csi_root(..)/pods/...`) lie outside `--volume-root`:
        // passed as pinned `O_PATH` fds after a beneath-root identity check.
        csi_publish_root: Some(crate::csi::csi_root(&kcfg.root_dir).join("pods")),
        ..RtRuntimeConfig::default()
    };
    let runtime = Arc::new(RtPodRuntime::new(rt_cfg));
    if config.managed_runtime.is_none() {
        let _ = runtime.probe_capabilities();
    }
    let registry = config.registry_config()?;
    let images = Arc::new(
        OciImageService::new(config.data_dir.join("images"), registry)
            .map(|s| {
                s.with_unpack_options(config.oci_unpack_options())
                    .with_max_concurrent_layers(config.memory_profile.oci_max_concurrent_layers())
            })
            .map_err(|e| err_kubelet(format!("init OCI image service: {e}")))?,
    );
    let (volumes, dra_plugins) =
        build_rt_volume_manager_synced(config, local_csi, loopback.clone())?;
    let volumes = Arc::new(volumes);
    kcfg.dra_plugins = dra_plugins;
    // `--cni-conf-dir`, or the server-written default (`crate::default_cni`)
    // over the Node's claimed podCIDR. Offloaded via `spawn_blocking` because
    // default CNI writes `fsync` and `pod_masq`/`forward_accept` invoke
    // `iptables` with blocking retries (`std::thread::sleep`).
    let net_config = config.clone();
    let net_pod_cidr = kcfg.pod_cidr.clone();
    let (cni, masq) = tokio::task::spawn_blocking(move || {
        let cni = crate::default_cni::effective(&net_config, net_pod_cidr.as_deref())?;
        // Its pods' egress masquerade (`ipMasq: false`), before any pod starts.
        let masq = if matches!(
            crate::default_cni::plan(&net_config),
            crate::default_cni::Plan::Write(_)
        ) {
            let overlay = &net_config.pod_overlay;
            let overlay_device = overlay
                .backend
                .uses_overlay()
                .then_some(overlay.vxlan.device.as_str());
            let masq = crate::pod_masq::ensure(&[net_config.pod_cidr], overlay_device);
            // Same-node pod -> pod is forwarded: a Docker/ufw FORWARD DROP would eat it.
            crate::forward_accept::ensure_logged(&[net_config.pod_cidr]);
            masq
        } else {
            Ok(())
        };
        Ok::<_, ServerError>((cni, masq))
    })
    .await
    .map_err(|e| err_kubelet(format!("node network setup join: {e}")))??;
    if let Err(e) = masq {
        log::warn(
            "node-network",
            "masquerade_failed",
            format!("error={}", log::quote_value(&e)),
        );
    }
    let cni_cfg = CniRuntimeConfig {
        conf_dir: cni.conf_dir,
        bin_dirs: cni.bin_dirs,
        state_dir: config.data_dir.join("cni"),
        ..CniRuntimeConfig::default()
    };
    let mut network = CniNetwork::new(CniRuntime::new(cni_cfg).with_builtin_plugins(true));
    if let Some(gate) = add_gate {
        network = network.with_add_gate(gate.clone());
    }
    let network = Arc::new(network);
    let deps = Deps::<NodeKubeletEnv<S::RuntimeClient>> {
        client: Arc::new(S::wrap_runtime_client(loopback)),
        runtime: Arc::new(NodePodRuntime::Rt(Arc::clone(&runtime))),
        images: Arc::new(NodeImageService::Oci(images)),
        volumes: Arc::new(NodeVolumeManager::Host(volumes)),
        network: Arc::new(NodePodNetwork::Cni(network)),
        clock,
    };
    let kubelet =
        Kubelet::new(deps, kcfg).map_err(|e| err_kubelet(format!("init rt kubelet: {e}")))?;
    install_eviction_provider(config, kubelet.eviction(), false);
    let pods = kubelet.pod_lookup();
    let endpoint = endpoint.start(config, NodeRuntime::Rt(runtime), pods, log_root)?;
    Ok((
        KubeletInstance {
            kubelet,
            fake: None,
        },
        endpoint,
    ))
}

struct SharedServiceInformerGuard<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    // Keeping `SharedInformerFactory` alive alongside `FactoryHandle` is
    // required because `FactoryHandle` subscribes to the factory's parent
    // `ShutdownController`; dropping the factory cancels all reflector tasks.
    _factory: SharedInformerFactory<AuditingLoopback<S>>,
    handle: FactoryHandle,
}

impl<S> SharedServiceInformerGuard<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    async fn shutdown_and_join(self) {
        self.handle.shutdown_and_join().await;
    }
}

struct SharedServiceInformers<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    service: SharedIndexInformer<ServiceObj>,
    endpointslices: Option<SharedIndexInformer<crate::dns::EndpointSliceObj>>,
    handle: SharedServiceInformerGuard<S>,
}

/// Starts one shared `SharedInformerFactory` owning `v1/Service` (injected
/// into `Kubelet` via [`Kubelet::set_service_informer`] and shared with the
/// optional in-process `rk-dns-wire` server) plus `discovery.k8s.io/v1`
/// `EndpointSlice` when `with_endpointslices` is enabled.
fn start_shared_service_informers<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    with_endpointslices: bool,
) -> Result<SharedServiceInformers<S>, ServerError>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let svc_identity = if config.disable_agent {
        Identity::kube_proxy()
    } else {
        Identity::node(&config.node_name)
            .unwrap_or_else(|_| Identity::new(format!("system:node:{}", config.node_name)))
    };
    let svc_cfg = InformerConfig::new()
        .with_request_context(RequestContext::new(svc_identity))
        .with_strip_managed_fields(true);
    let factory = SharedInformerFactory::with_default_config(loopback.clone(), svc_cfg);
    let service = factory
        .informer::<ServiceObj>()
        .map_err(|e| err_server(format!("register shared service informer: {e}")))?;
    let endpointslices = if with_endpointslices {
        let eps_cfg = InformerConfig::new()
            .with_request_context(RequestContext::new(Identity::kube_proxy()))
            .with_strip_managed_fields(true);
        Some(
            factory
                .informer_with::<crate::dns::EndpointSliceObj>(eps_cfg)
                .map_err(|e| err_server(format!("register shared endpointslice informer: {e}")))?,
        )
    } else {
        None
    };
    let handle = factory
        .start()
        .map_err(|e| err_server(format!("start shared service informer factory: {e}")))?;
    Ok(SharedServiceInformers {
        service,
        endpointslices,
        handle: SharedServiceInformerGuard {
            _factory: factory,
            handle,
        },
    })
}

/// F-158: the embedded kubelet's CNI `ADD` gate: `Some` (closed until the
/// embedded network watcher's first authoritative pass) exactly when this
/// server owns the default conflist ([`crate::default_cni::Plan::Write`]),
/// which is also exactly when [`spawn_embedded_network`] runs the watcher.
fn embedded_add_gate(config: &ServerConfig) -> Option<CniAddGate> {
    matches!(
        crate::default_cni::plan(config),
        crate::default_cni::Plan::Write(_)
    )
    .then(CniAddGate::closed)
}

/// The embedded node's default pod network watcher (both bring-up paths):
/// keeps the pod egress masquerade and, with joined workers, routes their
/// podCIDRs via their InternalIPs (`crate::node_network`). F-158: every
/// pass quiesces new allocations unless the range is exactly `claim` (the
/// ownership-checked startup claim; `None`: withheld) and drives `add_gate`.
fn spawn_embedded_network<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    claim: Option<&str>,
    add_gate: Option<CniAddGate>,
    signal: &ShutdownSignal,
) -> Option<JoinHandle<()>>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let gate = add_gate?;
    let cfg = crate::node_network::embedded_config(config, claim).with_add_gate(gate);
    Some(tokio::spawn(Box::pin(crate::node_network::run(
        S::wrap_runtime_client(loopback.clone()),
        cfg,
        signal.clone(),
    ))))
}

/// F-158: the degraded bring-up's local claim, through the same ownership
/// check as healthy startup ([`quiesce_invalid_local_claim`]) but never
/// fatal (startup already returned): no free block, an invalid claim or a
/// failed quiesce are logged and withhold the claim (`None`): the watcher
/// keeps quiescing with `ADD` gated while [`run_embedded_network_reclaiming`]
/// retries.
fn degraded_local_claim(config: &ServerConfig, ipam: &SharedIpam) -> Option<String> {
    let claim = ipam.allocate(&config.node_name);
    if claim.is_none() {
        log::error(
            "node-ipam",
            "pod_cidr_exhausted",
            format!(
                "node={} pod_cidr={} (no free /{} block: new pods stay withheld)",
                log::quote_value(&config.node_name),
                config.pod_cidr,
                ipam.with(|a| a.policy().mask)
            ),
        );
        return None;
    }
    match quiesce_invalid_local_claim(config, ipam, claim.as_deref()) {
        Ok(false) => claim,
        // Already logged (`pod_cidr_quiesced`, with the removal error).
        Ok(true) | Err(_) => None,
    }
}

/// First and longest wait between two degraded-path claim retries
/// ([`retry_local_claim`]).
const CLAIM_RETRY_INITIAL: Duration = Duration::from_secs(1);
const CLAIM_RETRY_MAX: Duration = Duration::from_secs(30);

/// F-158 (P3 liveness): retries `try_claim` (the degraded path's
/// [`degraded_local_claim`]) with bounded exponential backoff until it
/// yields a validated claim (`Some`) or `signal` fires (`None`).
async fn retry_local_claim(
    signal: &mut ShutdownSignal,
    mut try_claim: impl FnMut() -> Option<String>,
) -> Option<String> {
    let mut backoff = CLAIM_RETRY_INITIAL;
    loop {
        let wait = backoff;
        backoff = (wait * 2).min(CLAIM_RETRY_MAX);
        tokio::select! {
            () = signal.cancelled() => return None,
            () = tokio::time::sleep(wait) => {}
        }
        if let Some(claim) = try_claim() {
            return Some(claim);
        }
    }
}

/// The degraded bring-up's embedded network watcher (F-158). While the
/// claim is withheld (`claim == None`: no free block, an invalid claim or
/// a failed quiesce), a withheld-pinned watcher keeps quiescing with
/// `ADD` closed and the claim is retried ([`retry_local_claim`]) through
/// the same ownership check; once one validates, that watcher stops and
/// one pinned to the claim runs until `signal`, opening `ADD` only on an
/// authoritative pass ([`crate::node_network::admits_add`]). A transient
/// failure therefore never leaves the node `NotReady` until a restart.
async fn run_embedded_network_reclaiming<S>(
    config: ServerConfig,
    loopback: AuditingLoopback<S>,
    ipam: SharedIpam,
    claim: Option<String>,
    gate: CniAddGate,
    mut signal: ShutdownSignal,
) where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let claim = match claim {
        Some(claim) => claim,
        None => {
            let withheld_ctl = ShutdownController::new();
            let withheld = tokio::spawn(Box::pin(crate::node_network::run(
                S::wrap_runtime_client(loopback.clone()),
                crate::node_network::embedded_config(&config, None).with_add_gate(gate.clone()),
                withheld_ctl.signal(),
            )));
            let claim =
                retry_local_claim(&mut signal, || degraded_local_claim(&config, &ipam)).await;
            withheld_ctl.shutdown();
            let _joined = withheld.await;
            let Some(claim) = claim else {
                return;
            };
            log::info(
                "node-ipam",
                "pod_cidr_reclaimed",
                format!(
                    "node={} claim={}",
                    log::quote_value(&config.node_name),
                    log::quote_value(&claim)
                ),
            );
            claim
        }
    };
    let cfg = crate::node_network::embedded_config(&config, Some(&claim)).with_add_gate(gate);
    Box::pin(crate::node_network::run(
        S::wrap_runtime_client(loopback),
        cfg,
        signal,
    ))
    .await;
}

/// F-141: the claim the local default CNI config may hand out addresses
/// from. A claim outside the cluster pod CIDR or overlapping another
/// Node's is withheld (`Ok(true)`: the caller passes no claim to the
/// kubelet) and our persisted default config removed, so no new pod gets
/// an address from it (running pods keep theirs).
///
/// # Errors
/// F-158: the removal failed (fail closed: startup must not go on with a
/// stale config still handing out the invalid range).
fn quiesce_invalid_local_claim(
    config: &ServerConfig,
    ipam: &SharedIpam,
    claim: Option<&str>,
) -> Result<bool, ServerError> {
    let Some(why) = ipam.with(|a| a.claim_problem(&config.node_name)) else {
        return Ok(false);
    };
    let removed = crate::default_cni::remove_owned(&crate::default_cni::conf_dir(&config.data_dir));
    log::error(
        "node-ipam",
        "pod_cidr_quiesced",
        format!(
            "node={} claim={} reason={} default_cni_removed={}",
            log::quote_value(&config.node_name),
            log::quote_value(claim.unwrap_or("")),
            log::quote_value(&why),
            log::quote_value(&format!("{removed:?}")),
        ),
    );
    removed.map(|_removed| true)
}

/// The `/configz` runtime facts of `mode`.
fn configz_runtime(mode: &RuntimeMode) -> crate::kubelet_configz::ConfigzRuntime<'_> {
    use crate::kubelet_configz::ConfigzRuntime;
    match mode {
        RuntimeMode::Rt { .. } => ConfigzRuntime::Native,
        RuntimeMode::Fake => ConfigzRuntime::Fake,
        #[cfg(feature = "cri")]
        RuntimeMode::Cri { socket, .. } => ConfigzRuntime::Cri { socket },
    }
}

/// Builds the kubelet and starts its HTTPS endpoint (streams reach the same
/// runtime the kubelet drives).
/// `pod_cidr`: the local Node's claimed `spec.podCIDR` (registered by the
/// kubelet and used by the default CNI config, [`crate::default_cni`]).
async fn build_kubelet<S>(
    config: &ServerConfig,
    loopback: AuditingLoopback<S>,
    endpoint: KubeletEndpointSetup,
    local_csi: &LocalCsi,
    pod_cidr: Option<&str>,
    service_informer: Option<SharedIndexInformer<ServiceObj>>,
    add_gate: Option<&CniAddGate>,
) -> Result<(KubeletInstance<S>, KubeletEndpoint), ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    // RC16FA-09-B-R10-SERVER: a kubelet whose built-in driver failed to
    // open never starts over recorded publications it could not unpublish.
    crate::csi::check_failed_local_csi(config, local_csi)?;
    let mut kcfg = build_kubelet_config(config, endpoint.port(), endpoint.healthz_port());
    kcfg.read_only_port = endpoint.read_only_port();
    kcfg.pod_cidr = pod_cidr.map(str::to_owned);
    let endpoint = endpoint.with_configz(crate::kubelet_configz::render(
        &kcfg,
        &crate::kubelet_configz::ConfigzServing {
            address: crate::kubelet_configz::serving_address(&kcfg, config.node_ip),
            runtime: configz_runtime(&config.runtime),
            // The cluster chain: client certificates and bound SA tokens.
            bearer_tokens: true,
        },
    ));
    let log_root = kcfg.log_root.clone();
    let clock = Arc::new(SystemClock);

    match &config.runtime {
        RuntimeMode::Fake => {
            let runtime = Arc::new(FakeRuntime::new(clock.clone()));
            let images = Arc::new(FakeImages::default());
            let volumes = Arc::new(FakeVolumes::default());
            let network = Arc::new(FakeNetwork::default());
            let deps = Deps::<NodeKubeletEnv<S::RuntimeClient>> {
                client: Arc::new(S::wrap_runtime_client(loopback)),
                runtime: Arc::new(NodePodRuntime::Fake(Arc::clone(&runtime))),
                images: Arc::new(NodeImageService::Fake(Arc::clone(&images))),
                volumes: Arc::new(NodeVolumeManager::Fake(Arc::clone(&volumes))),
                network: Arc::new(NodePodNetwork::Fake(Arc::clone(&network))),
                clock,
            };
            let kubelet = Kubelet::new(deps, kcfg)
                .map_err(|e| err_kubelet(format!("init fake kubelet: {e}")))?;
            if let Some(inf) = service_informer {
                kubelet.set_service_informer(inf);
            }
            install_eviction_provider(config, kubelet.eviction(), true);
            let pods = kubelet.pod_lookup();
            let endpoint = endpoint.start(
                config,
                NodeRuntime::Fake(Arc::clone(&runtime)),
                pods.clone(),
                log_root,
            )?;
            Ok((
                KubeletInstance {
                    kubelet,
                    fake: Some(FakeKubeletHandles {
                        runtime,
                        images,
                        volumes,
                        network,
                        pods,
                    }),
                },
                endpoint,
            ))
        }
        RuntimeMode::Rt { socket } => {
            let (instance, ep) = Box::pin(build_rt_kubelet(
                config, socket, kcfg, loopback, endpoint, local_csi, clock, add_gate,
            ))
            .await?;
            if let Some(inf) = service_informer {
                instance.kubelet.set_service_informer(inf);
            }
            Ok((instance, ep))
        }
        #[cfg(feature = "cri")]
        RuntimeMode::Cri {
            socket,
            staging_root,
        } => {
            ensure_kubelet_dirs(&kcfg.root_dir)?;
            rk_kubelet::log_layout::ensure_log_dirs(&config.log_layout())
                .map_err(|e| err_kubelet(format!("create kubelet log directories: {e}")))?;
            // F-340 (R2-11): the CRI kubelet keeps its container history
            // durably too; never the in-memory store.
            open_kubelet_checkpoints(&mut kcfg)?;
            // Opt-in CRI backend: every pod's non-private volumes pass the
            // `CriPodRuntime` staging gate (runtime-view inode proof) before
            // `CreateContainer`.
            let runtime = Arc::new(crate::cri::connect_runtime(socket, staging_root, &kcfg)?);
            let registry = config.registry_config()?;
            let max_layers = config.memory_profile.oci_max_concurrent_layers();
            let images = Arc::new(
                OciImageService::new(config.data_dir.join("images"), registry)
                    .map(|s| {
                        s.with_unpack_options(config.oci_unpack_options())
                            .with_max_concurrent_layers(max_layers)
                    })
                    .map_err(|e| err_kubelet(format!("init OCI image service: {e}")))?,
            );
            let (volumes, dra_plugins) =
                build_rt_volume_manager_synced(config, local_csi, loopback.clone())?;
            let volumes = Arc::new(volumes);
            kcfg.dra_plugins = dra_plugins;
            let network = Arc::new(crate::cri::CriRuntimeNetwork::new(Arc::clone(&runtime)));
            let deps = Deps::<NodeKubeletEnv<S::RuntimeClient>> {
                client: Arc::new(S::wrap_runtime_client(loopback)),
                runtime: Arc::new(NodePodRuntime::Cri(Arc::clone(&runtime))),
                images: Arc::new(NodeImageService::Oci(images)),
                volumes: Arc::new(NodeVolumeManager::Host(volumes)),
                network: Arc::new(NodePodNetwork::Cri(network)),
                clock,
            };
            let kubelet = Kubelet::new(deps, kcfg)
                .map_err(|e| err_kubelet(format!("init cri kubelet: {e}")))?;
            if let Some(inf) = service_informer {
                kubelet.set_service_informer(inf);
            }
            install_eviction_provider(config, kubelet.eviction(), false);
            let pods = kubelet.pod_lookup();
            let endpoint = endpoint.start(config, NodeRuntime::Cri(runtime), pods, log_root)?;
            Ok((
                KubeletInstance {
                    kubelet,
                    fake: None,
                },
                endpoint,
            ))
        }
    }
}

/// `Ready=<status> (<reason>: <message>)` of `node`'s Ready condition, for
/// the startup readiness timeout.
fn describe_ready_condition(node: &rk_api_core::Node) -> String {
    node.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .map_or_else(
            || "node has no Ready condition yet".to_owned(),
            |c| {
                format!(
                    "node reports Ready={} ({}: {})",
                    c.status, c.reason, c.message
                )
            },
        )
}

/// How long the local Node may report `Ready=True` while still carrying
/// `not-ready:NoSchedule` before the server's node controller lifts it
/// itself ([`clear_ready_node_not_ready_taint`]; NodeLifecycle normally
/// does within milliseconds).
const LOCAL_NOT_READY_FALLBACK: Duration = Duration::from_secs(1);

/// `lifecycle_owns_health`: the controller manager runs (NodeLifecycle owns
/// the `not-ready` taint); a revoked controller-manager binding then must
/// not turn into a control-plane startup outage, so once the local Node is
/// `Ready=True` for [`LOCAL_NOT_READY_FALLBACK`] its stale `not-ready`
/// taint is lifted by the independently authorized node controller.
async fn wait_node_schedulable<S>(
    client: &AuditingLoopback<S>,
    kubelet: &KubeletInstance<S>,
    node_name: &str,
    timeout: Duration,
    lifecycle_owns_health: bool,
    shutdown: &mut ShutdownSignal,
) -> Result<(), ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let ctx = RequestContext::new(node_controller_identity())
        .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
    let deadline = Instant::now() + timeout;
    let mut ready_since: Option<Instant> = None;
    // Last observed reason the Node is not schedulable, for the timeout error.
    let mut last_seen: Option<String> = None;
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
                if node_is_ready(&node.0) {
                    if !node_has_not_ready_taint(&node.0) {
                        return Ok(());
                    }
                    if last_seen.is_none() {
                        last_seen = Some(
                            "node is Ready=True but still carries the node.kubernetes.io/not-ready:NoSchedule taint".to_owned(),
                        );
                    }
                    let since = *ready_since.get_or_insert_with(Instant::now);
                    if lifecycle_owns_health
                        && since.elapsed() >= LOCAL_NOT_READY_FALLBACK
                        && Box::pin(clear_ready_node_not_ready_taint(client, &ctx, node_name)).await
                    {
                        return Ok(());
                    }
                } else {
                    ready_since = None;
                    last_seen = Some(describe_ready_condition(&node.0));
                }
            }
        }
        let now = Instant::now();
        if now >= deadline {
            let (code, why) = kubelet.readiness_blocker().map_or_else(
                || {
                    (
                        ErrorCode::NodeNotReady,
                        last_seen
                            .unwrap_or_else(|| "the Node object was never readable".to_owned()),
                    )
                },
                |(code, why)| (code, why.to_owned()),
            );
            return Err(err_kubelet(format!(
                "timed out after {}ms waiting for node {node_name:?} to report Ready=True and become schedulable: {why}",
                timeout.as_millis()
            ))
            .with_code(code));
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

#[cfg(test)]
mod component_health_tests {
    use super::*;

    #[test]
    fn component_health_tracks_live_task_exits_and_unknown_probes() {
        let tracker = ComponentHealthTracker::new(true);

        // Before tasks start / probe unavailable: all report Unknown (healthy == None).
        let before = tracker.snapshot(None);
        assert_eq!(before.len(), 3);
        assert!(before.iter().all(|c| c.healthy.is_none()), "{before:?}");

        // Start all three components.
        let sched_flag = tracker.start_scheduler();
        let cm_core = Arc::new(AtomicBool::new(true));
        let cm_prot = Arc::new(AtomicBool::new(true));
        tracker.attach_controller_manager(vec![Arc::clone(&cm_core), Arc::clone(&cm_prot)]);
        tracker.mark_etcd_running();

        let running = tracker.snapshot(Some(false));
        assert!(
            running
                .iter()
                .all(|c| c.healthy == Some(true) && c.message == "ok"),
            "{running:?}"
        );

        // Scheduler task exits -> ONLY scheduler becomes Unhealthy.
        {
            let _guard = ComponentTaskGuard(sched_flag);
        }
        let after_sched_exit = tracker.snapshot(Some(false));
        assert_eq!(after_sched_exit[0].name, "scheduler");
        assert_eq!(after_sched_exit[0].healthy, Some(false));
        assert!(after_sched_exit[0].error.contains("exited"));
        assert_eq!(after_sched_exit[1].healthy, Some(true));
        assert_eq!(after_sched_exit[2].healthy, Some(true));

        // Storage-protection task exits -> controller-manager becomes Unhealthy.
        cm_prot.store(false, Ordering::Release);
        let after_cm_exit = tracker.snapshot(Some(false));
        assert_eq!(after_cm_exit[1].name, "controller-manager");
        assert_eq!(after_cm_exit[1].healthy, Some(false));
        assert!(after_cm_exit[1].error.contains("exited"));
        assert_eq!(after_cm_exit[2].healthy, Some(true));

        // Storage fenced -> etcd-0 becomes Unhealthy; probe unavailable -> Unknown.
        assert_eq!(tracker.snapshot(Some(true))[2].healthy, Some(false));
        assert_eq!(tracker.snapshot(None)[2].healthy, None);

        // Disabled controller-manager reports Unhealthy explicitly.
        let no_cm = ComponentHealthTracker::new(false);
        assert_eq!(no_cm.snapshot(Some(false))[1].healthy, Some(false));
        assert!(
            no_cm.snapshot(Some(false))[1]
                .error
                .contains("--no-controllers")
        );
    }
}

#[cfg(test)]
mod node_resource_tests {
    use super::*;

    #[test]
    fn build_kubelet_config_uses_host_resources_and_applies_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = ServerConfig::new(dir.path());
        let detected = rk_kubelet::allocation::detect_host_resources(dir.path(), None);
        let kcfg_default = build_kubelet_config(&cfg, None, 0);
        assert_eq!(kcfg_default.resources.cpu_millis, detected.cpu_millis);
        assert_eq!(kcfg_default.resources.memory_bytes, detected.memory_bytes);
        assert_eq!(
            kcfg_default.resources.reserved_cpu_millis,
            detected.reserved_cpu_millis
        );

        cfg.node_resources.cpu_millis = Some(4_000);
        cfg.node_resources.memory_bytes = Some(8 * (1 << 30));
        cfg.node_resources.reserved_cpu_millis = Some(500);
        cfg.node_resources.reserved_memory_bytes = Some(1 << 30);
        let kcfg_over = build_kubelet_config(&cfg, None, 0);
        assert_eq!(kcfg_over.resources.cpu_millis, 4_000);
        assert_eq!(kcfg_over.resources.reserved_cpu_millis, 500);
        assert_eq!(kcfg_over.resources.reserved_memory_bytes, 1 << 30);
        let alloc = rk_kubelet::allocation::AllocationManager::new(
            &kcfg_over.resources,
            Arc::new(rk_kubelet::checkpoint::CheckpointDir::in_memory()),
        )
        .unwrap();
        let make_pod = |uid: &str, cpu: &str| -> Arc<rk_kubelet::api::PodObj> {
            let mut p = rk_api_core::core_v1::Pod::default();
            p.metadata.uid = uid.to_owned();
            p.metadata.name = uid.to_owned();
            let mut c = rk_api_core::core_v1::Container {
                name: "app".to_owned(),
                ..rk_api_core::core_v1::Container::default()
            };
            c.resources.requests = Some(std::collections::BTreeMap::from([(
                "cpu".to_owned(),
                rk_api_meta::Quantity::parse(cpu).unwrap(),
            )]));
            p.spec.containers = Some(vec![c]);
            Arc::new(rk_kubelet::api::Typed(p))
        };
        assert!(alloc.add_pod(&make_pod("fits", "3500m")).is_ok());
        assert!(alloc.add_pod(&make_pod("too-big", "100m")).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rt_kubelet_startup_precreates_kubelet_csi_dirs_idempotently() {
        let dir = tempfile::tempdir().expect("tempdir");
        let make_cfg = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Ephemeral;
            cfg.metrics_bind_addr = None;
            cfg.coredns = false;
            cfg.enable_metrics_api = false;
            cfg.enable_aggregation = false;
            cfg.local_csi = false;
            cfg.device_plugin_dir = None;
            cfg.k3s_storage_root = dir.path().join("no-k3s");
            cfg.runtime = RuntimeMode::Rt {
                socket: dir.path().join("missing-rt.sock"),
            };
            cfg.startup_timeout = Duration::from_millis(200);
            cfg
        };

        // First boot on a fresh data dir: `build_rt_kubelet` runs before the
        // readiness wait times out on the absent runtime socket.
        let err = SingleNodeServer::start(make_cfg())
            .await
            .expect_err("absent runtime socket should time out waiting for Ready");
        assert_eq!(
            err.kind(),
            crate::ErrorKind::Kubelet,
            "expected Kubelet readiness timeout after build_rt_kubelet, got {err}"
        );
        assert!(
            err.message().contains("timed out"),
            "expected readiness timeout message, got: {}",
            err.message()
        );

        let kubelet_root = dir.path().join("kubelet");
        assert!(kubelet_root.join("checkpoints").is_dir());
        for sub in ["pods", "plugins", "plugins_registry"] {
            assert!(
                kubelet_root.join(sub).is_dir(),
                "Rt kubelet startup must pre-create kubelet/{sub} for CSI hostPath type: Directory mounts"
            );
        }

        // Restart over existing data: pre-existing volume and plugin files must
        // survive startup completely untouched.
        let sentinels = [
            (
                kubelet_root.join("pods/existing-pod/volumes/marker"),
                b"pod-vol-data".as_slice(),
            ),
            (
                kubelet_root.join("plugins/existing-driver/marker"),
                b"plugin-data".as_slice(),
            ),
            (
                kubelet_root.join("plugins_registry/marker"),
                b"registry-data".as_slice(),
            ),
        ];
        for (path, bytes) in &sentinels {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, bytes).expect("write sentinel");
        }

        let err2 = SingleNodeServer::start(make_cfg())
            .await
            .expect_err("second start with absent runtime socket should also time out");
        assert_eq!(
            err2.kind(),
            crate::ErrorKind::Kubelet,
            "expected Kubelet readiness timeout on restart, got {err2}"
        );
        assert!(
            err2.message().contains("timed out"),
            "expected readiness timeout message on restart, got: {}",
            err2.message()
        );
        for (path, bytes) in &sentinels {
            assert_eq!(
                std::fs::read(path).expect("read sentinel"),
                *bytes,
                "restart must not alter existing file {}",
                path.display()
            );
        }
    }
}

#[cfg(test)]
mod node_lifecycle_config_tests {
    use super::*;
    use crate::config::{AgentJoin, MIN_CONTROLLER_NODE_LEASE_GRACE};

    /// Astra R1 P1-1 + Opus P2: the shipped NodeLifecycle judges
    /// pre-existing nodes on their persisted heartbeat age (never the
    /// server's own Node), uses the agent-join lease grace, and never runs
    /// below the controller floor.
    #[test]
    fn seeds_persisted_heartbeats_except_the_local_node_and_floors_the_grace() {
        let mut c = ServerConfig::for_tests("/tmp/x");
        c.node_name = "cp-1".to_owned();
        let nl = node_lifecycle_config(&c);
        assert!(nl.seed_persisted_heartbeat);
        assert_eq!(nl.unseeded_nodes, vec!["cp-1".to_owned()]);
        assert_eq!(nl.grace_period, Duration::from_secs(50));
        c.agent_join = Some(AgentJoin::default());
        assert_eq!(
            node_lifecycle_config(&c).grace_period,
            Duration::from_secs(40)
        );
        c.agent_join = Some(AgentJoin {
            node_lease_grace: Duration::from_secs(3),
            ..AgentJoin::default()
        });
        assert_eq!(
            node_lifecycle_config(&c).grace_period,
            MIN_CONTROLLER_NODE_LEASE_GRACE
        );
    }
}

#[cfg(test)]
mod controller_set_tests {
    use super::*;
    use crate::config::AgentJoin;
    use rk_controller_manager::ControllerName;

    /// F-113 (rc2 conformance 461/462, `endpointslice.go:776`): single-node,
    /// agent-join and HA (whose lease terms start the same two sets) run
    /// every `rk-controller-manager` controller at most once, and exactly
    /// one EndpointSlice controller whenever any runs.
    #[test]
    fn f113_every_controller_runs_exactly_once_in_every_mode() {
        // The shipped default runs the core manager.
        let mut base = ServerConfig::for_tests("/tmp/x");
        base.enable_controllers = ServerConfig::new("/tmp/x").enable_controllers;
        assert!(base.enable_controllers);
        let mut join = base.clone();
        join.agent_join = Some(AgentJoin::default());
        let mut join_no_ctrl = join.clone();
        join_no_ctrl.enable_controllers = false;
        let mut no_ctrl = base.clone();
        no_ctrl.enable_controllers = false;
        for (mode, cfg, slices) in [
            ("single-node", &base, true),
            ("agent-join", &join, true),
            ("agent-join --no-controllers", &join_no_ctrl, true),
            ("single-node --no-controllers", &no_ctrl, false),
        ] {
            let mut running = standalone_controllers(cfg);
            if cfg.enable_controllers {
                running.extend(core_manager_controllers(cfg));
            }
            let mut seen = std::collections::BTreeSet::new();
            for c in &running {
                assert!(seen.insert(c.as_str()), "{mode}: {c:?} started twice");
            }
            assert_eq!(
                seen.contains(ControllerName::EndpointSlice.as_str()),
                slices,
                "{mode}: EndpointSlice controllers"
            );
        }
        // Agent-join keeps the least-privilege controller; elsewhere the
        // core manager owns EndpointSlices.
        assert!(runs_standalone_endpointslice(&join));
        assert!(!core_manager_controllers(&join).contains(&ControllerName::EndpointSlice));
        assert!(!runs_standalone_endpointslice(&base));
        assert!(core_manager_controllers(&base).contains(&ControllerName::EndpointSlice));
    }
}

#[cfg(test)]
mod eviction_provider_tests {
    use super::*;
    use rk_kubelet::eviction::{EvictionConfig, EvictionManager, Signal};

    #[test]
    fn shared_filesystem_still_reports_imagefs_and_pod_disk_usage() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("rk-srv-evict-prov-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        std::fs::create_dir_all(root.join("kubelet/pods/uid-a/volumes/v")).unwrap();
        std::fs::create_dir_all(root.join("images")).unwrap();
        std::fs::write(root.join("kubelet/pods/uid-a/volumes/v/f"), vec![1u8; 8192]).unwrap();

        let cfg = ServerConfig::new(&root);
        let mgr = EvictionManager::new(EvictionConfig::default());
        install_eviction_provider(&cfg, &mgr, false);
        let prov = mgr.provider().expect("provider installed");
        assert!(!prov.dedicated_image_fs(), "same filesystem");
        let summary = prov.summary().expect("summary");
        assert!(
            summary.observations.contains_key(&Signal::NodeFsAvailable),
            "nodefs.available missing"
        );
        assert!(
            summary.observations.contains_key(&Signal::ImageFsAvailable),
            "imagefs.available must still be observed on a shared filesystem"
        );
        let mut pod = rk_api_core::core_v1::Pod::default();
        pod.metadata.uid = "uid-a".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.name = "p".to_owned();
        let u = prov.pod_usage(&pod).expect("pod disk usage");
        assert!(u.disk_bytes.unwrap_or(0) >= 8192);
        assert!(u.inodes.unwrap_or(0) >= 2);
        assert!(
            u.memory_missing,
            "no cgroup root -> memory stats marked missing"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod metrics_decode_tests {
    use super::decode_metrics_list_response;

    #[test]
    fn r2_p1_8_decode_metrics_list_validates_kind_and_items_shape() {
        let valid_ext = br#"{"kind":"ExternalMetricValueList","items":[{"value":"5"}]}"#;
        assert_eq!(
            decode_metrics_list_response("external", valid_ext)
                .unwrap()
                .len(),
            1
        );
        let valid_null = br#"{"kind":"PodMetricsList","items":null}"#;
        assert!(
            decode_metrics_list_response("resource", valid_null)
                .unwrap()
                .is_empty()
        );
        // Wrong kind (e.g. Status or PodMetricsList for external) must error, never become 1 item.
        assert!(
            decode_metrics_list_response(
                "external",
                br#"{"kind":"Status","status":"Failure","message":"oops"}"#
            )
            .is_err()
        );
        assert!(
            decode_metrics_list_response("external", br#"{"kind":"PodMetricsList","items":[]}"#)
                .is_err()
        );
        assert!(decode_metrics_list_response("external", br#"{"foo":"bar"}"#).is_err());
        // Non-array items field or missing items field must error.
        assert!(
            decode_metrics_list_response(
                "external",
                br#"{"kind":"ExternalMetricValueList","items":"bad"}"#
            )
            .is_err()
        );
        assert!(decode_metrics_list_response("custom", br#"{"kind":"MetricValueList"}"#).is_err());
    }
}

#[cfg(test)]
mod wal_open_log_tests {
    use super::*;
    use rk_wal::{EffectiveNocow, FsKind, LatencyStats, NocowStatus, ProbeReport, StoreReport};

    /// A real (in-memory) open report: no production block store behind it.
    fn mem_open_report() -> OpenReport {
        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, report) = RaftStore::open(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        store.shutdown();
        report
    }

    fn store_report(probe: Option<ProbeReport>, mode: SyncMode) -> StoreReport {
        StoreReport {
            fs: FsKind::Btrfs,
            nocow: NocowStatus::Set,
            dir_nocow: Some(true),
            segments_nocow: EffectiveNocow::On,
            mode: Some(mode),
            probe,
            cache: CacheOutcome::NotUsed,
            cache_write: CacheWrite::NotAttempted,
            created_slots: 4,
            stale_probes_removed: 0,
        }
    }

    fn lat(p50_us: u64, p99_us: u64) -> LatencyStats {
        LatencyStats {
            count: 64,
            p50: p50_us * 1_000,
            p99: p99_us * 1_000,
            ..LatencyStats::default()
        }
    }

    #[test]
    fn probed_open_logs_selected_mode_and_every_probe_outcome() {
        let mut report = mem_open_report();
        let probe = ProbeReport {
            fs: FsKind::Btrfs,
            results: vec![
                (SyncMode::DirectRwfDsync, ProbeOutcome::OpenRejected(22)),
                (
                    SyncMode::DirectODsync,
                    ProbeOutcome::Durable(lat(812, 1_903)),
                ),
                (SyncMode::DirectFdatasync, ProbeOutcome::WriteRejected(5)),
                (SyncMode::BufferedFdatasync, ProbeOutcome::VerifyFailed),
            ],
            selected: SyncMode::DirectODsync,
        };
        report.wal_store = Some(store_report(Some(probe), SyncMode::DirectODsync));
        let line = wal_open_detail(&report);
        assert!(
            line.starts_with(
                "fs=btrfs mode=direct+o_dsync source=probe nocow=set segments_nocow=on created_slots=4 \
                 probe=direct+rwf_dsync:open_rejected(errno=22);\
                 direct+o_dsync:p50_us=812,p99_us=1903;\
                 direct+fdatasync:write_rejected(errno=5);\
                 buffered+fdatasync:verify_failed checkpoint=none replayed="
            ),
            "{line}"
        );
        assert!(!line.contains('\n'), "{line}");
    }

    #[test]
    fn fixed_mode_open_logs_source_fixed_without_probe() {
        let mut report = mem_open_report();
        report.wal_store = Some(store_report(None, SyncMode::BufferedFdatasync));
        let line = wal_open_detail(&report);
        assert!(
            line.starts_with("fs=btrfs mode=buffered+fdatasync source=fixed nocow=set "),
            "{line}"
        );
        assert!(!line.contains("probe="), "{line}");
        assert!(line.ends_with(&format!("term={}", report.term)), "{line}");
    }

    #[test]
    fn cached_open_logs_source_cache_and_the_check() {
        let mut report = mem_open_report();
        let mut ws = store_report(None, SyncMode::DirectFdatasync);
        ws.cache = CacheOutcome::Hit {
            cached_p50: 772_000,
            check_p50: 801_000,
        };
        report.wal_store = Some(ws);
        let line = wal_open_detail(&report);
        assert!(
            line.starts_with(
                "fs=btrfs mode=direct+fdatasync source=cache nocow=set segments_nocow=on \
                 created_slots=4 cache=hit cached_p50_us=772 check_p50_us=801 checkpoint=none "
            ),
            "{line}"
        );
        assert!(!line.contains("probe="), "{line}");
    }

    #[test]
    fn cache_miss_logs_why_and_whether_the_new_pick_was_stored() {
        let probe = ProbeReport {
            fs: FsKind::Btrfs,
            results: vec![(
                SyncMode::BufferedFdatasync,
                ProbeOutcome::Durable(lat(747, 1_682)),
            )],
            selected: SyncMode::BufferedFdatasync,
        };
        let cases = [
            (
                CacheMiss::Stale(rk_wal::IdentityField::Kernel),
                CacheWrite::Stored,
                "cache=miss:stale:kernel cache_write=stored checkpoint=",
            ),
            (
                CacheMiss::CheckFailed(CheckFailure::VerifyFailed),
                CacheWrite::Stored,
                "cache=miss:check_failed:verify_failed cache_write=stored checkpoint=",
            ),
            (
                CacheMiss::Absent,
                CacheWrite::Failed(28),
                "cache=miss:absent cache_write=failed(errno=28) checkpoint=",
            ),
        ];
        for (miss, write, want) in cases {
            let mut report = mem_open_report();
            let mut ws = store_report(Some(probe.clone()), SyncMode::BufferedFdatasync);
            ws.cache = CacheOutcome::Miss(miss);
            ws.cache_write = write;
            report.wal_store = Some(ws);
            let line = wal_open_detail(&report);
            assert!(line.contains(" source=probe "), "{line}");
            assert!(
                line.contains(&format!("buffered+fdatasync:p50_us=747,p99_us=1682 {want}")),
                "{line}"
            );
            assert!(!line.contains('\n'), "{line}");
        }
    }

    #[test]
    fn report_without_block_store_logs_only_recovery() {
        let report = mem_open_report();
        assert!(report.wal_store.is_none());
        let line = wal_open_detail(&report);
        assert!(line.starts_with("checkpoint=none replayed=0 "), "{line}");
    }
}
#[cfg(all(test, unix))]
mod wave2_integration_tests {
    use super::*;

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wave2_shared_service_informer_secondary_index_and_in_process_dns_smoke() {
        use std::collections::BTreeMap;
        use std::net::UdpSocket;

        use rk_api_core::{ConfigMap, Service, ServicePort, ServiceSpec};
        use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
        use rk_api_meta::ObjectMeta;
        use rk_client_api::{CreateOptions, GROUP_SYSTEM_MASTERS, Identity, RequestContext};
        use rk_controller_manager::resource::Kube;
        use rk_dns_wire::{DnsClass, RecordType, WireName, encode_query};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        cfg.dns_mode = crate::dns::DnsMode::InProcess;
        cfg.in_process_dns_bind = Some("127.0.0.1:0".parse().expect("loopback addr"));

        let handle = SingleNodeServer::start(cfg).await.expect("start server");

        // 1. Verify Kubelet received the shared Service informer.
        let svc_inf = handle
            .kubelet_service_informer()
            .expect("kubelet must receive shared Service informer");

        let admin_ctx =
            RequestContext::new(Identity::new("test-admin").with_group(GROUP_SYSTEM_MASTERS));
        let loopback = handle.loopback();

        // 2. Create a labeled ConfigMap and verify SecondaryIndexConfig serves
        //    its `rk-meta-soa` Bloom label index directly from the live store.
        let mut cm_labels = BTreeMap::new();
        cm_labels.insert("wave2".to_owned(), "indexed".to_owned());
        let cm = Kube(ConfigMap {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "wave2-cm".to_owned(),
                labels: Some(cm_labels),
                ..ObjectMeta::default()
            },
            ..ConfigMap::default()
        });
        loopback
            .create_typed(&admin_ctx, &cm, &CreateOptions::default())
            .await
            .expect("create labeled configmap");

        let sel = rk_raft_store::LabelSelector::parse("wave2=indexed").expect("parse selector");
        let selected = handle
            .store()
            .select(
                rk_apiserver::registry::CONFIGMAPS.prefix.as_bytes(),
                Some("default"),
                &sel,
            )
            .expect("select call")
            .expect("secondary index must be enabled for configmaps");
        assert!(
            selected
                .entries
                .iter()
                .any(|e| e.key.as_ref() == b"/registry/configmaps/default/wave2-cm"),
            "secondary index should return wave2-cm"
        );

        // 3. Create a ClusterIP Service + Headless Service + EndpointSlice and
        //    verify both the shared Kubelet Service informer AND the live
        //    in-process `rk-dns-wire` UDP server resolve them.
        let web_svc = Kube(Service {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "wave2-web".to_owned(),
                ..ObjectMeta::default()
            },
            spec: ServiceSpec {
                cluster_ip: "10.96.55.10".to_owned(),
                ports: vec![ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
            ..Service::default()
        });
        loopback
            .create_typed(&admin_ctx, &web_svc, &CreateOptions::default())
            .await
            .expect("create ClusterIP service");

        let headless_svc = Kube(Service {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "wave2-db".to_owned(),
                ..ObjectMeta::default()
            },
            spec: ServiceSpec {
                cluster_ip: "None".to_owned(),
                ports: vec![ServicePort {
                    name: "pg".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 5432,
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
            ..Service::default()
        });
        loopback
            .create_typed(&admin_ctx, &headless_svc, &CreateOptions::default())
            .await
            .expect("create headless service");

        let mut eps_labels = BTreeMap::new();
        eps_labels.insert(
            "kubernetes.io/service-name".to_owned(),
            "wave2-db".to_owned(),
        );
        let slice = Kube(EndpointSlice {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "wave2-db-1".to_owned(),
                labels: Some(eps_labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            endpoints: Some(vec![Endpoint {
                addresses: Some(vec!["10.244.0.42".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    ..EndpointConditions::default()
                },
                hostname: Some("db-0".to_owned()),
                ..Endpoint::default()
            }]),
            ports: Some(vec![EndpointPort {
                name: Some("pg".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(5432),
                ..EndpointPort::default()
            }]),
            ..EndpointSlice::default()
        });
        loopback
            .create_typed(&admin_ctx, &slice, &CreateOptions::default())
            .await
            .expect("create endpointslice");

        let deadline = Instant::now() + Duration::from_secs(5);
        while svc_inf
            .lister()
            .snapshot()
            .get("default", "wave2-web")
            .is_none()
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            svc_inf
                .lister()
                .snapshot()
                .get("default", "wave2-web")
                .is_some(),
            "shared kubelet Service informer must observe wave2-web"
        );

        let dns_addr = handle
            .in_process_dns_addr()
            .expect("in-process rk-dns-wire must bind UDP address");

        let query_udp = |name: &str, expected_ip: [u8; 4]| -> bool {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
            sock.set_read_timeout(Some(Duration::from_millis(200)))
                .expect("timeout");
            let mut qbuf = [0_u8; 512];
            let mut rbuf = [0_u8; 1232];
            let qname = WireName::from_dotted(name).expect("valid qname");
            let qlen = encode_query(
                0x2025,
                &qname,
                RecordType::A,
                DnsClass::IN,
                Some(1232),
                &mut qbuf,
            )
            .expect("encode query");
            sock.send_to(qbuf.get(..qlen).expect("qslice"), dns_addr)
                .expect("send udp query");
            if let Ok((n, _)) = sock.recv_from(&mut rbuf) {
                rbuf.get(..n)
                    .is_some_and(|pkt| pkt.windows(4).any(|w| w == expected_ip))
            } else {
                false
            }
        };

        let mut web_ok = false;
        let mut db_ok = false;
        let dns_deadline = Instant::now() + Duration::from_secs(5);
        while (!web_ok || !db_ok) && Instant::now() < dns_deadline {
            if !web_ok {
                web_ok = query_udp("wave2-web.default.svc.cluster.local", [10, 96, 55, 10]);
            }
            if !db_ok {
                db_ok = query_udp("db-0.wave2-db.default.svc.cluster.local", [10, 244, 0, 42]);
            }
            if !web_ok || !db_ok {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert!(
            web_ok,
            "in-process DNS must resolve ClusterIP service wave2-web"
        );
        assert!(
            db_ok,
            "in-process DNS must resolve headless EndpointSlice db-0.wave2-db"
        );

        handle.shutdown().await.expect("clean server shutdown");
    }
}

#[cfg(test)]
mod local_claim_quiesce_tests {
    use super::*;
    use crate::default_cni::{FILE_NAME, conf_dir, render, write_owned};

    #[test]
    fn startup_quiesce_fails_closed_when_the_stale_config_cannot_be_removed() {
        // F-158: a colliding local claim is withheld and our stale default
        // config removed; when the removal fails, startup stops instead of
        // starting the kubelet over the stale config.
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut config = ServerConfig::for_tests(tmp.path());
        config.node_name = "cp".to_owned();
        let ipam = SharedIpam::for_config(&config);
        let claim = "10.244.0.0/24";
        ipam.with(|a| {
            a.observe("cp", claim);
        });
        assert_eq!(
            quiesce_invalid_local_claim(&config, &ipam, Some(claim)).ok(),
            Some(false),
            "a valid claim is kept"
        );
        ipam.with(|a| {
            a.observe("w1", claim);
        });
        let dir = conf_dir(&config.data_dir);
        assert!(write_owned(&dir, &render(&config.data_dir, claim, None)).is_ok());
        assert_eq!(
            quiesce_invalid_local_claim(&config, &ipam, Some(claim)).ok(),
            Some(true)
        );
        assert!(!dir.join(FILE_NAME).exists());
        // Unremovable (a directory in its place): an error, not a pass.
        std::fs::create_dir_all(dir.join(FILE_NAME)).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let err = quiesce_invalid_local_claim(&config, &ipam, Some(claim))
            .err()
            .unwrap_or_else(|| panic!("a failed quiesce must fail startup"));
        assert!(err.to_string().contains(FILE_NAME), "{err}");
    }

    #[test]
    fn degraded_bringup_claims_through_the_same_ownership_check() {
        // F-158 (rc6): the degraded bring-up used to start the kubelet with
        // no claim check at all. It now claims from the node controller's
        // IPAM and runs the same quiesce; an invalid claim or a failed
        // quiesce withholds it (never fatal: startup already returned).
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut config = ServerConfig::for_tests(tmp.path());
        config.node_name = "cp".to_owned();
        assert!(
            embedded_add_gate(&config).is_none(),
            "no gate (and no watcher) unless the server owns the default conflist"
        );
        let ipam = SharedIpam::for_config(&config);
        let claim = "10.244.0.0/24";
        assert_eq!(
            degraded_local_claim(&config, &ipam).as_deref(),
            Some(claim),
            "a fresh valid claim"
        );
        assert_eq!(degraded_local_claim(&config, &ipam).as_deref(), Some(claim));
        // Another Node holds the same range: withheld, stale config removed.
        ipam.with(|a| {
            a.observe("w1", claim);
        });
        let dir = conf_dir(&config.data_dir);
        assert!(write_owned(&dir, &render(&config.data_dir, claim, None)).is_ok());
        assert_eq!(degraded_local_claim(&config, &ipam), None);
        assert!(!dir.join(FILE_NAME).exists());
        // A failed quiesce withholds it too (the watcher keeps retrying).
        std::fs::create_dir_all(dir.join(FILE_NAME)).unwrap_or_else(|e| panic!("mkdir: {e}"));
        assert_eq!(degraded_local_claim(&config, &ipam), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_transiently_withheld_degraded_claim_is_retried_and_add_opens() {
        // F-158 (P3 liveness): a blip (here a colliding Node plus an
        // unremovable stale config) withholds the degraded claim once; it is
        // retried through the same ownership check, and ADD opens only on
        // the first authoritative pass over the re-validated claim.
        use crate::node_network::{PeerNode, conflist_pass_and_gate, embedded_config};
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut config = ServerConfig::for_tests(tmp.path());
        config.node_name = "cp".to_owned();
        let claim = "10.244.0.0/24";
        let ipam = SharedIpam::for_config(&config);
        ipam.with(|a| {
            a.observe("cp", claim);
            a.observe("w1", claim);
        });
        let dir = conf_dir(&config.data_dir);
        std::fs::create_dir_all(dir.join(FILE_NAME)).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let first = degraded_local_claim(&config, &ipam);
        assert_eq!(first, None, "withheld by the blip");
        let peer = |name: &str, cidr: &str| PeerNode {
            name: name.to_owned(),
            pod_cidr: cidr.to_owned(),
            internal_ip: None,
            vtep_mac: None,
            backend: None,
            vxlan: None,
        };
        let gate = CniAddGate::closed();
        let withheld = embedded_config(&config, first.as_deref()).with_add_gate(gate.clone());
        let (_res, failed) = conflist_pass_and_gate(&withheld, &[peer("cp", claim)]);
        assert!(
            failed && !gate.is_open(),
            "the withheld watcher keeps ADD closed"
        );

        let ctl = ShutdownController::new();
        let mut signal = ctl.signal();
        let mut attempts = 0_u32;
        let started = tokio::time::Instant::now();
        let reclaimed = retry_local_claim(&mut signal, || {
            attempts += 1;
            if attempts == 3 {
                // The blip clears: the other Node is gone, the path is free.
                ipam.with(|a| a.release("w1"));
                let _gone = std::fs::remove_dir(dir.join(FILE_NAME));
            }
            degraded_local_claim(&config, &ipam)
        })
        .await;
        assert_eq!(reclaimed.as_deref(), Some(claim));
        assert_eq!(attempts, 3);
        assert!(
            started.elapsed() >= CLAIM_RETRY_INITIAL * 7,
            "bounded exponential backoff (1 + 2 + 4 s)"
        );
        assert!(!gate.is_open(), "a validated claim alone does not open ADD");
        let pinned = embedded_config(&config, reclaimed.as_deref()).with_add_gate(gate.clone());
        assert_eq!(
            conflist_pass_and_gate(&pinned, &[peer("cp", claim)]),
            (Some(Ok(crate::default_cni::WriteOutcome::Written)), false)
        );
        assert!(gate.is_open(), "ADD opens on the authoritative pass");

        // A shutdown while still withheld ends the retry loop.
        ipam.with(|a| {
            a.observe("w1", claim);
        });
        ctl.shutdown();
        assert_eq!(
            retry_local_claim(&mut signal, || degraded_local_claim(&config, &ipam)).await,
            None
        );
    }
}

#[cfg(test)]
#[path = "server_durability_tests.rs"]
mod server_durability_tests;
