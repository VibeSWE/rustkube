//! [`SingleNodeServer`] and [`ServerHandle`]: orchestrates storage
//! (`rk-raft-store`), PKI, HTTPS API + metrics, `ApiPipeline` with full authn,
//! RBAC authz, built-in admission, and audit, cluster bootstrap, in-process
//! controllers, `rk-scheduler`, and `rk-kubelet` over `LoopbackClient`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_admission::AdmissionChain;
use rk_apiserver::{ApiPipeline, ChainAuthenticator, LoopbackClient, PipelineConfig};
use rk_client_api::{GetOptions, Identity, NamespaceScope, RequestContext, RkClient};
use rk_cni::{CniRuntime, CniRuntimeConfig};
use rk_informer::ShutdownController;
use rk_kubelet::adapters::{CniNetwork, OciImageService};
use rk_kubelet::api::NodeObj;
use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::volumes::HostVolumeManager;
use rk_kubelet::{Deps, Kubelet, KubeletConfig, KubeletEnv};
use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
use rk_scheduler::{Scheduler, SchedulerOptions};
use rk_wal::{Geometry, LinuxStoreConfig, MemStore, ProbeConfig, SyncChoice, SyncMode};
use rustkube_kubelet_rt::{RtPodRuntime, RtRuntimeConfig};
use rustkube_oci::RegistryConfig;
use tokio::task::JoinHandle;

use crate::audit::{AuditSink, AuditingAuthorizer};
use crate::authz::build_authorizer;
use crate::bootstrap::bootstrap_cluster;
use crate::config::{RuntimeMode, ServerConfig, StorageMode, WalSync};
use crate::controllers::{
    node_has_not_ready_taint, node_is_ready, run_default_sa_controller, run_node_controller,
    run_rbac_syncer,
};
use crate::error::{ServerError, err_io, err_kubelet, err_scheduler, err_server, err_storage};
use crate::https::{HttpsHandle, bind_https};
use crate::pki::ClusterPki;

/// In-process `RkClient` Loopback transport type used by all single-node
/// components (`bootstrap`, controllers, `rk-scheduler`, `rk-kubelet`).
pub type SingleNodeLoopback = LoopbackClient<RaftStore>;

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

enum KubeletInstance {
    Rt(Kubelet<RtKubeletEnv>),
    Fake(Kubelet<FakeKubeletEnv>, FakeKubeletHandles),
}

impl KubeletInstance {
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

    fn fake_handles(&self) -> Option<&FakeKubeletHandles> {
        match self {
            Self::Rt(_) => None,
            Self::Fake(_, h) => Some(h),
        }
    }
}

/// Single-node RustKube server entry point.
#[derive(Debug)]
pub struct SingleNodeServer;

/// Running single-node server handle with coordinated graceful shutdown.
pub struct ServerHandle {
    data_dir: PathBuf,
    kubeconfig_path: PathBuf,
    node_name: String,
    boot_duration: Duration,
    pki: ClusterPki,
    store: RaftStore,
    pipeline: Arc<ApiPipeline<RaftStore>>,
    loopback: SingleNodeLoopback,
    audit: Arc<AuditSink>,
    api_https: HttpsHandle,
    metrics_https: Option<HttpsHandle>,
    kubelet: KubeletInstance,
    bg_shutdown: ShutdownController,
    bg_tasks: Vec<JoinHandle<()>>,
}

impl core::fmt::Debug for ServerHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerHandle")
            .field("local_addr", &self.api_https.local_addr())
            .field(
                "metrics_addr",
                &self.metrics_https.as_ref().map(HttpsHandle::local_addr),
            )
            .field("node_name", &self.node_name)
            .field("boot_duration", &self.boot_duration)
            .finish_non_exhaustive()
    }
}

impl SingleNodeServer {
    /// Boots the complete single-node RustKube server (PKI, storage, HTTPS
    /// apiserver, bootstrap objects, RBAC/node/SA controllers, scheduler, and
    /// kubelet) and returns once the Node is registered and ready.
    ///
    /// # Errors
    /// [`ServerError`] on invalid config, PKI, storage, bootstrap, or component
    /// startup failure.
    pub async fn start(config: ServerConfig) -> Result<ServerHandle, ServerError> {
        Box::pin(Self::start_inner(config)).await
    }

    async fn start_inner(config: ServerConfig) -> Result<ServerHandle, ServerError> {
        let boot_started = Instant::now();
        config.validate()?;

        // 1–2. Create dirs, load/bootstrap PKI, and open storage on the blocking pool.
        let (pki, store) = prepare_pki_and_storage(&config).await?;

        // 3. Build RBAC authorizer chain + structured audit sink + admission pipeline.
        let (snapshot_store, rbac_authz) = build_authorizer(&config.node_name)?;
        let audit = Arc::new(AuditSink::new(
            config.audit_capacity,
            config.audit_log_path.as_deref(),
        )?);
        let audited_authz = AuditingAuthorizer::new(rbac_authz.clone(), Arc::clone(&audit));
        let metrics_authz: Arc<dyn rk_apiserver::Authorizer> =
            Arc::new(AuditingAuthorizer::new(rbac_authz, Arc::clone(&audit)));

        let pipeline = Arc::new(
            ApiPipeline::new(store.clone())
                .with_config(PipelineConfig {
                    elide_noop_updates: true,
                    admission: Some(AdmissionChain::default()),
                })
                .with_authorizer(audited_authz),
        );
        let loopback = LoopbackClient::new(Arc::clone(&pipeline));

        // 4. Bind HTTPS API listener (+ optional metrics HTTPS listener).
        let authn_chain = pki.authenticator_chain()?;
        let bound_source: Arc<dyn rk_apiserver::BoundObjectSource> =
            Arc::clone(&pipeline) as Arc<dyn rk_apiserver::BoundObjectSource>;
        let authn: Arc<dyn rk_apiserver::Authenticator> =
            Arc::new(ChainAuthenticator::new(authn_chain, bound_source));

        let api_https = bind_https(
            config.bind_addr,
            pki.tls_config(),
            Arc::clone(&pipeline),
            Arc::clone(&authn),
            Arc::clone(&metrics_authz),
            false,
        )
        .await?;
        let actual_addr = api_https.local_addr();

        let metrics_https = match config.metrics_bind_addr {
            Some(maddr) => Some(
                bind_https(
                    maddr,
                    pki.tls_config(),
                    Arc::clone(&pipeline),
                    Arc::clone(&authn),
                    Arc::clone(&metrics_authz),
                    true,
                )
                .await?,
            ),
            None => None,
        };

        // 5. Write admin.kubeconfig atomically (0600) pointing at the live HTTPS bind port.
        let server_url = format!("https://{}:{}", config.advertise_host(), actual_addr.port());
        let kubeconfig_path = config.kubeconfig_path();
        pki.write_admin_kubeconfig(&kubeconfig_path, &server_url)?;

        // 6. Idempotent cluster bootstrap over authenticated Loopback (`system:apiserver`).
        let rbac_cache = match Box::pin(bootstrap_cluster(
            &loopback,
            &config,
            actual_addr.port(),
            &snapshot_store,
        ))
        .await
        {
            Ok(()) => {
                Box::pin(crate::bootstrap::refresh_rbac_snapshot(
                    &loopback,
                    &snapshot_store,
                ))
                .await?
            }
            Err(e) => {
                cleanup_listeners(api_https, metrics_https, store).await;
                return Err(e);
            }
        };

        // 7. Start in-process controllers and rk-scheduler over authenticated Loopback.
        let (bg_shutdown, bg_tasks) =
            spawn_control_loops(&config, &loopback, rbac_cache, &snapshot_store)?;

        // 8. Start in-process kubelet over authenticated Loopback (`system:node:<node-name>`).
        let kubelet = build_kubelet(&config, loopback.clone())?;
        if let Err(e) = Box::pin(kubelet.start()).await {
            bg_shutdown.shutdown();
            for t in bg_tasks {
                let _joined = t.await;
            }
            cleanup_listeners(api_https, metrics_https, store).await;
            return Err(e);
        }

        // Wait briefly for the node-controller to clear the initial `not-ready` taint once
        // the node reports `Ready=True` (typically < 10 ms on loopback).
        wait_node_schedulable(&loopback, &config.node_name, Duration::from_secs(2)).await;

        let boot_duration = boot_started.elapsed();
        Ok(ServerHandle {
            data_dir: config.data_dir,
            kubeconfig_path,
            node_name: config.node_name,
            boot_duration,
            pki,
            store,
            pipeline,
            loopback,
            audit,
            api_https,
            metrics_https,
            kubelet,
            bg_shutdown,
            bg_tasks,
        })
    }
}

impl ServerHandle {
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

    /// HTTPS URL written to `admin.kubeconfig`.
    #[must_use]
    pub fn server_url(&self) -> String {
        format!("https://{}", self.local_addr())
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

    /// Measured boot-to-Ready duration.
    #[must_use]
    pub const fn boot_duration(&self) -> Duration {
        self.boot_duration
    }

    /// In-process `LoopbackClient` (shares the exact same authz/admission/audit pipeline).
    #[must_use]
    pub fn loopback(&self) -> SingleNodeLoopback {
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
    pub fn pipeline(&self) -> &Arc<ApiPipeline<RaftStore>> {
        &self.pipeline
    }

    /// Fake kubelet backend handles when running in [`RuntimeMode::Fake`].
    #[must_use]
    pub fn fake_kubelet(&self) -> Option<&FakeKubeletHandles> {
        self.kubelet.fake_handles()
    }

    /// Coordinated graceful shutdown: marks `/readyz` failing, drains kubelet,
    /// scheduler, and controllers, closes HTTPS listeners, and flushes/closes
    /// `RaftStore` (releasing the WAL lock).
    ///
    /// # Errors
    /// [`ServerError`] if storage shutdown fails to join.
    pub async fn shutdown(self) -> Result<(), ServerError> {
        self.pipeline.set_ready(false);

        // 1. Stop kubelet (drains workers & lease/status loops).
        self.kubelet.shutdown().await;

        // 2. Stop scheduler and in-process controllers.
        self.bg_shutdown.shutdown();
        for task in self.bg_tasks {
            let _joined = task.await;
        }

        // 3. Stop HTTPS listeners.
        if let Some(m) = self.metrics_https {
            m.shutdown().await;
        }
        self.api_https.shutdown().await;

        // 4. Flush and close RaftStore (releases exclusive WAL flock).
        shutdown_store(self.store).await;
        Ok(())
    }
}

async fn prepare_pki_and_storage(
    config: &ServerConfig,
) -> Result<(ClusterPki, RaftStore), ServerError> {
    let cfg = config.clone();
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&cfg.data_dir)
            .map_err(|e| err_io(format!("create data dir {}: {e}", cfg.data_dir.display())))?;
        std::fs::create_dir_all(cfg.store_dir()).map_err(|e| {
            err_io(format!(
                "create store dir {}: {e}",
                cfg.store_dir().display()
            ))
        })?;
        let pki = ClusterPki::load_or_bootstrap(&cfg)?;
        let store = open_storage_blocking(&cfg)?;
        Ok((pki, store))
    })
    .await
    .map_err(|e| err_server(format!("storage/PKI init task failed: {e}")))?
}

fn open_storage_blocking(config: &ServerConfig) -> Result<RaftStore, ServerError> {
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

async fn cleanup_listeners(
    api_https: HttpsHandle,
    metrics_https: Option<HttpsHandle>,
    store: RaftStore,
) {
    api_https.shutdown().await;
    if let Some(m) = metrics_https {
        m.shutdown().await;
    }
    shutdown_store(store).await;
}

fn spawn_control_loops(
    config: &ServerConfig,
    loopback: &SingleNodeLoopback,
    rbac_cache: rk_authz::RbacObjectCache,
    snapshot_store: &Arc<rk_authz::SnapshotStore>,
) -> Result<(ShutdownController, Vec<JoinHandle<()>>), ServerError> {
    let bg_shutdown = ShutdownController::new();
    let scheduler = Scheduler::new(loopback.clone(), SchedulerOptions::default())
        .map_err(|e| err_scheduler(format!("configure scheduler: {e}")))?;
    let sched_sig = bg_shutdown.signal();
    let bg_tasks = vec![
        tokio::spawn(run_rbac_syncer(
            loopback.clone(),
            rbac_cache,
            Arc::clone(snapshot_store),
            bg_shutdown.signal(),
        )),
        tokio::spawn(run_node_controller(
            loopback.clone(),
            config.node_name.clone(),
            config.pod_cidr,
            bg_shutdown.signal(),
        )),
        tokio::spawn(run_default_sa_controller(
            loopback.clone(),
            config.automount_default_sa_token,
            bg_shutdown.signal(),
        )),
        tokio::spawn(async move {
            let _stats = scheduler.run(sched_sig).await;
        }),
    ];
    Ok((bg_shutdown, bg_tasks))
}

async fn shutdown_store(store: RaftStore) {
    let _joined = tokio::task::spawn_blocking(move || {
        store.shutdown();
    })
    .await;
}

fn build_kubelet_config(config: &ServerConfig) -> KubeletConfig {
    let mut kcfg = KubeletConfig::new(&config.node_name);
    kcfg.internal_ips = vec![config.node_ip.to_string()];
    kcfg.root_dir = config.data_dir.join("kubelet");
    kcfg.log_root = config.data_dir.join("logs");
    kcfg
}

fn build_kubelet(
    config: &ServerConfig,
    loopback: SingleNodeLoopback,
) -> Result<KubeletInstance, ServerError> {
    let kcfg = build_kubelet_config(config);
    let clock = Arc::new(SystemClock);

    match &config.runtime {
        RuntimeMode::Fake => {
            let runtime = Arc::new(FakeRuntime::new(clock.clone()));
            let images = Arc::new(FakeImages::default());
            let volumes = Arc::new(FakeVolumes::default());
            let network = Arc::new(FakeNetwork::default());
            let deps = Deps::<FakeKubeletEnv> {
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
                .map_or_else(|| PathBuf::from("/run/rustkube-rt"), Path::to_path_buf);
            let rt_cfg = RtRuntimeConfig {
                socket: socket.clone(),
                run_dir,
                state_dir: config.data_dir.join("kubelet-rt"),
                event_buffer: 1024,
            };
            let runtime = Arc::new(RtPodRuntime::new(rt_cfg));
            let images = Arc::new(
                OciImageService::new(config.data_dir.join("images"), RegistryConfig::default())
                    .map_err(|e| err_kubelet(format!("init OCI image service: {e}")))?,
            );
            let volumes = Arc::new(HostVolumeManager::new(&kcfg.root_dir, false));
            let cni_cfg = CniRuntimeConfig {
                state_dir: config.data_dir.join("cni"),
                ..CniRuntimeConfig::default()
            };
            let network = Arc::new(CniNetwork::new(CniRuntime::new(cni_cfg)));
            let deps = Deps::<RtKubeletEnv> {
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

async fn wait_node_schedulable(client: &SingleNodeLoopback, node_name: &str, timeout: Duration) {
    let ctx = RequestContext::new(Identity::apiserver());
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(node) = client
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
        {
            if node_is_ready(&node.0) && !node_has_not_ready_taint(&node.0) {
                return;
            }
        }
        if Instant::now() >= deadline {
            return;
        }
        // PERF-ALLOW(fast-polling-timer): bounded startup readiness wait (< 2s)
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
