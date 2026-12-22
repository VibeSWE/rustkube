//! Informer-driven service proxy controller watching `v1/Service` and
//! `discovery.k8s.io/v1/EndpointSlice` via [`SharedInformerFactory`].

use core::any::Any;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_client_api::{Identity, RequestContext, RkClient, USER_AGENT_KUBE_PROXY};
use rk_informer::{
    EventSubscription, IndexDef, InformerConfig, InformerErrorKind, InformerEvent, Lister,
    OverflowPolicy, SharedInformerFactory, ShutdownController, ShutdownSignal, SubscriptionConfig,
};
use rk_metrics::ProxyMetrics;
use rk_proxy_ebpf::{EbpfConfig, FastPathStatus, SocketLbSync};
use rk_proxy_model::{
    DirtyServiceInput, LABEL_SERVICE_NAME, ProxyConfig, ProxyDiff, ProxyState, ProxyStateUndo, diff,
};
use rk_proxy_nft::{
    ApplyReport, ConntrackCleaner, NetlinkNftBackend, NftBackend, NftError, ProxyNftApplier,
    RUSTKUBE_TABLE,
};
use tokio::sync::watch;

use crate::error::{ProxyError, ProxyErrorKind};
use crate::healthcheck::HealthCheckServerManager;
use crate::localhost_nodeport::LocalhostNodePortProxy;
use crate::mode::ProxyMode;
use crate::resources::{EndpointSliceResource, ServiceResource};
use crate::stats::{ProxyStatsInner, ProxyStatsSnapshot};

/// Default bounded debounce window coalescing bursts of informer events.
pub const DEFAULT_MIN_SYNC_PERIOD: Duration = Duration::from_millis(50);

/// Default upper bound on burst coalescing so continuous churn still flushes promptly.
pub const DEFAULT_MAX_SYNC_DELAY: Duration = Duration::from_millis(500);

/// Default initial exponential backoff delay after a failed dataplane apply.
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(100);

/// Default upper bound on exponential retry backoff after repeated dataplane apply failures.
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(5);

/// Default bounded informer event queue capacity.
pub const DEFAULT_SUBSCRIPTION_CAPACITY: usize = 1024;

/// Configuration for [`ProxyController`].
#[derive(Clone, Debug)]
pub struct ProxyControllerConfig {
    /// Pure model configuration (local node name, Tailscale settings, NodePort range).
    pub proxy: ProxyConfig,
    /// Owned `nf_tables` table name (default `"rustkube_proxy"`).
    pub table_name: String,
    /// Minimum debounce window coalescing rapid informer updates into one nftables batch.
    pub min_sync_period: Duration,
    /// Hard upper bound on debounce delay under continuous event streams.
    pub max_sync_delay: Duration,
    /// Initial exponential retry delay when a dataplane apply returns an error.
    pub retry_base_delay: Duration,
    /// Maximum exponential retry delay when dataplane applies repeatedly fail.
    pub retry_max_delay: Duration,
    /// Optional bind IP for `healthCheckNodePort` HTTP servers (default `[::]` dual-stack
    /// accepting both IPv4 and IPv6, falling back to `0.0.0.0` only when IPv6 is disabled in
    /// the kernel; override to `127.0.0.1` / `::1` in tests or `None` to opt out).
    pub health_check_bind_addr: Option<IpAddr>,
    /// Bounded queue capacity for Service and EndpointSlice informer subscriptions.
    pub subscription_capacity: usize,
    /// Informer configuration applied when registering Service & EndpointSlice informers.
    pub informer_config: InformerConfig,
    /// Dataplane mode: nftables-only (default) or `hybrid` (cgroup socket-LB
    /// fast path layered on nftables, falling back to nftables-only when BPF
    /// is unavailable).
    pub mode: ProxyMode,
    /// Socket-LB settings used in [`ProxyMode::Hybrid`].
    pub ebpf: EbpfConfig,
    /// When `true`, watch this node's own `v1/Node` object (`fieldSelector=metadata.name=<node>`)
    /// to keep `proxy.node_zone` synced dynamically from `topology.kubernetes.io/zone`
    /// (falling back to `failure-domain.beta.kubernetes.io/zone`).
    pub watch_node_zone: bool,
}

impl Default for ProxyControllerConfig {
    fn default() -> Self {
        let informer_config = InformerConfig {
            request_context: RequestContext::new(Identity::kube_proxy())
                .with_user_agent(USER_AGENT_KUBE_PROXY),
            strip_managed_fields: true,
            ..InformerConfig::default()
        };
        Self {
            proxy: ProxyConfig {
                localhost_node_ports: true,
                ..ProxyConfig::default()
            },
            table_name: RUSTKUBE_TABLE.to_owned(),
            min_sync_period: DEFAULT_MIN_SYNC_PERIOD,
            max_sync_delay: DEFAULT_MAX_SYNC_DELAY,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            retry_max_delay: DEFAULT_RETRY_MAX_DELAY,
            health_check_bind_addr: Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            subscription_capacity: DEFAULT_SUBSCRIPTION_CAPACITY,
            informer_config,
            mode: ProxyMode::Nftables,
            ebpf: EbpfConfig::default(),
            watch_node_zone: false,
        }
    }
}

impl ProxyControllerConfig {
    /// Creates a configuration targeting `node_name`.
    #[must_use]
    pub fn for_node(node_name: impl Into<String>) -> Self {
        Self {
            proxy: ProxyConfig {
                localhost_node_ports: true,
                ..ProxyConfig::for_node(node_name)
            },
            ..Self::default()
        }
    }

    /// Sets the bounded debounce coalescing window (`min_sync_period`, `max_sync_delay`).
    #[must_use]
    pub const fn with_debounce(
        mut self,
        min_sync_period: Duration,
        max_sync_delay: Duration,
    ) -> Self {
        self.min_sync_period = min_sync_period;
        self.max_sync_delay = max_sync_delay;
        self
    }

    /// Sets the bounded exponential retry backoff window (`base`, `max`) for transient apply errors.
    #[must_use]
    pub const fn with_retry_backoff(mut self, base: Duration, max: Duration) -> Self {
        self.retry_base_delay = base;
        self.retry_max_delay = max;
        self
    }

    /// Sets the `healthCheckNodePort` HTTP server bind address (e.g. `127.0.0.1` in tests).
    #[must_use]
    pub const fn with_health_check_bind_addr(mut self, addr: IpAddr) -> Self {
        self.health_check_bind_addr = Some(addr);
        self
    }

    /// Selects the dataplane mode ([`ProxyMode::Hybrid`] adds the socket-LB fast path).
    #[must_use]
    pub fn with_mode(mut self, mode: ProxyMode) -> Self {
        self.mode = mode;
        self
    }

    /// Disables the `healthCheckNodePort` HTTP server manager (`health_check_bind_addr = None`).
    #[must_use]
    pub const fn without_health_check_server(mut self) -> Self {
        self.health_check_bind_addr = None;
        self
    }

    /// Opens no listener on this process's host addresses (`healthCheckNodePort`,
    /// loopback NodePorts): for a dataplane in another network namespace.
    #[must_use]
    pub const fn without_host_listeners(mut self) -> Self {
        self.proxy.localhost_node_ports = false;
        self.without_health_check_server()
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), ProxyError> {
        self.proxy.validate()?;
        if self.max_sync_delay < self.min_sync_period {
            return Err(ProxyError::new(
                ProxyErrorKind::InvalidConfig,
                "max_sync_delay must be >= min_sync_period",
            ));
        }
        if self.retry_max_delay < self.retry_base_delay {
            return Err(ProxyError::new(
                ProxyErrorKind::InvalidConfig,
                "retry_max_delay must be >= retry_base_delay",
            ));
        }
        if self.subscription_capacity == 0 {
            return Err(ProxyError::new(
                ProxyErrorKind::InvalidConfig,
                "subscription_capacity must be >= 1",
            ));
        }
        Ok(())
    }
}

/// Cloneable health, stats, and shutdown handle for a running [`ProxyController`].
#[derive(Clone)]
pub struct ProxyHandle {
    stats: Arc<ProxyStatsInner>,
    synced_rx: watch::Receiver<bool>,
    shutdown: ShutdownController,
}

impl ProxyHandle {
    /// Returns `true` once both informers and the initial nftables full sync have succeeded.
    #[inline]
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.stats.is_synced()
    }

    /// Returns a point-in-time snapshot of proxy sync counters and latency.
    #[inline]
    #[must_use]
    pub fn stats(&self) -> ProxyStatsSnapshot {
        self.stats.snapshot()
    }

    /// Awaits until [`Self::is_synced`] becomes `true`, or returns `false` if the
    /// controller exited before syncing.
    pub async fn wait_synced(&self) -> bool {
        let mut rx = self.synced_rx.clone();
        loop {
            if *rx.borrow() {
                return true;
            }
            if rx.changed().await.is_err() {
                return *rx.borrow();
            }
        }
    }

    /// Signals the controller loop to shut down gracefully.
    pub fn shutdown(&self) {
        self.shutdown.shutdown();
    }
}

/// Informer-driven service proxy controller watching `v1/Service` and
/// `discovery.k8s.io/v1/EndpointSlice` and applying incremental nftables updates.
pub struct ProxyController<B> {
    config: ProxyControllerConfig,
    applier: ProxyNftApplier<B>,
    fast_path: Option<Box<dyn SocketLbSync>>,
    stats: Arc<ProxyStatsInner>,
    synced_tx: watch::Sender<bool>,
    synced_rx: watch::Receiver<bool>,
    shutdown: ShutdownController,
}

impl ProxyController<NetlinkNftBackend> {
    /// Opens a live Linux `NETLINK_NETFILTER` backend with default [`rk_proxy_nft::NetlinkConntrackCleaner`]
    /// and constructs a [`ProxyController`].
    pub fn open_netlink(
        config: ProxyControllerConfig,
        metrics: Option<Arc<ProxyMetrics>>,
    ) -> Result<Self, ProxyError> {
        let backend = NetlinkNftBackend::open()?;
        let hybrid = (config.mode == ProxyMode::Hybrid).then(|| config.ebpf.clone());
        let controller = Self::with_metrics(config, backend, metrics)?;
        Ok(match hybrid {
            // Any load failure (no CAP_BPF, no cgroup v2, old kernel, verifier
            // rejection) yields an nftables-only fast path, never an error.
            Some(ebpf) => controller.with_fast_path(rk_proxy_ebpf::open_hybrid(ebpf)),
            None => controller,
        })
    }
}

impl<B: NftBackend> ProxyController<B> {
    /// Creates a new [`ProxyController`] over `backend`.
    pub fn new(config: ProxyControllerConfig, backend: B) -> Result<Self, ProxyError> {
        Self::with_metrics(config, backend, None)
    }

    /// Creates a new [`ProxyController`] wired into an optional [`ProxyMetrics`] sink.
    pub fn with_metrics(
        config: ProxyControllerConfig,
        backend: B,
        metrics: Option<Arc<ProxyMetrics>>,
    ) -> Result<Self, ProxyError> {
        config.validate()?;
        let applier =
            ProxyNftApplier::with_proxy_config(backend, config.table_name.clone(), &config.proxy)?;
        let (synced_tx, synced_rx) = watch::channel(false);
        Ok(Self {
            config,
            applier,
            fast_path: None,
            stats: Arc::new(ProxyStatsInner::new(metrics)),
            synced_tx,
            synced_rx,
            shutdown: ShutdownController::new(),
        })
    }

    /// R6 P1-2: adopts a persisted per-node owner marker
    /// ([`ProxyNftApplier::with_owner_marker`]) before the first sync, so a
    /// restart after a crash resumes the `inet` table its predecessor left
    /// in the kernel instead of refusing it as foreign. A table carrying any
    /// other (or no) marker is still refused.
    ///
    /// # Errors
    /// [`ProxyError`] when `marker` is malformed or the applier already
    /// synced.
    pub fn with_owner_marker(self, marker: Vec<u8>) -> Result<Self, ProxyError> {
        let Self {
            config,
            applier,
            fast_path,
            stats,
            synced_tx,
            synced_rx,
            shutdown,
        } = self;
        Ok(Self {
            config,
            applier: applier.with_owner_marker(marker)?,
            fast_path,
            stats,
            synced_tx,
            synced_rx,
            shutdown,
        })
    }
}

impl<B> ProxyController<B> {
    /// Layers a socket-LB fast path ([`ProxyMode::Hybrid`]) on the nftables
    /// dataplane: it is synced after every successful nftables apply, and any
    /// fast-path failure degrades to nftables-only without failing the proxy.
    #[must_use]
    pub fn with_fast_path(mut self, fast_path: impl SocketLbSync + 'static) -> Self {
        self.stats.record_fast_path_status(fast_path.status());
        self.fast_path = Some(Box::new(fast_path));
        self
    }

    /// Fast-path status (`None` in nftables-only mode).
    #[must_use]
    pub fn fast_path_status(&self) -> Option<&FastPathStatus> {
        self.fast_path.as_deref().map(SocketLbSync::status)
    }

    /// Attaches a [`ConntrackCleaner`] for stale UDP conntrack eviction.
    #[must_use]
    pub fn with_conntrack_cleaner(mut self, cleaner: impl ConntrackCleaner + 'static) -> Self {
        self.applier.set_conntrack_cleaner(cleaner);
        self
    }

    /// Returns a cloneable [`ProxyHandle`] for health checks, stats, and shutdown.
    #[must_use]
    pub fn handle(&self) -> ProxyHandle {
        ProxyHandle {
            stats: Arc::clone(&self.stats),
            synced_rx: self.synced_rx.clone(),
            shutdown: self.shutdown.clone(),
        }
    }

    /// Returns `true` once the controller has completed initial informer & dataplane sync.
    #[inline]
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.stats.is_synced()
    }

    /// Returns a point-in-time snapshot of sync statistics.
    #[inline]
    #[must_use]
    pub fn stats(&self) -> ProxyStatsSnapshot {
        self.stats.snapshot()
    }

    /// Borrows the underlying [`ProxyNftApplier`].
    #[inline]
    #[must_use]
    pub fn applier(&self) -> &ProxyNftApplier<B> {
        &self.applier
    }
}

/// Non-generic type-erased applier interface (momo pattern) so the async
/// controller event loop compiles once regardless of concrete [`NftBackend`].
trait DynApplier: Send {
    fn sync_full(&mut self, state: &ProxyState) -> Result<ApplyReport, NftError>;
    fn apply_diff(
        &mut self,
        delta: &ProxyDiff,
        target: &ProxyState,
    ) -> Result<ApplyReport, NftError>;
    fn needs_full_resync(&self) -> bool;
    fn has_pending_cleanup(&self) -> bool;
    fn has_pending_udp_evictions(&self) -> bool;
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send>;
}

/// The nftables applier plus the optional `hybrid` socket-LB fast path.
///
/// nftables is always programmed first and alone decides success: the fast
/// path is synced to the same target state only after nftables cleanly
/// committed, and its outcome (including a fallback to nftables-only) never
/// fails the apply.
///
/// R2 P1-1: whenever the committed nftables state is uncertain — any apply
/// error without a committed report (a later batch failed after an earlier
/// one retired a backend or restricted a VIP), an ambiguous acknowledgement,
/// or a pending full resync — the fast path is **suspended** immediately:
/// forward `connect` rewrites stop (BPF never keeps serving routes nftables
/// may have retired) while reverse `getpeername` translation of established
/// sockets stays intact. The next clean commit re-syncs and resumes it.
///
/// R3 P1-1: an apply may commit several nftables batches one by one (and a
/// lost acknowledgement can hold the gap open for the receive timeout), so
/// the fast path is **prepared before the first batch is sent**: every
/// forward rewrite the target state retires or changes is withdrawn for the
/// whole apply ([`SocketLbSync::prepare`]) and re-published only by the sync
/// after a clean commit. A Pod therefore never opens a new connection
/// through BPF to an endpoint an already committed batch retired.
struct ModeApplier<B> {
    nft: ProxyNftApplier<B>,
    fast_path: Option<Box<dyn SocketLbSync>>,
    stats: Arc<ProxyStatsInner>,
}

impl<B> ModeApplier<B> {
    fn sync_fast_path(&mut self, state: &ProxyState) {
        // A fallen-back fast path is retained (never dropped) so its reverse
        // `getpeername` links outlive the fallback (R2 P1-4); it then
        // reports `Inactive`.
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            let outcome = fast_path.sync(state);
            self.stats.record_fast_path(&outcome);
        }
    }

    fn prepare_fast_path(&mut self, target: &ProxyState) {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            let outcome = fast_path.prepare(target);
            self.stats.record_fast_path(&outcome);
        }
    }

    fn suspend_fast_path(&mut self) {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            let outcome = fast_path.suspend();
            self.stats.record_fast_path(&outcome);
        }
    }
}

/// R2 P1-1: `true` only when nftables provably holds exactly `target`:
/// the apply committed (fully, or with only post-commit cleanup failing)
/// and no ambiguous / partial batch left the applier awaiting a full resync.
fn nft_cleanly_committed(res: &Result<ApplyReport, NftError>, needs_full_resync: bool) -> bool {
    let committed = match res {
        Ok(_) => true,
        Err(err) => err.committed_report().is_some(),
    };
    committed && !needs_full_resync
}

impl<B: NftBackend + 'static> ModeApplier<B> {
    fn after_nft(&mut self, res: &Result<ApplyReport, NftError>, target: &ProxyState) {
        if nft_cleanly_committed(res, ProxyNftApplier::needs_full_resync(&self.nft)) {
            self.sync_fast_path(target);
        } else {
            self.suspend_fast_path();
        }
    }
}

impl<B: NftBackend + 'static> DynApplier for ModeApplier<B> {
    fn sync_full(&mut self, state: &ProxyState) -> Result<ApplyReport, NftError> {
        // R3 P1-1: withdraw retiring forward rewrites BEFORE the first batch.
        self.prepare_fast_path(state);
        let res = ProxyNftApplier::sync_full(&mut self.nft, state);
        // P1-1: a post-commit cleanup error (`committed_report().is_some()`)
        // still syncs BPF to the committed state BEFORE propagating the
        // error. R2 P1-1: anything uncertain suspends forward rewrites.
        self.after_nft(&res, state);
        res
    }

    fn apply_diff(
        &mut self,
        delta: &ProxyDiff,
        target: &ProxyState,
    ) -> Result<ApplyReport, NftError> {
        // R3 P1-1: withdraw retiring forward rewrites BEFORE the first batch.
        self.prepare_fast_path(target);
        let res = ProxyNftApplier::apply_diff(&mut self.nft, delta, target);
        self.after_nft(&res, target);
        res
    }

    fn needs_full_resync(&self) -> bool {
        ProxyNftApplier::needs_full_resync(&self.nft)
    }

    fn has_pending_cleanup(&self) -> bool {
        ProxyNftApplier::has_pending_cleanup(&self.nft)
    }

    fn has_pending_udp_evictions(&self) -> bool {
        ProxyNftApplier::has_pending_udp_evictions(&self.nft)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
}

/// Secondary informer index mapping `(namespace, kubernetes.io/service-name)` to
/// all `EndpointSlice`s belonging to that Service so incremental dirty-key compiles
/// touch only the affected Service's slices in `O(log N + k)` time.
const INDEX_EPS_BY_SERVICE: &str = "rk_proxy_eps_by_service";

/// Threshold above which dirty-key accumulation falls back to a single full snapshot
/// rebuild (e.g. during bulk cluster resyncs or large-scale churn).
const DIRTY_KEY_FULL_REBUILD_THRESHOLD: usize = 256;

fn eps_service_index_key(namespace: &str, service_name: &str) -> String {
    let mut key = String::with_capacity(namespace.len() + 1 + service_name.len());
    key.push_str(namespace);
    key.push('\0');
    key.push_str(service_name);
    key
}

fn extract_eps_service_name(slice: &EndpointSliceResource) -> Option<&str> {
    slice
        .0
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(LABEL_SERVICE_NAME))
        .map(String::as_str)
        .filter(|name| !name.is_empty())
}

#[derive(Default)]
struct DirtyTracker {
    full_rebuild: bool,
    keys: BTreeSet<(String, String)>,
}

enum DirtyBatch {
    Empty,
    FullRebuild,
    Incremental(BTreeSet<(String, String)>),
}

impl DirtyTracker {
    fn mark_full_rebuild(&mut self) {
        self.full_rebuild = true;
        self.keys.clear();
    }

    fn insert_key(&mut self, ns: &str, name: &str) {
        if self.full_rebuild || name.is_empty() {
            return;
        }
        // Avoid allocating if the key is already tracked.
        let already = self
            .keys
            .iter()
            .any(|(k_ns, k_name)| k_ns == ns && k_name == name);
        if already {
            return;
        }
        self.keys.insert((ns.to_owned(), name.to_owned()));
        if self.keys.len() > DIRTY_KEY_FULL_REBUILD_THRESHOLD {
            self.mark_full_rebuild();
        }
    }

    fn record_service_event(&mut self, ev: &InformerEvent<ServiceResource>) {
        if self.full_rebuild {
            return;
        }
        if ev.is_resync() {
            self.mark_full_rebuild();
            return;
        }
        let meta = &ev.object().0.metadata;
        self.insert_key(&meta.namespace, &meta.name);
        if let Some(old) = ev.old_object() {
            let old_meta = &old.0.metadata;
            if old_meta.namespace != meta.namespace || old_meta.name != meta.name {
                self.insert_key(&old_meta.namespace, &old_meta.name);
            }
        }
    }

    fn record_eps_event(&mut self, ev: &InformerEvent<EndpointSliceResource>) {
        if self.full_rebuild {
            return;
        }
        if ev.is_resync() {
            self.mark_full_rebuild();
            return;
        }
        let cur = ev.object();
        if let Some(svc_name) = extract_eps_service_name(cur) {
            self.insert_key(&cur.0.metadata.namespace, svc_name);
        }
        if let Some(old) = ev.old_object() {
            if let Some(old_svc_name) = extract_eps_service_name(old) {
                self.insert_key(&old.0.metadata.namespace, old_svc_name);
            }
        }
    }

    fn is_dirty(&self) -> bool {
        self.full_rebuild || !self.keys.is_empty()
    }

    fn take_batch(&mut self) -> DirtyBatch {
        if self.full_rebuild {
            self.full_rebuild = false;
            self.keys.clear();
            DirtyBatch::FullRebuild
        } else if self.keys.is_empty() {
            DirtyBatch::Empty
        } else {
            DirtyBatch::Incremental(core::mem::take(&mut self.keys))
        }
    }

    fn merge_back(&mut self, batch: DirtyBatch) {
        match batch {
            DirtyBatch::Empty => {}
            DirtyBatch::FullRebuild => self.mark_full_rebuild(),
            DirtyBatch::Incremental(keys) => {
                if !self.full_rebuild {
                    self.keys.extend(keys);
                    if self.keys.len() > DIRTY_KEY_FULL_REBUILD_THRESHOLD {
                        self.mark_full_rebuild();
                    }
                }
            }
        }
    }
}

struct SyncLoopContext {
    config: ProxyControllerConfig,
    stats: Arc<ProxyStatsInner>,
    applier: Option<Box<dyn DynApplier>>,
    health_mgr: Option<HealthCheckServerManager>,
    localhost: LocalhostNodePortProxy,
    svc_lister: Lister<ServiceResource>,
    eps_lister: Lister<EndpointSliceResource>,
    eps_index_verified: bool,
    svc_sub: EventSubscription<ServiceResource>,
    eps_sub: EventSubscription<EndpointSliceResource>,
    node_lister: Option<Lister<crate::NodeResource>>,
    node_sub: Option<EventSubscription<crate::NodeResource>>,
    current: Option<Box<ProxyState>>,
    dirty: DirtyTracker,
}

struct ControllerLaunch {
    config: ProxyControllerConfig,
    applier: Box<dyn DynApplier>,
    stats: Arc<ProxyStatsInner>,
    synced_tx: watch::Sender<bool>,
    shutdown: ShutdownController,
}

/// How a [`ProxyController::run_retaining`] loop ended.
///
/// R3 P1-6: the applier that programmed the owned table comes back on
/// **every** exit — including the permanent-error, cancellation and failed
/// final-flush paths — so the caller can delete that table *before*
/// propagating `result`, instead of losing the only handle allowed to
/// delete it.
pub struct ProxyRunOutcome<B> {
    /// The run loop's applier. `None` only when a blocking dataplane task
    /// died while holding it (the process is then aborting or the runtime
    /// is shutting down).
    pub applier: Option<ProxyNftApplier<B>>,
    /// The run loop's own result (`Ok` on a clean shutdown).
    pub result: Result<(), ProxyError>,
}

/// Informer wiring a run loop starts from.
struct Wiring {
    svc_lister: Lister<ServiceResource>,
    eps_lister: Lister<EndpointSliceResource>,
    eps_index_verified: bool,
    svc_sub: EventSubscription<ServiceResource>,
    eps_sub: EventSubscription<EndpointSliceResource>,
    node_lister: Option<Lister<crate::NodeResource>>,
    node_sub: Option<EventSubscription<crate::NodeResource>>,
    factory_handle: rk_informer::FactoryHandle,
}

/// Extracts `topology.kubernetes.io/zone` (or legacy `failure-domain.beta.kubernetes.io/zone`)
/// from a `v1/Node`'s labels.
fn extract_node_zone(node: &crate::NodeResource) -> Option<String> {
    let labels = node.0.metadata.labels.as_ref()?;
    labels
        .get("topology.kubernetes.io/zone")
        .or_else(|| labels.get("failure-domain.beta.kubernetes.io/zone"))
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
}

fn sync_node_zone_from_lister(
    proxy_cfg: &mut ProxyConfig,
    node_lister: Option<&Lister<crate::NodeResource>>,
) -> bool {
    let Some(lister) = node_lister else {
        return false;
    };
    let next_zone = lister
        .get("", &proxy_cfg.node_name)
        .and_then(|n| extract_node_zone(&n));
    if next_zone != proxy_cfg.node_zone {
        proxy_cfg.node_zone = next_zone;
        true
    } else {
        false
    }
}

/// Strips metadata fields that `rk-proxy-model` never reads from cached
/// `v1/Service` objects (`managedFields`, `ownerReferences`, `finalizers`,
/// `annotations`), keeping `metadata.labels` and identity/version fields intact.
fn strip_service_metadata(svc: &mut ServiceResource) {
    let meta = &mut svc.0.metadata;
    meta.managed_fields = Vec::new();
    meta.owner_references = Vec::new();
    meta.finalizers = Vec::new();
    meta.annotations = None;
}

/// Strips metadata and per-endpoint fields that `rk-proxy-model` never reads
/// from cached `discovery.k8s.io/v1/EndpointSlice` objects (`managedFields`,
/// `ownerReferences`, `finalizers`, `annotations`, and `endpoints[].targetRef`),
/// keeping `metadata.labels` (used for `kubernetes.io/service-name`) and all
/// routing fields intact.
fn strip_endpoint_slice_metadata(slice: &mut EndpointSliceResource) {
    let meta = &mut slice.0.metadata;
    meta.managed_fields = Vec::new();
    meta.owner_references = Vec::new();
    meta.finalizers = Vec::new();
    meta.annotations = None;
    if let Some(endpoints) = slice.0.endpoints.as_mut() {
        for ep in endpoints {
            ep.target_ref = None;
        }
    }
}

/// Strips `spec`, `status` (including `status.images`), and unused metadata
/// from the watched local `v1/Node` object: `rk-proxy` only reads
/// `metadata.labels` (`topology.kubernetes.io/zone` / beta fallback).
fn strip_node_for_zone(node: &mut crate::NodeResource) {
    let n = &mut node.0;
    n.metadata.managed_fields = Vec::new();
    n.metadata.annotations = None;
    n.metadata.owner_references = Vec::new();
    n.metadata.finalizers = Vec::new();
    n.spec = Default::default();
    n.status = Default::default();
}

fn wire<C: RkClient + Clone + 'static>(
    config: &ProxyControllerConfig,
    factory: &SharedInformerFactory<C>,
) -> Result<Wiring, ProxyError> {
    let svc_informer = factory.informer_with_transform::<ServiceResource>(
        config.informer_config.clone(),
        Arc::new(strip_service_metadata),
    )?;
    let eps_informer = factory.informer_with_transform::<EndpointSliceResource>(
        config.informer_config.clone(),
        Arc::new(strip_endpoint_slice_metadata),
    )?;
    let eps_idx = IndexDef::<EndpointSliceResource>::single(INDEX_EPS_BY_SERVICE, |slice| {
        let svc_name = extract_eps_service_name(slice)?;
        Some(eps_service_index_key(&slice.0.metadata.namespace, svc_name))
    })?;
    let eps_index_verified = match eps_informer.add_index(eps_idx) {
        Ok(()) => true,
        // A pre-existing index with the same name may belong to another shared-factory
        // consumer with a different key extractor; fall back to full compilation rather
        // than trusting unverified semantics.
        Err(err) if err.kind() == InformerErrorKind::DuplicateIndex => false,
        Err(err) => return Err(ProxyError::from(err)),
    };
    let sub_cfg = SubscriptionConfig::new(config.subscription_capacity)
        .with_overflow_policy(OverflowPolicy::DropAndFlagResync)
        .with_initial_snapshot(false);
    let svc_sub = svc_informer.subscribe(sub_cfg)?;
    let eps_sub = eps_informer.subscribe(sub_cfg)?;
    let (node_lister, node_sub) = if config.watch_node_zone && !config.proxy.node_name.is_empty() {
        let mut node_cfg = config.informer_config.clone();
        node_cfg.field_selector = format!("metadata.name={}", config.proxy.node_name);
        let node_informer = factory.informer_with_transform::<crate::NodeResource>(
            node_cfg,
            Arc::new(strip_node_for_zone),
        )?;
        let sub = node_informer.subscribe(sub_cfg)?;
        (Some(node_informer.lister()), Some(sub))
    } else {
        (None, None)
    };
    let factory_handle = factory.start()?;
    Ok(Wiring {
        svc_lister: svc_informer.lister(),
        eps_lister: eps_informer.lister(),
        eps_index_verified,
        svc_sub,
        eps_sub,
        node_lister,
        node_sub,
        factory_handle,
    })
}

impl<B: NftBackend + 'static> ProxyController<B> {
    /// Registers `Service` and `EndpointSlice` informers on `factory`, waits for
    /// initial cache sync, programs the initial full nftables snapshot, and runs
    /// the event-driven debounced incremental reconciliation loop until shutdown.
    ///
    /// On error the applier is dropped; callers that own the nftables table
    /// use [`Self::run_retaining`] to keep it for teardown.
    ///
    /// # Errors
    /// The run loop's [`ProxyError`].
    pub async fn run<C: RkClient + Clone + 'static>(
        self,
        factory: &SharedInformerFactory<C>,
        external_shutdown: ShutdownSignal,
    ) -> Result<ProxyNftApplier<B>, ProxyError> {
        let ProxyRunOutcome { applier, result } =
            Box::pin(self.run_retaining(factory, external_shutdown)).await;
        result?;
        applier.ok_or_else(|| {
            ProxyError::new(
                ProxyErrorKind::Dataplane,
                "applier missing after event loop exit",
            )
        })
    }

    /// [`Self::run`], but hands the applier back on **every** exit path,
    /// alongside the run loop's result ([`ProxyRunOutcome`]).
    pub async fn run_retaining<C: RkClient + Clone + 'static>(
        self,
        factory: &SharedInformerFactory<C>,
        external_shutdown: ShutdownSignal,
    ) -> ProxyRunOutcome<B> {
        let wiring = match wire(&self.config, factory) {
            Ok(w) => w,
            Err(e) => {
                return ProxyRunOutcome {
                    applier: Some(self.applier),
                    result: Err(e),
                };
            }
        };
        let launch = ControllerLaunch {
            config: self.config,
            applier: Box::new(ModeApplier {
                nft: self.applier,
                fast_path: self.fast_path,
                stats: Arc::clone(&self.stats),
            }),
            stats: self.stats,
            synced_tx: self.synced_tx,
            shutdown: self.shutdown,
        };
        let (returned, result) =
            Box::pin(run_started_mono(launch, wiring, external_shutdown)).await;
        match returned.map(downcast_applier).transpose() {
            Ok(applier) => ProxyRunOutcome { applier, result },
            Err(e) => ProxyRunOutcome {
                applier: None,
                result: result.and(Err(e)),
            },
        }
    }
}

fn downcast_applier<B: NftBackend + 'static>(
    applier: Box<dyn DynApplier>,
) -> Result<ProxyNftApplier<B>, ProxyError> {
    // Dropping the fast path here detaches its programs (link fds close).
    match applier.into_any().downcast::<ModeApplier<B>>() {
        Ok(b) => Ok(b.nft),
        Err(_unmatched) => Err(ProxyError::new(
            ProxyErrorKind::Dataplane,
            "internal applier type downcast failed",
        )),
    }
}

/// Result of the initial cache sync + first full nftables programming.
struct InitialSync {
    applier: Box<dyn DynApplier>,
    state: Box<ProxyState>,
    report: ApplyReport,
    elapsed: Duration,
    cleanup_failed: bool,
}

/// Listers and subscriptions borrowed by [`initial_sync`].
struct Subs<'a> {
    svc_lister: &'a Lister<ServiceResource>,
    eps_lister: &'a Lister<EndpointSliceResource>,
    svc_sub: &'a mut EventSubscription<ServiceResource>,
    eps_sub: &'a mut EventSubscription<EndpointSliceResource>,
    node_lister: Option<&'a Lister<crate::NodeResource>>,
    node_sub: Option<&'a mut EventSubscription<crate::NodeResource>>,
}

/// An early exit: the applier (R3 P1-6: handed back whenever it still
/// exists) and why the run stopped.
type StartupExit = (Option<Box<dyn DynApplier>>, ProxyError);

fn cancelled(applier: Box<dyn DynApplier>, what: &str) -> StartupExit {
    (
        Some(applier),
        ProxyError::new(ProxyErrorKind::Cancelled, format!("shutdown {what}")),
    )
}

/// Waits for informer cache sync, then programs the initial full snapshot,
/// retrying transient failures with exponential backoff (respecting
/// shutdown) while failing fast on permanent errors (`EPERM`, `EACCES`,
/// unsupported, invalid input) instead of spinning forever. The caller
/// shuts the factory down on `Err`.
async fn initial_sync(
    applier: Box<dyn DynApplier>,
    factory_handle: &rk_informer::FactoryHandle,
    config: &mut ProxyControllerConfig,
    stats: &ProxyStatsInner,
    subs: Subs<'_>,
    [stop_local, stop_ext]: [&mut ShutdownSignal; 2],
) -> Result<InitialSync, StartupExit> {
    let sync_res = tokio::select! {
        biased;
        () = stop_local.cancelled() => return Err(cancelled(applier, "before cache sync")),
        () = stop_ext.cancelled() => return Err(cancelled(applier, "before cache sync")),
        res = factory_handle.wait_for_cache_sync() => res,
    };
    if let Err(err) = sync_res {
        return Err((Some(applier), ProxyError::from(err)));
    }
    let Subs {
        svc_lister,
        eps_lister,
        svc_sub,
        eps_sub,
        node_lister,
        mut node_sub,
    } = subs;
    let mut applier = applier;
    let mut init_attempt: u32 = 0;
    loop {
        // Drain pre-snapshot notifications BEFORE reading listers so any event arriving
        // during snapshot compilation or the blocking initial commit stays visible!
        let _ = discard_pending(svc_sub, eps_sub);
        if let Some(ns) = node_sub.as_deref_mut() {
            while ns.try_recv().is_ok() {}
            let _ = ns.clear_resync_flag();
        }
        let _ = sync_node_zone_from_lister(&mut config.proxy, node_lister);

        let state = Box::new(compile_from_listers(&config.proxy, svc_lister, eps_lister));
        let start = Instant::now();
        let BlockingOutcome {
            applier: returned_applier,
            state,
            res: sync_out,
        } = match run_blocking_sync_full(applier, state).await {
            Ok(out) => out,
            Err(err) => {
                stats.record_error();
                return Err((None, err));
            }
        };
        applier = returned_applier;
        let (report, cleanup_failed) = match sync_out {
            Ok(report) => (report, false),
            Err(err) if err.is_permanent() => {
                stats.record_error();
                return Err((Some(applier), ProxyError::from(err)));
            }
            Err(err) => {
                stats.record_error();
                match err.committed_report() {
                    Some(committed) => (committed, true),
                    None => {
                        let delay = compute_retry_backoff(
                            config.retry_base_delay,
                            config.retry_max_delay,
                            init_attempt,
                        );
                        init_attempt = init_attempt.saturating_add(1);
                        tokio::select! {
                            biased;
                            () = stop_local.cancelled() => return Err(cancelled(applier, "during initial full sync retry")),
                            () = stop_ext.cancelled() => return Err(cancelled(applier, "during initial full sync retry")),
                            () = tokio::time::sleep(delay) => {}
                        }
                        continue;
                    }
                }
            }
        };
        return Ok(InitialSync {
            applier,
            state,
            report,
            elapsed: start.elapsed(),
            cleanup_failed,
        });
    }
}

/// Runs the loop; returns the applier on every exit path (R3 P1-6) — it is
/// `None` only when a blocking dataplane task died while holding it.
async fn run_started_mono(
    launch: ControllerLaunch,
    wiring: Wiring,
    external_shutdown: ShutdownSignal,
) -> (Option<Box<dyn DynApplier>>, Result<(), ProxyError>) {
    let Wiring {
        svc_lister,
        eps_lister,
        eps_index_verified,
        mut svc_sub,
        mut eps_sub,
        node_lister,
        mut node_sub,
        factory_handle,
    } = wiring;
    let ControllerLaunch {
        mut config,
        applier,
        stats,
        synced_tx,
        shutdown,
    } = launch;
    let mut stop_local = shutdown.signal();
    let mut stop_ext = external_shutdown;

    let startup = Box::pin(initial_sync(
        applier,
        &factory_handle,
        &mut config,
        &stats,
        Subs {
            svc_lister: &svc_lister,
            eps_lister: &eps_lister,
            svc_sub: &mut svc_sub,
            eps_sub: &mut eps_sub,
            node_lister: node_lister.as_ref(),
            node_sub: node_sub.as_mut(),
        },
        [&mut stop_local, &mut stop_ext],
    ))
    .await;
    let InitialSync {
        applier,
        state: initial_state,
        report,
        elapsed: init_elapsed,
        cleanup_failed: initial_cleanup_failed,
    } = match startup {
        Ok(done) => done,
        Err((applier, err)) => {
            drop(factory_handle.shutdown_and_join().await);
            return (applier, Err(err));
        }
    };

    let mut health_mgr = config
        .health_check_bind_addr
        .map(HealthCheckServerManager::new);
    let mut initial_retry_needed = initial_cleanup_failed
        || applier.needs_full_resync()
        || applier.has_pending_cleanup()
        || applier.has_pending_udp_evictions();
    if let Some(mgr) = health_mgr.as_mut() {
        if mgr.sync_from_state(&initial_state).await.is_err() {
            stats.record_error();
            initial_retry_needed = true;
        }
    }

    let mut localhost = LocalhostNodePortProxy::default();
    localhost.sync_from_state(&initial_state).await;
    stats.record_localhost(&localhost);

    stats.record_apply(report, init_elapsed, initial_state.service_count());
    stats.mark_synced();
    synced_tx.send_replace(true);

    // Preserve any event that arrived while initial snapshot + commit was in flight!
    let mut dirty = DirtyTracker::default();
    let mut arrived_during_init = drain_pending(&mut svc_sub, &mut eps_sub, &mut dirty);
    if let Some(ns) = node_sub.as_mut() {
        let mut node_changed = false;
        while ns.try_recv().is_ok() {
            node_changed = true;
        }
        if ns.clear_resync_flag() {
            node_changed = true;
        }
        if node_changed && sync_node_zone_from_lister(&mut config.proxy, node_lister.as_ref()) {
            dirty.mark_full_rebuild();
            arrived_during_init = true;
        }
    }

    let mut loop_ctx = SyncLoopContext {
        config,
        stats,
        applier: Some(applier),
        health_mgr,
        localhost,
        svc_lister,
        eps_lister,
        eps_index_verified,
        svc_sub,
        eps_sub,
        node_lister,
        node_sub,
        current: Some(initial_state),
        dirty,
    };

    let shutdown_flush_res = Box::pin(run_event_loop(
        &mut loop_ctx,
        arrived_during_init,
        initial_retry_needed,
        &mut stop_local,
        &mut stop_ext,
    ))
    .await;

    if let Some(mgr) = loop_ctx.health_mgr.as_mut() {
        mgr.shutdown().await;
    }
    loop_ctx.localhost.shutdown().await;
    drop(factory_handle.shutdown_and_join().await);
    // R3 P1-6: never `?` here — a failed final flush still hands back the
    // applier that programmed the table.
    (loop_ctx.applier, shutdown_flush_res)
}

struct DebounceState {
    dirty: bool,
    first_dirty: Option<Instant>,
    flush_deadline: Option<tokio::time::Instant>,
    retry_attempt: u32,
}

impl DebounceState {
    fn new(
        config: &ProxyControllerConfig,
        initial_dirty: bool,
        initial_health_failed: bool,
    ) -> Self {
        if initial_health_failed {
            let delay = compute_retry_backoff(config.retry_base_delay, config.retry_max_delay, 0);
            return Self {
                dirty: true,
                first_dirty: Some(Instant::now()),
                flush_deadline: Some(tokio::time::Instant::now() + delay),
                retry_attempt: 1,
            };
        }
        Self {
            dirty: initial_dirty,
            first_dirty: initial_dirty.then(Instant::now),
            flush_deadline: initial_dirty.then(tokio::time::Instant::now),
            retry_attempt: 0,
        }
    }

    fn mark_dirty(&mut self, config: &ProxyControllerConfig) {
        self.dirty = true;
        // Preserve active exponential retry deadline so rapid events during an
        // outage do not defeat backoff throttling.
        if self.retry_attempt > 0 && self.flush_deadline.is_some() {
            return;
        }
        let now_std = Instant::now();
        let origin = *self.first_dirty.get_or_insert(now_std);
        let cap_remaining = config
            .max_sync_delay
            .saturating_sub(now_std.saturating_duration_since(origin));
        let wait = config.min_sync_period.min(cap_remaining);
        self.flush_deadline = Some(tokio::time::Instant::now() + wait);
    }

    fn record_reconcile_outcome(
        &mut self,
        config: &ProxyControllerConfig,
        succeeded: bool,
        arrived_during_apply: bool,
    ) {
        if succeeded {
            self.retry_attempt = 0;
            if arrived_during_apply {
                self.dirty = true;
                self.first_dirty = Some(Instant::now());
                self.flush_deadline = Some(tokio::time::Instant::now() + config.min_sync_period);
            } else {
                self.dirty = false;
                self.first_dirty = None;
                self.flush_deadline = None;
            }
        } else {
            let delay = compute_retry_backoff(
                config.retry_base_delay,
                config.retry_max_delay,
                self.retry_attempt,
            );
            self.retry_attempt = self.retry_attempt.saturating_add(1);
            self.dirty = true;
            self.first_dirty = Some(Instant::now());
            self.flush_deadline = Some(tokio::time::Instant::now() + delay);
        }
    }
}

enum LoopStep {
    Continue,
    Exit(Result<(), ProxyError>),
}

async fn run_event_loop(
    ctx: &mut SyncLoopContext,
    initial_dirty: bool,
    initial_health_failed: bool,
    stop_local: &mut ShutdownSignal,
    stop_ext: &mut ShutdownSignal,
) -> Result<(), ProxyError> {
    let mut state = DebounceState::new(&ctx.config, initial_dirty, initial_health_failed);
    loop {
        let step = if state.dirty {
            step_dirty(ctx, &mut state, stop_local, stop_ext).await
        } else {
            step_idle(ctx, &mut state, stop_local, stop_ext).await
        };
        if let LoopStep::Exit(res) = step {
            return res;
        }
    }
}

async fn step_idle(
    ctx: &mut SyncLoopContext,
    state: &mut DebounceState,
    stop_local: &mut ShutdownSignal,
    stop_ext: &mut ShutdownSignal,
) -> LoopStep {
    tokio::select! {
        biased;
        () = stop_local.cancelled() => {
            LoopStep::Exit(flush_on_shutdown(ctx, false).await)
        }
        () = stop_ext.cancelled() => {
            LoopStep::Exit(flush_on_shutdown(ctx, false).await)
        }
        ev = ctx.svc_sub.recv() => {
            let Some(ev) = ev else {
                return LoopStep::Exit(flush_on_shutdown(ctx, false).await);
            };
            ctx.dirty.record_service_event(&ev);
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
        ev = ctx.eps_sub.recv() => {
            let Some(ev) = ev else {
                return LoopStep::Exit(flush_on_shutdown(ctx, false).await);
            };
            ctx.dirty.record_eps_event(&ev);
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
        ev = recv_node_event(&mut ctx.node_sub) => {
            let Some(_ev) = ev else {
                return LoopStep::Exit(flush_on_shutdown(ctx, false).await);
            };
            if sync_node_zone_from_lister(&mut ctx.config.proxy, ctx.node_lister.as_ref()) {
                ctx.dirty.mark_full_rebuild();
                state.mark_dirty(&ctx.config);
            }
            LoopStep::Continue
        }
    }
}

async fn recv_node_event(
    sub: &mut Option<EventSubscription<crate::NodeResource>>,
) -> Option<InformerEvent<crate::NodeResource>> {
    match sub.as_mut() {
        Some(s) => s.recv().await,
        None => core::future::pending().await,
    }
}

async fn step_dirty(
    ctx: &mut SyncLoopContext,
    state: &mut DebounceState,
    stop_local: &mut ShutdownSignal,
    stop_ext: &mut ShutdownSignal,
) -> LoopStep {
    let deadline = state
        .flush_deadline
        .unwrap_or_else(tokio::time::Instant::now);
    tokio::select! {
        biased;
        () = stop_local.cancelled() => {
            LoopStep::Exit(flush_on_shutdown(ctx, true).await)
        }
        () = stop_ext.cancelled() => {
            LoopStep::Exit(flush_on_shutdown(ctx, true).await)
        }
        () = tokio::time::sleep_until(deadline) => {
            let _ = drain_pending(&mut ctx.svc_sub, &mut ctx.eps_sub, &mut ctx.dirty);
            let ok = reconcile_once(ctx).await.is_ok();
            let applier_still_needs_work = ctx.applier.as_deref().is_some_and(|a| {
                a.needs_full_resync() || a.has_pending_cleanup() || a.has_pending_udp_evictions()
            });
            let arrived_during_apply = ok
                && (drain_pending(&mut ctx.svc_sub, &mut ctx.eps_sub, &mut ctx.dirty)
                    || ctx.dirty.is_dirty()
                    || applier_still_needs_work);
            state.record_reconcile_outcome(&ctx.config, ok, arrived_during_apply);
            LoopStep::Continue
        }
        ev = ctx.svc_sub.recv() => {
            let Some(ev) = ev else {
                return LoopStep::Exit(flush_on_shutdown(ctx, true).await);
            };
            ctx.dirty.record_service_event(&ev);
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
        ev = ctx.eps_sub.recv() => {
            let Some(ev) = ev else {
                return LoopStep::Exit(flush_on_shutdown(ctx, true).await);
            };
            ctx.dirty.record_eps_event(&ev);
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
        ev = recv_node_event(&mut ctx.node_sub) => {
            let Some(_ev) = ev else {
                return LoopStep::Exit(flush_on_shutdown(ctx, true).await);
            };
            if sync_node_zone_from_lister(&mut ctx.config.proxy, ctx.node_lister.as_ref()) {
                ctx.dirty.mark_full_rebuild();
                state.mark_dirty(&ctx.config);
            }
            LoopStep::Continue
        }
    }
}

async fn flush_on_shutdown(ctx: &mut SyncLoopContext, was_dirty: bool) -> Result<(), ProxyError> {
    let pending = drain_pending(&mut ctx.svc_sub, &mut ctx.eps_sub, &mut ctx.dirty);
    let applier_needs_work = ctx.applier.as_deref().is_some_and(|a| {
        a.needs_full_resync() || a.has_pending_cleanup() || a.has_pending_udp_evictions()
    });
    let health_needs_retry = ctx
        .health_mgr
        .as_ref()
        .is_some_and(HealthCheckServerManager::needs_retry);
    if was_dirty || pending || ctx.dirty.is_dirty() || applier_needs_work || health_needs_retry {
        reconcile_once(ctx).await?;
    }
    Ok(())
}

fn compute_retry_backoff(base: Duration, max: Duration, attempt: u32) -> Duration {
    let shift = attempt.min(16);
    let factor = 1u32 << shift;
    base.saturating_mul(factor).min(max)
}

fn compile_from_listers(
    proxy_cfg: &ProxyConfig,
    svc_lister: &Lister<ServiceResource>,
    eps_lister: &Lister<EndpointSliceResource>,
) -> ProxyState {
    // Compile straight from the informer cache's `Arc`ed objects (same objects,
    // same `list_all` order as before): no per-reconcile deep copy of every
    // Service and EndpointSlice.
    let svcs = svc_lister.list_all();
    let slices = eps_lister.list_all();
    ProxyState::from_snapshot_refs(
        proxy_cfg,
        svcs.iter().map(|svc| &svc.0),
        slices.iter().map(|eps| &eps.0),
    )
}

/// Compiles only the dirty `(namespace, service_name)` keys directly against
/// `current`, returning `Some((delta, undo))` or `None` if the secondary index
/// is unavailable (signaling fallback to full rebuild).
fn apply_incremental_from_listers(
    current: &mut ProxyState,
    dirty_keys: &BTreeSet<(String, String)>,
    svc_lister: &Lister<ServiceResource>,
    eps_lister: &Lister<EndpointSliceResource>,
) -> Option<(ProxyDiff, ProxyStateUndo)> {
    struct OwnedDirtyRow {
        ns: String,
        name: String,
        service: Option<Arc<ServiceResource>>,
        slices: Vec<Arc<EndpointSliceResource>>,
    }

    // Capture both informer snapshots once so all dirty keys are compiled from
    // a single consistent generation of Services and EndpointSlices.
    let svc_snap = svc_lister.snapshot();
    let eps_snap = eps_lister.snapshot();
    let mut owned: Vec<OwnedDirtyRow> = Vec::with_capacity(dirty_keys.len());
    for (ns, name) in dirty_keys {
        let service = svc_snap.get(ns, name);
        let idx_key = eps_service_index_key(ns, name);
        let slices = eps_snap.by_index(INDEX_EPS_BY_SERVICE, &idx_key).ok()?;
        owned.push(OwnedDirtyRow {
            ns: ns.clone(),
            name: name.clone(),
            service,
            slices,
        });
    }

    let slice_refs: Vec<Vec<&rk_api_discovery::EndpointSlice>> = owned
        .iter()
        .map(|row| row.slices.iter().map(|s| &s.0).collect())
        .collect();
    let inputs: Vec<DirtyServiceInput<'_>> = owned
        .iter()
        .zip(slice_refs.iter())
        .map(|(row, slices)| DirtyServiceInput {
            namespace: &row.ns,
            name: &row.name,
            service: row.service.as_deref().map(|s| &s.0),
            slices: slices.as_slice(),
        })
        .collect();

    Some(current.apply_dirty_services(&inputs))
}

enum ReconcilePlan {
    /// Updated `current` in-place; holds O(Δ) rollback patch and original dirty keys.
    InPlace {
        target: Box<ProxyState>,
        delta: ProxyDiff,
        undo: Box<ProxyStateUndo>,
        batch: DirtyBatch,
    },
    /// Compiled a fresh full snapshot; `ctx.current` still holds the pre-commit baseline.
    Full {
        target: Box<ProxyState>,
        delta: ProxyDiff,
    },
}

#[allow(clippy::too_many_lines)]
async fn reconcile_once(ctx: &mut SyncLoopContext) -> Result<(), ProxyError> {
    let start = Instant::now();
    let batch = ctx.dirty.take_batch();

    let Some(mut current) = ctx.current.take() else {
        ctx.stats.record_error();
        return Err(ProxyError::new(
            ProxyErrorKind::Dataplane,
            "proxy state missing during reconcile",
        ));
    };

    let config_changed = current.config != ctx.config.proxy;
    // RC16FC-07-R9: capture pre-reconcile UDP EndpointSlice digest before
    // `apply_dirty_services` mutates `current` in place so a UDP slice change
    // with no dataplane diff still reaches the applier and triggers cleanup.
    let prev_udp_slices = current.udp_slices;
    let plan = match batch {
        DirtyBatch::Empty if !config_changed => ReconcilePlan::InPlace {
            target: current,
            delta: ProxyDiff::default(),
            undo: Box::default(),
            batch: DirtyBatch::Empty,
        },
        DirtyBatch::Incremental(keys) if !config_changed && ctx.eps_index_verified => {
            match apply_incremental_from_listers(
                &mut current,
                &keys,
                &ctx.svc_lister,
                &ctx.eps_lister,
            ) {
                Some((delta, undo)) => ReconcilePlan::InPlace {
                    target: current,
                    delta,
                    undo: Box::new(undo),
                    batch: DirtyBatch::Incremental(keys),
                },
                None => {
                    let target = Box::new(compile_from_listers(
                        &ctx.config.proxy,
                        &ctx.svc_lister,
                        &ctx.eps_lister,
                    ));
                    let delta = diff(&current, &target);
                    ctx.current = Some(current);
                    ReconcilePlan::Full { target, delta }
                }
            }
        }
        DirtyBatch::FullRebuild | DirtyBatch::Empty | DirtyBatch::Incremental(_) => {
            let target = Box::new(compile_from_listers(
                &ctx.config.proxy,
                &ctx.svc_lister,
                &ctx.eps_lister,
            ));
            let delta = diff(&current, &target);
            ctx.current = Some(current);
            ReconcilePlan::Full { target, delta }
        }
    };

    let applier_needs_work = ctx.applier.as_deref().is_some_and(|a| {
        a.needs_full_resync() || a.has_pending_cleanup() || a.has_pending_udp_evictions()
    });
    let health_needs_retry = ctx
        .health_mgr
        .as_ref()
        .is_some_and(HealthCheckServerManager::needs_retry);

    let (delta, target, in_place_rollback) = match plan {
        ReconcilePlan::InPlace {
            target,
            delta,
            undo,
            batch,
        } => {
            let udp_slices_changed = prev_udp_slices != target.udp_slices;
            if delta.is_empty() && !applier_needs_work && !udp_slices_changed {
                ctx.current = Some(target);
                if health_needs_retry {
                    if let Some(mgr) = ctx.health_mgr.as_mut() {
                        if let Some(cur) = ctx.current.as_deref() {
                            if let Err(err) = mgr.sync_from_state(cur).await {
                                ctx.stats.record_error();
                                return Err(err);
                            }
                        }
                    }
                }
                return Ok(());
            }
            (delta, target, Some((undo, batch)))
        }
        ReconcilePlan::Full { target, delta } => {
            let udp_slices_changed = prev_udp_slices != target.udp_slices;
            if delta.is_empty() && !applier_needs_work && !udp_slices_changed {
                if health_needs_retry {
                    if let Some(mgr) = ctx.health_mgr.as_mut() {
                        if let Err(err) = mgr.sync_from_state(&target).await {
                            ctx.stats.record_error();
                            return Err(err);
                        }
                    }
                }
                return Ok(());
            }
            (delta, target, None)
        }
    };

    let Some(applier) = ctx.applier.take() else {
        if let Some((undo, batch)) = in_place_rollback {
            let mut target = target;
            undo.rollback(&mut target);
            ctx.current = Some(target);
            ctx.dirty.merge_back(batch);
        } else {
            ctx.dirty.mark_full_rebuild();
        }
        ctx.stats.record_error();
        return Err(ProxyError::new(
            ProxyErrorKind::Dataplane,
            "applier missing during reconcile",
        ));
    };

    // `target` moves into the blocking task and comes back with the applier:
    // no full `ProxyState` clone per reconcile.
    match run_blocking_apply_diff(applier, delta, target).await {
        Ok(BlockingOutcome {
            applier: returned_applier,
            state: target,
            res: Ok(report),
        }) => {
            ctx.applier = Some(returned_applier);
            ctx.stats
                .record_apply(report, start.elapsed(), target.service_count());
            ctx.localhost.sync_from_state(&target).await;
            ctx.stats.record_localhost(&ctx.localhost);
            ctx.current = Some(target);
            if let Some(mgr) = ctx.health_mgr.as_mut() {
                if let Some(cur) = ctx.current.as_deref() {
                    if let Err(err) = mgr.sync_from_state(cur).await {
                        ctx.stats.record_error();
                        return Err(err);
                    }
                }
            }
            Ok(())
        }
        Ok(BlockingOutcome {
            applier: returned_applier,
            state: mut target,
            res: Err(err),
        }) => {
            ctx.applier = Some(returned_applier);
            if let Some(report) = err.committed_report() {
                // P1.3/P1.5/P1.8: nftables commit SUCCEEDED and ONLY post-commit cleanup
                // (conntrack eviction / NodePort address discovery) failed! Advance our
                // committed baseline (`ctx.current`) immediately so subsequent reconciles
                // NEVER diff against a stale pre-commit model, while still returning `Err`
                // so `dirty = true` + exponential retry backoff drains pending evictions!
                ctx.stats
                    .record_apply(report, start.elapsed(), target.service_count());
                ctx.localhost.sync_from_state(&target).await;
                ctx.stats.record_localhost(&ctx.localhost);
                ctx.current = Some(target);
                if let Some(mgr) = ctx.health_mgr.as_mut() {
                    if let Some(cur) = ctx.current.as_deref() {
                        let _ = mgr.sync_from_state(cur).await.ok();
                    }
                }
            } else if let Some((undo, batch)) = in_place_rollback {
                // Pre-commit failure: revert `target` in O(Δ) back to the pre-update
                // baseline and re-queue the dirty keys for the retry!
                undo.rollback(&mut target);
                ctx.current = Some(target);
                ctx.dirty.merge_back(batch);
            } else {
                // Full rebuild failed before commit: `ctx.current` still holds the old
                // baseline; re-mark full rebuild so retry recompiles!
                ctx.dirty.mark_full_rebuild();
            }
            ctx.stats.record_error();
            Err(ProxyError::from(err))
        }
        Err(err) => {
            ctx.stats.record_error();
            Err(err)
        }
    }
}

/// A blocking dataplane call's applier and target state, both moved into the
/// blocking task and handed back (never cloned), plus the nftables outcome.
struct BlockingOutcome<S> {
    applier: Box<dyn DynApplier>,
    state: S,
    res: Result<ApplyReport, NftError>,
}

async fn run_blocking_sync_full(
    mut applier: Box<dyn DynApplier>,
    state: Box<ProxyState>,
) -> Result<BlockingOutcome<Box<ProxyState>>, ProxyError> {
    tokio::task::spawn_blocking(move || {
        let res = applier.sync_full(&state);
        BlockingOutcome {
            applier,
            state,
            res,
        }
    })
    .await
    .map_err(|err| {
        ProxyError::new(
            ProxyErrorKind::Dataplane,
            format!("blocking sync_full task failed: {err}"),
        )
    })
}

async fn run_blocking_apply_diff(
    mut applier: Box<dyn DynApplier>,
    delta: ProxyDiff,
    target: Box<ProxyState>,
) -> Result<BlockingOutcome<Box<ProxyState>>, ProxyError> {
    tokio::task::spawn_blocking(move || {
        let res = applier.apply_diff(&delta, &target);
        BlockingOutcome {
            applier,
            state: target,
            res,
        }
    })
    .await
    .map_err(|err| {
        ProxyError::new(
            ProxyErrorKind::Dataplane,
            format!("blocking apply_diff task failed: {err}"),
        )
    })
}

fn discard_pending(
    svc_sub: &mut EventSubscription<ServiceResource>,
    eps_sub: &mut EventSubscription<EndpointSliceResource>,
) -> bool {
    let mut drained = false;
    while svc_sub.try_recv().is_ok() {
        drained = true;
    }
    while eps_sub.try_recv().is_ok() {
        drained = true;
    }
    let _ = svc_sub.clear_resync_flag();
    let _ = eps_sub.clear_resync_flag();
    drained
}

fn drain_pending(
    svc_sub: &mut EventSubscription<ServiceResource>,
    eps_sub: &mut EventSubscription<EndpointSliceResource>,
    dirty: &mut DirtyTracker,
) -> bool {
    let mut drained = false;
    while let Ok(ev) = svc_sub.try_recv() {
        dirty.record_service_event(&ev);
        drained = true;
    }
    while let Ok(ev) = eps_sub.try_recv() {
        dirty.record_eps_event(&ev);
        drained = true;
    }
    if svc_sub.clear_resync_flag() || eps_sub.clear_resync_flag() {
        dirty.mark_full_rebuild();
        drained = true;
    }
    drained
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod hybrid_cutover_tests {
    //! R2 P1-1: the BPF fast path never keeps serving routes nftables may
    //! have retired while the committed nftables state is uncertain.

    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use rk_api_core::{Service, ServicePort, ServiceSpec};
    use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
    use rk_api_meta::{IntOrString, ObjectMeta};
    use rk_proxy_ebpf::{
        BackendKey, BackendVal, BpfMapBackend, BpfPod, EbpfConfig, EbpfError, FallbackReason,
        FallbackStage, FastPathOutcome, FastPathStatus, HybridDataplane, InMemoryBpfMaps, MapKind,
        NetnsScope, SocketLbSync, SvcKeyV4, SvcVal, SyncReport,
    };
    use rk_proxy_model::{LABEL_SERVICE_NAME, ProxyConfig, ProxyState};
    use rk_proxy_nft::{
        ApplyKind, ApplyReport, CommitStats, ConntrackCleaner, FakeNftBackend, NftBackend,
        NftError, NftErrorKind, NftTransaction, ProxyNftApplier, TableInventory, TableOwnerProbe,
    };

    use super::{DynApplier, ModeApplier, nft_cleanly_committed};
    use crate::stats::ProxyStatsInner;

    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    enum Call {
        Prepare,
        Sync,
        Suspend,
    }

    /// Records every fast-path call made by [`ModeApplier`].
    struct Recording {
        calls: Arc<Mutex<Vec<Call>>>,
        status: FastPathStatus,
        fall_back_on_sync: bool,
    }

    impl SocketLbSync for Recording {
        fn sync(&mut self, _state: &ProxyState) -> FastPathOutcome {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Call::Sync);
            if self.fall_back_on_sync {
                let reason = FallbackReason {
                    stage: FallbackStage::Sync,
                    kind: rk_proxy_ebpf::EbpfErrorKind::MapOp,
                    errno: 12,
                    capability: false,
                    detail: "injected".to_owned(),
                };
                self.status = FastPathStatus::NftablesOnly(reason.clone());
                return FastPathOutcome::FellBack(reason);
            }
            self.status = FastPathStatus::Active;
            FastPathOutcome::Synced(SyncReport::default())
        }

        fn prepare(&mut self, _target: &ProxyState) -> FastPathOutcome {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Call::Prepare);
            if self.status == FastPathStatus::Suspended {
                FastPathOutcome::Suspended
            } else {
                FastPathOutcome::Quiesced(0)
            }
        }

        fn suspend(&mut self) -> FastPathOutcome {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Call::Suspend);
            self.status = FastPathStatus::Suspended;
            FastPathOutcome::Suspended
        }

        fn status(&self) -> &FastPathStatus {
            &self.status
        }
    }

    /// `n` TCP ClusterIP Services with 5 endpoints each (enough wire bytes to
    /// split one sync into several nftables batches under a small datagram cap).
    fn scale_state(n: usize, ep_base: u8) -> ProxyState {
        let mut services = Vec::new();
        let mut slices = Vec::new();
        for i in 0..n {
            let name = format!("svc-{i:03}");
            let hi = u8::try_from(i / 200).unwrap();
            let lo = u8::try_from(i % 200 + 1).unwrap();
            services.push(Service {
                metadata: ObjectMeta {
                    namespace: "scale".to_owned(),
                    name: name.clone(),
                    ..ObjectMeta::default()
                },
                spec: ServiceSpec {
                    type_: "ClusterIP".to_owned(),
                    cluster_ip: format!("10.96.{hi}.{lo}"),
                    ports: vec![ServicePort {
                        name: "http".to_owned(),
                        protocol: "TCP".to_owned(),
                        port: 80,
                        target_port: IntOrString::from_int(8080),
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
                ..Service::default()
            });
            let mut labels = BTreeMap::new();
            labels.insert(LABEL_SERVICE_NAME.to_owned(), name.clone());
            let endpoints = (0u8..5)
                .map(|e| Endpoint {
                    addresses: Some(vec![format!("10.244.{}.{lo}", ep_base + e + hi * 10)]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("node-a".to_owned()),
                    ..Endpoint::default()
                })
                .collect();
            slices.push(EndpointSlice {
                metadata: ObjectMeta {
                    namespace: "scale".to_owned(),
                    name: format!("{name}-eps"),
                    labels: Some(labels),
                    ..ObjectMeta::default()
                },
                address_type: "IPv4".to_owned(),
                ports: Some(vec![EndpointPort {
                    name: Some("http".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                }]),
                endpoints: Some(endpoints),
                ..EndpointSlice::default()
            });
        }
        ProxyState::from_snapshots(&ProxyConfig::for_node("node-a"), &services, &slices)
    }

    fn mode_applier(
        fast_path: impl SocketLbSync + 'static,
        max_datagram: usize,
    ) -> ModeApplier<Arc<FakeNftBackend>> {
        let backend = Arc::new(FakeNftBackend::new().with_max_datagram_bytes(max_datagram));
        ModeApplier {
            nft: ProxyNftApplier::new(backend).unwrap(),
            fast_path: Some(Box::new(fast_path)),
            stats: Arc::new(ProxyStatsInner::new(None)),
        }
    }

    fn recording(fall_back_on_sync: bool) -> (Recording, Arc<Mutex<Vec<Call>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Recording {
                calls: Arc::clone(&calls),
                status: FastPathStatus::Active,
                fall_back_on_sync,
            },
            calls,
        )
    }

    fn calls(c: &Arc<Mutex<Vec<Call>>>) -> Vec<Call> {
        c.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn clean_report() -> ApplyReport {
        ApplyReport {
            kind: ApplyKind::FullSync,
            commit: CommitStats::default(),
        }
    }

    #[test]
    fn r2_p1_1_clean_commit_decision_table() {
        let ok: Result<ApplyReport, NftError> = Ok(clean_report());
        assert!(nft_cleanly_committed(&ok, false));
        assert!(
            !nft_cleanly_committed(&ok, true),
            "pending full resync is never clean"
        );
        let uncommitted: Result<ApplyReport, NftError> = Err(NftError::new(
            NftErrorKind::Io,
            "cutover-2",
            "later batch failed",
        ));
        assert!(!nft_cleanly_committed(&uncommitted, false));
        let ambiguous: Result<ApplyReport, NftError> = Err(NftError::new(
            NftErrorKind::AmbiguousCommit,
            "cutover",
            "lost ack",
        ));
        assert!(!nft_cleanly_committed(&ambiguous, false));
        assert!(!nft_cleanly_committed(&ambiguous, true));
        let cleanup_only: Result<ApplyReport, NftError> =
            Err(
                NftError::new(NftErrorKind::Io, "conntrack", "eviction failed")
                    .with_committed_report(clean_report()),
            );
        assert!(
            nft_cleanly_committed(&cleanup_only, false),
            "post-commit cleanup failure: nftables holds the target"
        );
        assert!(!nft_cleanly_committed(&cleanup_only, true));
    }

    #[test]
    fn r2_p1_1_partial_nftables_batch_failure_suspends_bpf_until_clean_commit() {
        let (fp, log) = recording(false);
        let mut m = mode_applier(fp, 32 * 1024);
        m.sync_full(&scale_state(220, 1)).expect("initial sync");
        assert_eq!(calls(&log), [Call::Prepare, Call::Sync]);

        // A later sync whose second batch fails after the first committed.
        let before = m.nft.backend().batch_count();
        m.nft.backend().inject_error_after(
            1,
            NftError::new(NftErrorKind::Io, "batch-2", "later batch fails"),
        );
        let err = m
            .sync_full(&scale_state(220, 50))
            .expect_err("partial failure propagates");
        assert!(err.committed_report().is_none());
        assert!(
            m.nft.backend().batch_count() > before,
            "an earlier batch of this sync committed (partial multi-batch apply)"
        );
        assert_eq!(
            calls(&log),
            [Call::Prepare, Call::Sync, Call::Prepare, Call::Suspend],
            "forward BPF rewrites are disabled immediately, never re-synced"
        );
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Suspended)
        );

        // Recovery: only a clean committed nftables state re-enables BPF.
        m.sync_full(&scale_state(220, 50)).expect("recovery sync");
        assert_eq!(
            calls(&log),
            [
                Call::Prepare,
                Call::Sync,
                Call::Prepare,
                Call::Suspend,
                Call::Prepare,
                Call::Sync
            ]
        );
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Active)
        );
    }

    #[test]
    fn r2_p1_1_ambiguous_ack_suspends_bpf_until_clean_commit() {
        let (fp, log) = recording(false);
        let mut m = mode_applier(fp, 1 << 20);
        m.sync_full(&scale_state(4, 1)).expect("initial sync");
        assert_eq!(calls(&log), [Call::Prepare, Call::Sync]);

        m.nft.backend().ambiguous_after_next_commits(1);
        let res = m.sync_full(&scale_state(4, 50));
        assert!(
            res.as_ref().is_err_and(NftError::is_ambiguous_commit),
            "ambiguous ack surfaces as an error: {res:?}"
        );
        assert_eq!(
            calls(&log),
            [Call::Prepare, Call::Sync, Call::Prepare, Call::Suspend],
            "an ambiguous acknowledgement never re-syncs BPF"
        );

        m.sync_full(&scale_state(4, 50)).expect("recovery sync");
        assert!(!m.nft.needs_full_resync());
        assert_eq!(
            calls(&log),
            [
                Call::Prepare,
                Call::Sync,
                Call::Prepare,
                Call::Suspend,
                Call::Prepare,
                Call::Sync
            ]
        );
    }

    #[test]
    fn r2_p1_1_real_hybrid_dataplane_suspends_and_resumes_forward_rewrites() {
        let cfg = EbpfConfig {
            netns_scope: NetnsScope::AllInCgroup,
            ..EbpfConfig::default()
        };
        let hybrid = HybridDataplane::from_load(Ok(InMemoryBpfMaps::new().with_audit()), cfg);
        let mut m = mode_applier(hybrid, 1 << 20);
        m.sync_full(&scale_state(4, 1)).expect("initial sync");
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Active)
        );
        m.nft.backend().ambiguous_after_next_commits(1);
        assert!(m.sync_full(&scale_state(4, 50)).is_err());
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Suspended)
        );
        m.sync_full(&scale_state(4, 50)).expect("recovery sync");
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Active)
        );
    }

    #[test]
    fn r2_p1_4_fallen_back_fast_path_is_retained_not_dropped() {
        let (fp, log) = recording(true);
        let mut m = mode_applier(fp, 1 << 20);
        m.sync_full(&scale_state(2, 1)).expect("sync");
        assert!(
            m.fast_path.is_some(),
            "the fallen-back fast path (and its reverse getpeername links) is retained"
        );
        assert_eq!(calls(&log), [Call::Prepare, Call::Sync]);
    }

    /// Socket-LB maps shared between the fast path and a test probe.
    #[derive(Clone)]
    struct SharedMaps(Arc<Mutex<InMemoryBpfMaps>>);

    impl SharedMaps {
        fn with<R>(&self, f: impl FnOnce(&mut InMemoryBpfMaps) -> R) -> R {
            f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    impl BpfMapBackend for SharedMaps {
        fn update(&mut self, map: MapKind, key: &[u8], value: &[u8]) -> Result<(), EbpfError> {
            self.with(|m| m.update(map, key, value))
        }

        fn delete(&mut self, map: MapKind, key: &[u8]) -> Result<bool, EbpfError> {
            self.with(|m| m.delete(map, key))
        }

        fn lookup(&self, map: MapKind, key: &[u8], value: &mut [u8]) -> Result<bool, EbpfError> {
            self.with(|m| m.lookup(map, key, value))
        }

        fn keys(&self, map: MapKind) -> Result<Vec<Vec<u8>>, EbpfError> {
            self.with(|m| m.keys(map))
        }

        fn detach(&mut self) {
            self.with(BpfMapBackend::detach);
        }
    }

    /// Every backend IP a `connect4` could be rewritten to right now: the
    /// slots `1..=count` of every published master, resolved via
    /// `rk_backend` (empty while `rk_netns` allows nothing).
    fn rewritable_backends(maps: &InMemoryBpfMaps) -> BTreeSet<IpAddr> {
        let mut out = BTreeSet::new();
        if maps.len(MapKind::Netns) == 0 {
            return out;
        }
        for (k, v) in maps.entries(MapKind::SvcV4) {
            let (Some(key), Some(master)) = (SvcKeyV4::decode(&k), SvcVal::decode(&v)) else {
                continue;
            };
            if key.backend_slot != 0 {
                continue;
            }
            for slot in 1..=master.count {
                let slot_key = SvcKeyV4 {
                    backend_slot: slot,
                    ..key
                };
                let Some(sv) = maps.get::<SvcKeyV4, SvcVal>(MapKind::SvcV4, &slot_key) else {
                    continue;
                };
                let bk = BackendKey {
                    service_id: master.service_id,
                    backend_id: sv.backend_id,
                };
                if let Some(b) = maps.get::<BackendKey, BackendVal>(MapKind::Backend, &bk) {
                    out.insert(b.ip());
                }
            }
        }
        out
    }

    fn endpoint_ips(state: &ProxyState) -> BTreeSet<IpAddr> {
        state
            .services
            .values()
            .flat_map(|r| r.internal_endpoints.iter().map(|ep| ep.ip))
            .collect()
    }

    /// nftables backend that, while armed, inspects the live socket-LB maps
    /// before AND after every batch (i.e. in the window where earlier
    /// batches of the same apply are committed and the next batch's
    /// acknowledgement is still pending).
    struct ProbeNft {
        inner: Arc<FakeNftBackend>,
        maps: SharedMaps,
        armed: AtomicBool,
        retired: Mutex<BTreeSet<IpAddr>>,
        batches: AtomicUsize,
        probes: AtomicUsize,
        /// 1-based armed batch whose commit is applied and then reported
        /// as a lost acknowledgement (`0`: none).
        lost_ack_batch: AtomicUsize,
        violations: Mutex<Vec<String>>,
    }

    impl ProbeNft {
        fn probe(&self, when: &str) {
            if !self.armed.load(Ordering::SeqCst) {
                return;
            }
            self.probes.fetch_add(1, Ordering::SeqCst);
            let retired = self
                .retired
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let live = self.maps.with(|m| rewritable_backends(m));
            let stale: Vec<&IpAddr> = live.intersection(&retired).collect();
            if !stale.is_empty() {
                let n = self.batches.load(Ordering::SeqCst);
                self.violations
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(format!(
                        "{when} batch #{n}: BPF still rewrites to retired {stale:?}"
                    ));
            }
        }

        fn around(
            &self,
            apply: impl FnOnce() -> Result<CommitStats, NftError>,
        ) -> Result<CommitStats, NftError> {
            self.probe("before");
            let mut res = apply();
            if self.armed.load(Ordering::SeqCst) {
                let n = self.batches.fetch_add(1, Ordering::SeqCst) + 1;
                if res.is_ok() && n == self.lost_ack_batch.load(Ordering::SeqCst) {
                    res = Err(NftError::new(
                        NftErrorKind::AmbiguousCommit,
                        "cutover",
                        "acknowledgement lost after the kernel committed",
                    ));
                }
            }
            self.probe("after");
            res
        }
    }

    impl NftBackend for ProbeNft {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            self.around(|| self.inner.apply_transaction(txn))
        }

        fn apply_transaction_at_genid(
            &self,
            txn: &NftTransaction,
            genid: u32,
        ) -> Result<CommitStats, NftError> {
            self.around(|| self.inner.apply_transaction_at_genid(txn, genid))
        }

        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }

        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }

        fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }

        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }

        fn default_conntrack_cleaner(&self) -> Result<Option<Box<dyn ConntrackCleaner>>, NftError> {
            self.inner.default_conntrack_cleaner()
        }
    }

    fn probed_hybrid(max_datagram: usize) -> (ModeApplier<Arc<ProbeNft>>, Arc<ProbeNft>) {
        let maps = SharedMaps(Arc::new(Mutex::new(InMemoryBpfMaps::new().with_audit())));
        let cfg = EbpfConfig {
            netns_scope: NetnsScope::AllInCgroup,
            ..EbpfConfig::default()
        };
        let hybrid = HybridDataplane::from_load(Ok(maps.clone()), cfg);
        let probe = Arc::new(ProbeNft {
            inner: Arc::new(FakeNftBackend::new().with_max_datagram_bytes(max_datagram)),
            maps,
            armed: AtomicBool::new(false),
            retired: Mutex::new(BTreeSet::new()),
            batches: AtomicUsize::new(0),
            probes: AtomicUsize::new(0),
            lost_ack_batch: AtomicUsize::new(0),
            violations: Mutex::new(Vec::new()),
        });
        let m = ModeApplier {
            nft: ProxyNftApplier::new(Arc::clone(&probe)).unwrap(),
            fast_path: Some(Box::new(hybrid)),
            stats: Arc::new(ProxyStatsInner::new(None)),
        };
        (m, probe)
    }

    fn arm(probe: &ProbeNft, retired: BTreeSet<IpAddr>) {
        *probe.retired.lock().unwrap_or_else(PoisonError::into_inner) = retired;
        probe.batches.store(0, Ordering::SeqCst);
        probe.probes.store(0, Ordering::SeqCst);
        probe.armed.store(true, Ordering::SeqCst);
    }

    fn violations(probe: &ProbeNft) -> Vec<String> {
        probe
            .violations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// R3 P1-1: a multi-batch nftables apply that retires every endpoint.
    /// While batch 1 is committed and batch 2 (and its acknowledgement) is
    /// still pending, BPF already rewrites no new connection to a retired
    /// endpoint; after the clean final commit it resumes with the new
    /// endpoints only.
    #[test]
    fn r3_p1_1_forward_rewrites_are_withdrawn_before_the_first_nft_batch() {
        let (mut m, probe) = probed_hybrid(32 * 1024);
        let old = scale_state(220, 1);
        let new = scale_state(220, 50);
        m.sync_full(&old).expect("initial sync");
        let old_eps = endpoint_ips(&old);
        let new_eps = endpoint_ips(&new);
        assert!(old_eps.is_disjoint(&new_eps), "every endpoint retires");
        assert_eq!(
            probe.maps.with(|mm| rewritable_backends(mm)),
            old_eps,
            "fast path serves the initial endpoints"
        );
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Active)
        );

        arm(&probe, old_eps);
        m.sync_full(&new).expect("multi-batch sync");
        probe.armed.store(false, Ordering::SeqCst);
        assert!(
            probe.batches.load(Ordering::SeqCst) >= 2,
            "the apply spans several nftables batches (batch 1 committed while batch 2 pending)"
        );
        assert!(probe.probes.load(Ordering::SeqCst) >= 4);
        assert_eq!(
            violations(&probe),
            Vec::<String>::new(),
            "BPF rewrote to an endpoint a committed nftables batch had retired"
        );
        assert_eq!(
            probe.maps.with(|mm| rewritable_backends(mm)),
            new_eps,
            "resumed after the clean final commit with the new endpoints only"
        );
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Active)
        );
        assert!(probe.maps.with(|mm| mm.violations().is_empty()));
    }

    /// R3 P1-1: the same multi-batch cutover with a lost acknowledgement on
    /// the final batch: the retiring rewrites stay withdrawn for the whole
    /// ambiguous window, the fast path is then suspended, and only the next
    /// clean commit resumes it.
    #[test]
    fn r3_p1_1_lost_ack_mid_cutover_never_exposes_retired_endpoints() {
        let (mut m, probe) = probed_hybrid(32 * 1024);
        let old = scale_state(220, 1);
        let new = scale_state(220, 50);
        m.sync_full(&old).expect("initial sync");
        arm(&probe, endpoint_ips(&old));
        // Batch 1 commits cleanly; batch 2 commits but its ack is lost.
        probe.lost_ack_batch.store(2, Ordering::SeqCst);
        let res = m.sync_full(&new);
        assert!(
            res.as_ref().is_err_and(NftError::is_ambiguous_commit),
            "ambiguous ack surfaces: {res:?}"
        );
        assert!(probe.batches.load(Ordering::SeqCst) >= 2);
        probe.lost_ack_batch.store(0, Ordering::SeqCst);
        assert_eq!(violations(&probe), Vec::<String>::new());
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Suspended)
        );
        assert!(probe.maps.with(|mm| rewritable_backends(mm)).is_empty());

        m.sync_full(&new).expect("recovery sync");
        probe.armed.store(false, Ordering::SeqCst);
        assert_eq!(violations(&probe), Vec::<String>::new());
        assert_eq!(
            probe.maps.with(|mm| rewritable_backends(mm)),
            endpoint_ips(&new)
        );
        assert_eq!(
            m.fast_path.as_deref().map(SocketLbSync::status),
            Some(&FastPathStatus::Active)
        );
    }

    /// R3 P1-1: only frontends whose visible backends retire are withdrawn;
    /// an unrelated Service keeps its fast path through the apply.
    #[test]
    fn r3_p1_1_prepare_withdraws_only_affected_frontends() {
        let cfg = EbpfConfig {
            netns_scope: NetnsScope::AllInCgroup,
            ..EbpfConfig::default()
        };
        let mut dp = HybridDataplane::from_load(Ok(InMemoryBpfMaps::new().with_audit()), cfg);
        let a = scale_state(3, 1);
        // Scale-up (superset): nothing retires, nothing is withdrawn.
        assert!(matches!(dp.prepare(&a), FastPathOutcome::Suspended));
        assert!(matches!(dp.sync(&a), FastPathOutcome::Synced(_)));
        assert_eq!(dp.prepare(&a), FastPathOutcome::Quiesced(0));
        let b = scale_state(4, 1);
        assert_eq!(dp.prepare(&b), FastPathOutcome::Quiesced(0));
        assert!(matches!(dp.sync(&b), FastPathOutcome::Synced(_)));
        // Removing the last Service withdraws exactly its frontend.
        assert_eq!(dp.prepare(&a), FastPathOutcome::Quiesced(1));
        assert_eq!(dp.status(), &FastPathStatus::Active);
        let sync = dp.map_sync().expect("active");
        assert_eq!(sync.mirror().frontend_backends().len(), 3);
        assert!(matches!(dp.sync(&a), FastPathOutcome::Synced(_)));
        // Every endpoint changes: every frontend is withdrawn.
        assert_eq!(
            dp.prepare(&scale_state(3, 50)),
            FastPathOutcome::Quiesced(3)
        );
        assert!(
            dp.map_sync()
                .expect("active")
                .backend()
                .violations()
                .is_empty()
        );
    }

    #[test]
    fn informer_transforms_strip_unread_fields_and_keep_labels() {
        use super::{
            EndpointSliceResource, ProxyControllerConfig, ServiceResource,
            strip_endpoint_slice_metadata, strip_service_metadata,
        };
        use rk_api_core::{ObjectReference, Service};
        use rk_api_discovery::{Endpoint, EndpointConditions, EndpointSlice};
        use rk_api_meta::{ManagedFieldsEntry, ObjectMeta, OwnerReference};
        use rk_proxy_model::LABEL_SERVICE_NAME;
        use std::collections::BTreeMap;

        assert!(
            ProxyControllerConfig::default()
                .informer_config
                .strip_managed_fields
        );

        let mut svc = ServiceResource(Service {
            metadata: ObjectMeta {
                name: "web".to_owned(),
                namespace: "default".to_owned(),
                uid: "svc-uid".to_owned(),
                resource_version: "7".to_owned(),
                labels: Some(BTreeMap::from([("app".to_owned(), "web".to_owned())])),
                annotations: Some(BTreeMap::from([(
                    "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
                    "{}".to_owned(),
                )])),
                owner_references: vec![OwnerReference {
                    name: "owner".to_owned(),
                    ..OwnerReference::default()
                }],
                finalizers: vec!["example.com/fin".to_owned()],
                managed_fields: vec![ManagedFieldsEntry {
                    manager: "kubectl".to_owned(),
                    ..ManagedFieldsEntry::default()
                }],
                ..ObjectMeta::default()
            },
            ..Service::default()
        });
        strip_service_metadata(&mut svc);
        assert!(svc.metadata.managed_fields.is_empty());
        assert_eq!(svc.metadata.managed_fields.capacity(), 0);
        assert!(svc.metadata.owner_references.is_empty());
        assert_eq!(svc.metadata.owner_references.capacity(), 0);
        assert!(svc.metadata.finalizers.is_empty());
        assert_eq!(svc.metadata.finalizers.capacity(), 0);
        assert!(svc.metadata.annotations.is_none());
        assert_eq!(
            svc.metadata.labels.as_ref().and_then(|m| m.get("app")),
            Some(&"web".to_owned())
        );
        assert_eq!(svc.metadata.name, "web");
        assert_eq!(svc.metadata.namespace, "default");

        let mut eps = EndpointSliceResource(EndpointSlice {
            metadata: ObjectMeta {
                name: "web-abc".to_owned(),
                namespace: "default".to_owned(),
                labels: Some(BTreeMap::from([(
                    LABEL_SERVICE_NAME.to_owned(),
                    "web".to_owned(),
                )])),
                annotations: Some(BTreeMap::from([(
                    "endpoints.kubernetes.io/last-change-trigger-time".to_owned(),
                    "2026-01-01T00:00:00Z".to_owned(),
                )])),
                owner_references: vec![OwnerReference {
                    name: "web".to_owned(),
                    ..OwnerReference::default()
                }],
                finalizers: vec!["example.com/fin".to_owned()],
                managed_fields: vec![ManagedFieldsEntry {
                    manager: "endpointslice-controller".to_owned(),
                    ..ManagedFieldsEntry::default()
                }],
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            endpoints: Some(vec![Endpoint {
                addresses: Some(vec!["10.244.0.9".to_owned()]),
                conditions: EndpointConditions {
                    ready: Some(true),
                    ..EndpointConditions::default()
                },
                target_ref: Some(Box::new(ObjectReference {
                    kind: "Pod".to_owned(),
                    name: "web-0".to_owned(),
                    namespace: "default".to_owned(),
                    ..ObjectReference::default()
                })),
                node_name: Some("node-1".to_owned()),
                ..Endpoint::default()
            }]),
            ..EndpointSlice::default()
        });
        strip_endpoint_slice_metadata(&mut eps);
        assert!(eps.metadata.managed_fields.is_empty());
        assert_eq!(eps.metadata.managed_fields.capacity(), 0);
        assert!(eps.metadata.owner_references.is_empty());
        assert_eq!(eps.metadata.owner_references.capacity(), 0);
        assert!(eps.metadata.finalizers.is_empty());
        assert_eq!(eps.metadata.finalizers.capacity(), 0);
        assert!(eps.metadata.annotations.is_none());
        assert_eq!(
            eps.metadata
                .labels
                .as_ref()
                .and_then(|m| m.get(LABEL_SERVICE_NAME)),
            Some(&"web".to_owned())
        );
        let endpoints = eps.endpoints.as_deref().expect("endpoints preserved");
        assert_eq!(endpoints.len(), 1);
        let first = endpoints.first().expect("first endpoint");
        assert!(first.target_ref.is_none());
        assert_eq!(first.node_name.as_deref(), Some("node-1"));
        assert_eq!(
            first.addresses.as_deref(),
            Some(&["10.244.0.9".to_owned()][..])
        );
    }
}
