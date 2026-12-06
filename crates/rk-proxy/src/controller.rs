//! Informer-driven service proxy controller watching `v1/Service` and
//! `discovery.k8s.io/v1/EndpointSlice` via [`SharedInformerFactory`].

use core::any::Any;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_client_api::{Identity, RequestContext, RkClient, USER_AGENT_KUBE_PROXY};
use rk_informer::{
    EventSubscription, InformerConfig, Lister, OverflowPolicy, SharedInformerFactory,
    ShutdownController, ShutdownSignal, SubscriptionConfig,
};
use rk_metrics::ProxyMetrics;
use rk_proxy_model::{ProxyConfig, ProxyDiff, ProxyState, diff};
use rk_proxy_nft::{
    ApplyReport, ConntrackCleaner, NetlinkNftBackend, NftBackend, NftError, ProxyNftApplier,
    RUSTKUBE_TABLE,
};
use tokio::sync::watch;

use crate::error::{ProxyError, ProxyErrorKind};
use crate::healthcheck::HealthCheckServerManager;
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
}

impl Default for ProxyControllerConfig {
    fn default() -> Self {
        let informer_config = InformerConfig {
            request_context: RequestContext::new(Identity::kube_proxy())
                .with_user_agent(USER_AGENT_KUBE_PROXY),
            ..InformerConfig::default()
        };
        Self {
            proxy: ProxyConfig::default(),
            table_name: RUSTKUBE_TABLE.to_owned(),
            min_sync_period: DEFAULT_MIN_SYNC_PERIOD,
            max_sync_delay: DEFAULT_MAX_SYNC_DELAY,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            retry_max_delay: DEFAULT_RETRY_MAX_DELAY,
            health_check_bind_addr: Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            subscription_capacity: DEFAULT_SUBSCRIPTION_CAPACITY,
            informer_config,
        }
    }
}

impl ProxyControllerConfig {
    /// Creates a configuration targeting `node_name`.
    #[must_use]
    pub fn for_node(node_name: impl Into<String>) -> Self {
        Self {
            proxy: ProxyConfig::for_node(node_name),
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

    /// Disables the `healthCheckNodePort` HTTP server manager (`health_check_bind_addr = None`).
    #[must_use]
    pub const fn without_health_check_server(mut self) -> Self {
        self.health_check_bind_addr = None;
        self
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
        Self::with_metrics(config, backend, metrics)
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
            stats,
            synced_tx,
            synced_rx,
            shutdown,
        } = self;
        Ok(Self {
            config,
            applier: applier.with_owner_marker(marker)?,
            stats,
            synced_tx,
            synced_rx,
            shutdown,
        })
    }
}

impl<B> ProxyController<B> {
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

impl<B: NftBackend + 'static> DynApplier for ProxyNftApplier<B> {
    fn sync_full(&mut self, state: &ProxyState) -> Result<ApplyReport, NftError> {
        ProxyNftApplier::sync_full(self, state)
    }

    fn apply_diff(
        &mut self,
        delta: &ProxyDiff,
        target: &ProxyState,
    ) -> Result<ApplyReport, NftError> {
        ProxyNftApplier::apply_diff(self, delta, target)
    }

    fn needs_full_resync(&self) -> bool {
        ProxyNftApplier::needs_full_resync(self)
    }

    fn has_pending_cleanup(&self) -> bool {
        ProxyNftApplier::has_pending_cleanup(self)
    }

    fn has_pending_udp_evictions(&self) -> bool {
        ProxyNftApplier::has_pending_udp_evictions(self)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
}

struct SyncLoopContext {
    config: ProxyControllerConfig,
    stats: Arc<ProxyStatsInner>,
    applier: Option<Box<dyn DynApplier>>,
    health_mgr: Option<HealthCheckServerManager>,
    svc_lister: Lister<ServiceResource>,
    eps_lister: Lister<EndpointSliceResource>,
    svc_sub: EventSubscription<ServiceResource>,
    eps_sub: EventSubscription<EndpointSliceResource>,
    current: Box<ProxyState>,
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
    svc_sub: EventSubscription<ServiceResource>,
    eps_sub: EventSubscription<EndpointSliceResource>,
    factory_handle: rk_informer::FactoryHandle,
}

fn wire<C: RkClient + Clone + 'static>(
    config: &ProxyControllerConfig,
    factory: &SharedInformerFactory<C>,
) -> Result<Wiring, ProxyError> {
    let svc_informer = factory.informer_with::<ServiceResource>(config.informer_config.clone())?;
    let eps_informer =
        factory.informer_with::<EndpointSliceResource>(config.informer_config.clone())?;
    let sub_cfg = SubscriptionConfig::new(config.subscription_capacity)
        .with_overflow_policy(OverflowPolicy::DropAndFlagResync)
        .with_initial_snapshot(false);
    let svc_sub = svc_informer.subscribe(sub_cfg)?;
    let eps_sub = eps_informer.subscribe(sub_cfg)?;
    let factory_handle = factory.start()?;
    Ok(Wiring {
        svc_lister: svc_informer.lister(),
        eps_lister: eps_informer.lister(),
        svc_sub,
        eps_sub,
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
            applier: Box::new(self.applier),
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
    match applier.into_any().downcast::<ProxyNftApplier<B>>() {
        Ok(b) => Ok(*b),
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
    config: &ProxyControllerConfig,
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
    } = subs;
    let mut applier = applier;
    let mut init_attempt: u32 = 0;
    loop {
        // Drain pre-snapshot notifications BEFORE reading listers so any event arriving
        // during snapshot compilation or the blocking initial commit stays visible!
        let _ = drain_pending(svc_sub, eps_sub);
        let _ = svc_sub.clear_resync_flag();
        let _ = eps_sub.clear_resync_flag();

        let state = Box::new(compile_from_listers(&config.proxy, svc_lister, eps_lister));
        let start = Instant::now();
        let (returned_applier, sync_out) =
            match run_blocking_sync_full(applier, (*state).clone()).await {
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
        mut svc_sub,
        mut eps_sub,
        factory_handle,
    } = wiring;
    let ControllerLaunch {
        config,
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
        &config,
        &stats,
        Subs {
            svc_lister: &svc_lister,
            eps_lister: &eps_lister,
            svc_sub: &mut svc_sub,
            eps_sub: &mut eps_sub,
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

    stats.record_apply(report, init_elapsed, initial_state.service_count());
    stats.mark_synced();
    synced_tx.send_replace(true);

    // Preserve any event that arrived while initial snapshot + commit was in flight!
    let arrived_during_init = drain_pending(&mut svc_sub, &mut eps_sub)
        || svc_sub.clear_resync_flag()
        || eps_sub.clear_resync_flag();

    let mut loop_ctx = SyncLoopContext {
        config,
        stats,
        applier: Some(applier),
        health_mgr,
        svc_lister,
        eps_lister,
        svc_sub,
        eps_sub,
        current: initial_state,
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
            if ev.is_none() {
                return LoopStep::Exit(flush_on_shutdown(ctx, false).await);
            }
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
        ev = ctx.eps_sub.recv() => {
            if ev.is_none() {
                return LoopStep::Exit(flush_on_shutdown(ctx, false).await);
            }
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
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
            let _ = drain_pending(&mut ctx.svc_sub, &mut ctx.eps_sub);
            let _ = ctx.svc_sub.clear_resync_flag();
            let _ = ctx.eps_sub.clear_resync_flag();
            let ok = reconcile_once(ctx).await.is_ok();
            let applier_still_needs_work = ctx.applier.as_deref().is_some_and(|a| {
                a.needs_full_resync() || a.has_pending_cleanup() || a.has_pending_udp_evictions()
            });
            let arrived_during_apply = ok
                && (drain_pending(&mut ctx.svc_sub, &mut ctx.eps_sub)
                    || ctx.svc_sub.clear_resync_flag()
                    || ctx.eps_sub.clear_resync_flag()
                    || applier_still_needs_work);
            state.record_reconcile_outcome(&ctx.config, ok, arrived_during_apply);
            LoopStep::Continue
        }
        ev = ctx.svc_sub.recv() => {
            if ev.is_none() {
                return LoopStep::Exit(flush_on_shutdown(ctx, true).await);
            }
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
        ev = ctx.eps_sub.recv() => {
            if ev.is_none() {
                return LoopStep::Exit(flush_on_shutdown(ctx, true).await);
            }
            state.mark_dirty(&ctx.config);
            LoopStep::Continue
        }
    }
}

async fn flush_on_shutdown(ctx: &mut SyncLoopContext, was_dirty: bool) -> Result<(), ProxyError> {
    let pending = drain_pending(&mut ctx.svc_sub, &mut ctx.eps_sub)
        || ctx.svc_sub.clear_resync_flag()
        || ctx.eps_sub.clear_resync_flag();
    let applier_needs_work = ctx.applier.as_deref().is_some_and(|a| {
        a.needs_full_resync() || a.has_pending_cleanup() || a.has_pending_udp_evictions()
    });
    let health_needs_retry = ctx
        .health_mgr
        .as_ref()
        .is_some_and(HealthCheckServerManager::needs_retry);
    if was_dirty || pending || applier_needs_work || health_needs_retry {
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
    let svcs: Vec<rk_api_core::Service> = svc_lister
        .list_all()
        .into_iter()
        .map(|arc| arc.0.clone())
        .collect();
    let slices: Vec<rk_api_discovery::EndpointSlice> = eps_lister
        .list_all()
        .into_iter()
        .map(|arc| arc.0.clone())
        .collect();
    ProxyState::from_snapshots(proxy_cfg, &svcs, &slices)
}

async fn reconcile_once(ctx: &mut SyncLoopContext) -> Result<(), ProxyError> {
    let start = Instant::now();
    let target = compile_from_listers(&ctx.config.proxy, &ctx.svc_lister, &ctx.eps_lister);
    let delta = diff(&ctx.current, &target);
    let applier_needs_work = ctx.applier.as_deref().is_some_and(|a| {
        a.needs_full_resync() || a.has_pending_cleanup() || a.has_pending_udp_evictions()
    });
    let health_needs_retry = ctx
        .health_mgr
        .as_ref()
        .is_some_and(HealthCheckServerManager::needs_retry);

    if delta.is_empty() && !applier_needs_work {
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

    let Some(applier) = ctx.applier.take() else {
        ctx.stats.record_error();
        return Err(ProxyError::new(
            ProxyErrorKind::Dataplane,
            "applier missing during reconcile",
        ));
    };
    let target_clone = target.clone();
    match run_blocking_apply_diff(applier, delta, target_clone).await {
        Ok((returned_applier, Ok(report))) => {
            ctx.applier = Some(returned_applier);
            ctx.stats
                .record_apply(report, start.elapsed(), target.service_count());
            *ctx.current = target;
            if let Some(mgr) = ctx.health_mgr.as_mut() {
                if let Err(err) = mgr.sync_from_state(&ctx.current).await {
                    ctx.stats.record_error();
                    return Err(err);
                }
            }
            Ok(())
        }
        Ok((returned_applier, Err(err))) => {
            ctx.applier = Some(returned_applier);
            if let Some(report) = err.committed_report() {
                // P1.3/P1.5/P1.8: nftables commit SUCCEEDED and ONLY post-commit cleanup
                // (conntrack eviction / NodePort address discovery) failed! Advance our
                // committed baseline (`ctx.current`) immediately so subsequent reconciles
                // NEVER diff against a stale pre-commit model, while still returning `Err`
                // so `dirty = true` + exponential retry backoff drains pending evictions!
                ctx.stats
                    .record_apply(report, start.elapsed(), target.service_count());
                *ctx.current = target;
                if let Some(mgr) = ctx.health_mgr.as_mut() {
                    let _ = mgr.sync_from_state(&ctx.current).await.ok();
                }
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

async fn run_blocking_sync_full(
    mut applier: Box<dyn DynApplier>,
    state: ProxyState,
) -> Result<(Box<dyn DynApplier>, Result<ApplyReport, NftError>), ProxyError> {
    tokio::task::spawn_blocking(move || {
        let res = applier.sync_full(&state);
        (applier, res)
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
    target: ProxyState,
) -> Result<(Box<dyn DynApplier>, Result<ApplyReport, NftError>), ProxyError> {
    tokio::task::spawn_blocking(move || {
        let res = applier.apply_diff(&delta, &target);
        (applier, res)
    })
    .await
    .map_err(|err| {
        ProxyError::new(
            ProxyErrorKind::Dataplane,
            format!("blocking apply_diff task failed: {err}"),
        )
    })
}

fn drain_pending(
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
    drained
}
