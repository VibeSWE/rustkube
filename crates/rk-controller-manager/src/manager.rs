//! Unified controller-manager runner (upstream `cmd/kube-controller-manager`).
//!
//! * One [`SharedInformerFactory`] per manager: every controller shares the
//!   same Pod / ReplicaSet / Deployment / Service / Node / EndpointSlice /
//!   Namespace / ServiceAccount / ConfigMap / Secret caches.
//! * Optional leader election ([`LeaseElector::run_loop`]): controllers are
//!   built once, run only while leading, and write through a
//!   [`ManagerWriteSink`] bound to the current [`LeaseTerm`] (pre-dispatch
//!   write gate, or end-to-end commit-boundary fencing when a
//!   [`FencedWriteClient`] is supplied).
//! * `--dry-run`: every mutation is recorded by a shared [`DryRunWriteSink`]
//!   and nothing reaches the API server (leader election is skipped too).
//! * Per-controller graceful shutdown ([`ManagerHandle::stop_controller`])
//!   and whole-manager drain ([`ManagerHandle::shutdown`]).

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_apps::{Deployment, ReplicaSet};
use rk_api_core::{ConfigMap, Namespace, Node, Pod, Secret, Service, ServiceAccount};
use rk_api_discovery::EndpointSlice;
use rk_client_api::{Identity, RequestContext, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ControllerStats,
    DryRunWriteSink, FencedWriteClient, LeaderElectionConfig, LeaseElector, LeaseTerm,
    LiveWriteSink, Reconciler, RecordedWrite, RuntimeClock,
};
use rk_informer::{
    FactoryHandle, SharedIndexInformer, SharedInformerFactory, ShutdownController, ShutdownSignal,
};
use tokio::task::JoinHandle;

use crate::deployment::DeploymentController;
use crate::endpointslice::{DEFAULT_MAX_ENDPOINTS_PER_SLICE, EndpointSliceController};
use crate::gc::{GarbageCollector, GcState, watch_kind};
use crate::namespace::{DEFAULT_CONTENT_REQUEUE, NamespaceController};
use crate::registry::ResourceRegistry;
use crate::replicaset::ReplicaSetController;
use crate::resource::{ApiKind, Kube};
use crate::rootca::RootCaPublisher;
use crate::serviceaccount::ServiceAccountController;
use crate::sink::{ManagerWriteSink, NoFencing, TermSlot};
use crate::util::ControllerContext;

/// Controllers the manager can run (upstream `--controllers` names).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ControllerName {
    /// `replicaset`.
    ReplicaSet,
    /// `deployment`.
    Deployment,
    /// `endpointslice`.
    EndpointSlice,
    /// `namespace`.
    Namespace,
    /// `serviceaccount`.
    ServiceAccount,
    /// `root-ca-certificate-publisher`.
    RootCaPublisher,
    /// `garbage-collector`.
    GarbageCollector,
}

impl ControllerName {
    /// Every controller, in start order.
    pub const ALL: [Self; 7] = [
        Self::ReplicaSet,
        Self::Deployment,
        Self::EndpointSlice,
        Self::Namespace,
        Self::ServiceAccount,
        Self::RootCaPublisher,
        Self::GarbageCollector,
    ];

    /// Upstream controller name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReplicaSet => "replicaset-controller",
            Self::Deployment => "deployment-controller",
            Self::EndpointSlice => "endpointslice-controller",
            Self::Namespace => "namespace-controller",
            Self::ServiceAccount => "serviceaccount-controller",
            Self::RootCaPublisher => "root-ca-certificate-publisher-controller",
            Self::GarbageCollector => "garbage-collector-controller",
        }
    }

    /// Parses an upstream name, with or without the `-controller` suffix.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.strip_suffix("-controller").unwrap_or(s);
        Self::ALL
            .into_iter()
            .find(|c| c.as_str().strip_suffix("-controller") == Some(s))
    }
}

impl fmt::Display for ControllerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Manager configuration.
#[derive(Clone, Debug)]
pub struct ControllerManagerConfig {
    /// Enabled controllers.
    pub controllers: Vec<ControllerName>,
    /// Workers per controller (`--concurrent-*-syncs`).
    pub workers: usize,
    /// PEM bundle for the root-CA publisher (the controller is skipped when `None`).
    pub root_ca_pem: Option<String>,
    /// Record writes instead of sending them.
    pub dry_run: bool,
    /// Leader election (disabled when `None`).
    pub leader_election: Option<LeaderElectionConfig>,
    /// `--max-endpoints-per-slice`.
    pub max_endpoints_per_slice: usize,
    /// Namespace controller content-remaining requeue delay.
    pub namespace_requeue: Duration,
    /// Wall/monotonic clock injected into every controller.
    pub clock: RuntimeClock,
    /// Request identity for every API call.
    pub request: RequestContext,
    /// Resource registry (namespace deleter + GC).
    pub registry: ResourceRegistry,
}

impl Default for ControllerManagerConfig {
    fn default() -> Self {
        Self {
            controllers: ControllerName::ALL.to_vec(),
            workers: 2,
            root_ca_pem: None,
            dry_run: false,
            leader_election: None,
            max_endpoints_per_slice: DEFAULT_MAX_ENDPOINTS_PER_SLICE,
            namespace_requeue: DEFAULT_CONTENT_REQUEUE,
            clock: RuntimeClock::System,
            request: RequestContext::new(Identity::kube_controller_manager()),
            registry: ResourceRegistry::builtin(),
        }
    }
}

#[cold]
#[inline(never)]
fn bad_flag(msg: String) -> ControllerError {
    ControllerError::invalid_config(msg)
}

fn parse_num(flag: &str, v: &str) -> Result<usize, ControllerError> {
    v.parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| bad_flag(format!("{flag}: expected a positive integer, got {v:?}")))
}

fn parse_bool(flag: &str, v: Option<&str>) -> Result<bool, ControllerError> {
    match v {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(bad_flag(format!(
            "{flag}: expected true|false, got {other:?}"
        ))),
    }
}

/// Upstream `--controllers` semantics: `*` enables the defaults, `name`
/// enables, `-name` disables.
fn parse_controllers(v: &str) -> Result<Vec<ControllerName>, ControllerError> {
    let mut enabled: Vec<ControllerName> = Vec::new();
    let mut disabled: Vec<ControllerName> = Vec::new();
    let mut star = false;
    for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if item == "*" {
            star = true;
            continue;
        }
        let (neg, name) = item.strip_prefix('-').map_or((false, item), |n| (true, n));
        let c = ControllerName::parse(name)
            .ok_or_else(|| bad_flag(format!("--controllers: unknown controller {name:?}")))?;
        if neg {
            disabled.push(c);
        } else {
            enabled.push(c);
        }
    }
    Ok(ControllerName::ALL
        .into_iter()
        .filter(|c| (star || enabled.contains(c)) && !disabled.contains(c))
        .collect())
}

impl ControllerManagerConfig {
    /// Parses upstream-style flags: `--dry-run[=bool]`, `--controllers=*,-gc`,
    /// `--concurrent-syncs=N`, `--max-endpoints-per-slice=N`,
    /// `--leader-elect[=bool]`, `--leader-elect-resource-name=`,
    /// `--leader-elect-resource-namespace=`, `--leader-elect-identity=`,
    /// `--root-ca-pem=` (inline PEM).
    pub fn parse_args<I, A>(args: I) -> Result<Self, ControllerError>
    where
        I: IntoIterator<Item = A>,
        A: AsRef<str>,
    {
        let args: Vec<String> = args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        Self::parse_arg_list(&args)
    }

    fn parse_arg_list(args: &[String]) -> Result<Self, ControllerError> {
        let mut cfg = Self::default();
        let mut le = false;
        let (mut le_ns, mut le_name, mut le_id) = (
            "kube-system".to_owned(),
            "kube-controller-manager".to_owned(),
            "kube-controller-manager".to_owned(),
        );
        for arg in args {
            let arg = arg.as_str();
            let (flag, value) = arg
                .split_once('=')
                .map_or((arg, None), |(f, v)| (f, Some(v)));
            let need = |v: Option<&str>| {
                v.map(str::to_owned)
                    .ok_or_else(|| bad_flag(format!("{flag} requires a value")))
            };
            match flag {
                "--dry-run" => cfg.dry_run = parse_bool(flag, value)?,
                "--controllers" => cfg.controllers = parse_controllers(&need(value)?)?,
                "--concurrent-syncs" => cfg.workers = parse_num(flag, &need(value)?)?,
                "--max-endpoints-per-slice" => {
                    cfg.max_endpoints_per_slice = parse_num(flag, &need(value)?)?;
                }
                "--leader-elect" => le = parse_bool(flag, value)?,
                "--leader-elect-resource-name" => le_name = need(value)?,
                "--leader-elect-resource-namespace" => le_ns = need(value)?,
                "--leader-elect-identity" => le_id = need(value)?,
                "--root-ca-pem" => cfg.root_ca_pem = Some(need(value)?),
                other => return Err(bad_flag(format!("unknown flag {other:?}"))),
            }
        }
        if le {
            let c = LeaderElectionConfig::new(le_ns, le_name, le_id);
            c.validate()?;
            cfg.leader_election = Some(c);
        }
        Ok(cfg)
    }

    /// `true` if `name` is enabled (the root-CA publisher additionally needs a bundle).
    #[must_use]
    pub fn is_enabled(&self, name: ControllerName) -> bool {
        self.controllers.contains(&name)
            && (name != ControllerName::RootCaPublisher || self.root_ca_pem.is_some())
    }
}

type RunFuture = Pin<Box<dyn Future<Output = Result<ControllerStats, ControllerError>> + Send>>;

/// Object-safe view over a typed [`Controller`] (one per controller, not per item).
trait Runnable: Send + Sync {
    fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> RunFuture;
    fn run_with_lease(self: Arc<Self>, term: LeaseTerm) -> RunFuture;
    fn stop(&self);
    fn stats(&self) -> ControllerStats;
}

impl<K, R> Runnable for Controller<K, R>
where
    K: Eq + core::hash::Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> RunFuture {
        Box::pin(async move { Controller::run(&self, shutdown).await })
    }

    fn run_with_lease(self: Arc<Self>, term: LeaseTerm) -> RunFuture {
        Box::pin(async move { Controller::run_with_lease(&self, term).await })
    }

    fn stop(&self) {
        self.queue().shut_down();
    }

    fn stats(&self) -> ControllerStats {
        Controller::stats(self)
    }
}

struct Entry {
    name: ControllerName,
    ctrl: Arc<dyn Runnable>,
    stop: ShutdownController,
    stopped: Arc<AtomicBool>,
}

/// Results of a finished controller run.
pub type RunResults = Vec<(ControllerName, Result<ControllerStats, ControllerError>)>;

/// Outcome of [`ManagerHandle::shutdown`].
#[derive(Debug, Default)]
pub struct ShutdownReport {
    /// Per-controller results (one per run / leadership term).
    pub controllers: RunResults,
    /// Leader-election loop result (`None` without leader election).
    pub elector: Option<Result<(), ControllerError>>,
    /// Reflector errors reported while stopping the shared informers.
    pub informer_errors: Vec<ControllerError>,
}

impl ShutdownReport {
    /// `true` when every controller, the elector, and every informer exited cleanly.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.controllers.iter().all(|(_, r)| r.is_ok())
            && self.elector.as_ref().is_none_or(Result::is_ok)
            && self.informer_errors.is_empty()
    }
}

type LeaderTask = (
    JoinHandle<Result<(), ControllerError>>,
    Arc<Mutex<RunResults>>,
);

/// The controller manager builder.
pub struct ControllerManager<C, F = NoFencing> {
    client: C,
    fencing: Option<F>,
    config: ControllerManagerConfig,
}

impl<C, F> fmt::Debug for ControllerManager<C, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerManager")
            .field("config", &self.config)
            .field("fenced", &self.fencing.is_some())
            .finish_non_exhaustive()
    }
}

impl<C: RkClient + Clone + 'static> ControllerManager<C, NoFencing> {
    /// Creates a manager over `client`.
    #[must_use]
    pub const fn new(client: C, config: ControllerManagerConfig) -> Self {
        Self {
            client,
            fencing: None,
            config,
        }
    }
}

fn controller_config(name: ControllerName, workers: usize) -> ControllerConfig {
    ControllerConfig::new(name.as_str()).with_max_concurrent_reconciles(workers)
}

struct Informers {
    pods: SharedIndexInformer<Kube<Pod>>,
    rss: SharedIndexInformer<Kube<ReplicaSet>>,
    deps: SharedIndexInformer<Kube<Deployment>>,
    svcs: SharedIndexInformer<Kube<Service>>,
    nodes: SharedIndexInformer<Kube<Node>>,
    slices: SharedIndexInformer<Kube<EndpointSlice>>,
    nss: SharedIndexInformer<Kube<Namespace>>,
    sas: SharedIndexInformer<Kube<ServiceAccount>>,
    cms: SharedIndexInformer<Kube<ConfigMap>>,
    secrets: SharedIndexInformer<Kube<Secret>>,
}

impl Informers {
    fn new<C: RkClient + Clone + 'static>(
        f: &SharedInformerFactory<C>,
    ) -> Result<Self, ControllerError> {
        Ok(Self {
            pods: f.informer()?,
            rss: f.informer()?,
            deps: f.informer()?,
            svcs: f.informer()?,
            nodes: f.informer()?,
            slices: f.informer()?,
            nss: f.informer()?,
            sas: f.informer()?,
            cms: f.informer()?,
            secrets: f.informer()?,
        })
    }
}

fn entry<K, R>(name: ControllerName, ctrl: Controller<K, R>) -> Entry
where
    K: Eq + core::hash::Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    Entry {
        name,
        ctrl: Arc::new(ctrl),
        stop: ShutdownController::new(),
        stopped: Arc::new(AtomicBool::new(false)),
    }
}

fn gc_watch<T, C, S>(
    ctrl: &Controller<crate::gc::GcKey, GarbageCollector<C, S>>,
    inf: &SharedIndexInformer<Kube<T>>,
) where
    T: ApiKind,
    C: RkClient + Clone + 'static,
    S: rk_controller_runtime::WriteSink + Clone + 'static,
{
    watch_kind(ctrl, inf);
}

impl<C, F> ControllerManager<C, F>
where
    C: RkClient + Clone + 'static,
    F: FencedWriteClient + Clone + 'static,
{
    /// Supplies a commit-boundary [`FencedWriteClient`] used while leading.
    #[must_use]
    pub fn with_fencing<F2: FencedWriteClient + Clone + 'static>(
        self,
        fencing: F2,
    ) -> ControllerManager<C, F2> {
        ControllerManager {
            client: self.client,
            fencing: Some(fencing),
            config: self.config,
        }
    }

    fn build_sink(&self, slot: &TermSlot, dry_run: &DryRunWriteSink) -> ManagerWriteSink<C, F> {
        if self.config.dry_run {
            return ManagerWriteSink::DryRun(dry_run.clone());
        }
        match (&self.config.leader_election, &self.fencing) {
            (None, _) => ManagerWriteSink::Live(LiveWriteSink::new(self.client.clone())),
            (Some(_), Some(f)) => ManagerWriteSink::Fenced {
                client: f.clone(),
                slot: slot.clone(),
            },
            (Some(_), None) => ManagerWriteSink::Leased {
                client: self.client.clone(),
                slot: slot.clone(),
            },
        }
    }

    fn build_controllers(
        &self,
        inf: &Informers,
        sink: &ManagerWriteSink<C, F>,
        gc_state: &mut Option<GcState>,
    ) -> Result<Vec<Entry>, ControllerError> {
        let cfg = &self.config;
        let ctx = ControllerContext::new(
            self.client.clone(),
            sink.clone(),
            cfg.request.clone(),
            cfg.clock.clone(),
        );
        let w = cfg.workers;
        let mut out = Vec::new();
        for name in ControllerName::ALL
            .into_iter()
            .filter(|n| cfg.is_enabled(*n))
        {
            let config = controller_config(name, w);
            let e = match name {
                ControllerName::ReplicaSet => {
                    let r = ReplicaSetController::new(
                        ctx.clone(),
                        &inf.rss,
                        &inf.pods,
                        ControllerExpectations::new(),
                    );
                    entry(name, r.into_controller(config, &inf.rss, &inf.pods)?)
                }
                ControllerName::Deployment => {
                    let r = DeploymentController::new(ctx.clone(), &inf.deps, &inf.rss, &inf.pods);
                    entry(
                        name,
                        r.into_controller(config, &inf.deps, &inf.rss, &inf.pods)?,
                    )
                }
                ControllerName::EndpointSlice => {
                    let r = EndpointSliceController::new(
                        ctx.clone(),
                        &inf.svcs,
                        &inf.pods,
                        &inf.nodes,
                        &inf.slices,
                        cfg.max_endpoints_per_slice,
                    );
                    entry(
                        name,
                        r.into_controller(config, &inf.svcs, &inf.pods, &inf.nodes, &inf.slices)?,
                    )
                }
                ControllerName::Namespace => {
                    let r = NamespaceController::new(ctx.clone(), &inf.nss, cfg.registry.clone())
                        .with_requeue(cfg.namespace_requeue);
                    entry(name, r.into_controller(config, &inf.nss)?)
                }
                ControllerName::ServiceAccount => {
                    let r = ServiceAccountController::new(ctx.clone(), &inf.nss, &inf.sas);
                    entry(name, r.into_controller(config, &inf.nss, &inf.sas)?)
                }
                ControllerName::RootCaPublisher => {
                    let pem = cfg.root_ca_pem.clone().unwrap_or_default();
                    let r = RootCaPublisher::new(ctx.clone(), &inf.nss, &inf.cms, pem);
                    entry(name, r.into_controller(config, &inf.nss, &inf.cms)?)
                }
                ControllerName::GarbageCollector => {
                    let gc = GarbageCollector::new(ctx.clone(), cfg.registry.clone());
                    *gc_state = Some(gc.state());
                    let ctrl = gc.into_controller(config)?;
                    gc_watch(&ctrl, &inf.pods);
                    gc_watch(&ctrl, &inf.rss);
                    gc_watch(&ctrl, &inf.deps);
                    gc_watch(&ctrl, &inf.svcs);
                    gc_watch(&ctrl, &inf.slices);
                    gc_watch(&ctrl, &inf.cms);
                    gc_watch(&ctrl, &inf.secrets);
                    gc_watch(&ctrl, &inf.sas);
                    entry(name, ctrl)
                }
            };
            out.push(e);
        }
        Ok(out)
    }

    /// Builds every enabled controller, starts the shared informers, and
    /// launches the controllers (directly, or under leader election).
    ///
    /// Must be called within a Tokio runtime.
    pub fn start(self) -> Result<ManagerHandle, ControllerError> {
        let factory = SharedInformerFactory::new(self.client.clone());
        let inf = Informers::new(&factory)?;
        let slot = TermSlot::default();
        let dry_run = DryRunWriteSink::new();
        let sink = self.build_sink(&slot, &dry_run);
        let mut gc_state = None;
        let entries = self.build_controllers(&inf, &sink, &mut gc_state)?;
        let informers = factory.start()?;
        let global = ShutdownController::new();
        let entries: Arc<[Entry]> = Arc::from(entries);
        let elector = match (&self.config.leader_election, self.config.dry_run) {
            (Some(le), false) => Some(Arc::new(LeaseElector::new(
                self.client.clone(),
                le.clone().with_clock(self.config.clock.clone()),
            )?)),
            _ => None,
        };
        let mut tasks: BTreeMap<
            ControllerName,
            JoinHandle<Result<ControllerStats, ControllerError>>,
        > = BTreeMap::new();
        let leader_task = if let Some(elector) = elector.clone() {
            let entries = Arc::clone(&entries);
            let slot = slot.clone();
            let shutdown = global.signal();
            let results: Arc<Mutex<RunResults>> = Arc::default();
            let out = Arc::clone(&results);
            let task = tokio::spawn(async move {
                let res = elector
                    .run_loop(shutdown, move |term| {
                        let entries = Arc::clone(&entries);
                        let slot = slot.clone();
                        let out = Arc::clone(&out);
                        async move {
                            slot.set(Some(term.clone()));
                            let r = Box::pin(lead_term(&entries, term)).await;
                            slot.set(None);
                            out.lock().unwrap_or_else(PoisonError::into_inner).extend(r);
                        }
                    })
                    .await;
                let _released = elector.release().await;
                res
            });
            Some((task, results))
        } else {
            for e in entries.iter() {
                let ctrl = Arc::clone(&e.ctrl);
                let signal = e.stop.signal();
                // PERF-ALLOW(spawn-in-loop): one long-lived task per enabled controller (<= ControllerName::ALL.len()), each individually stoppable
                tasks.insert(e.name, tokio::spawn(ctrl.run(signal)));
            }
            None
        };
        Ok(ManagerHandle {
            entries,
            tasks,
            leader_task,
            global,
            informers: Some(informers),
            _factory: Box::new(factory),
            dry_run: self.config.dry_run.then_some(dry_run),
            gc_state,
            slot,
            elector: elector.map(|e| e as Arc<dyn LeaderView>),
            registry: self.config.registry.clone(),
        })
    }
}

/// Runs every not-stopped controller for one leadership term.
async fn lead_term(entries: &[Entry], term: LeaseTerm) -> RunResults {
    let mut set = tokio::task::JoinSet::new();
    let mut ids = Vec::new();
    for e in entries
        .iter()
        .filter(|e| !e.stopped.load(Ordering::Acquire))
    {
        let ctrl = Arc::clone(&e.ctrl);
        let mut stop = e.stop.signal();
        let t = term.clone();
        let name = e.name;
        let handle = set.spawn(async move {
            let stopper = Arc::clone(&ctrl);
            let mut fut = ctrl.run_with_lease(t);
            let res = tokio::select! {
                r = &mut fut => r,
                () = stop.cancelled() => {
                    stopper.stop();
                    fut.await
                }
            };
            (name, res)
        });
        ids.push((handle.id(), name));
    }
    let mut out = Vec::with_capacity(set.len());
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(r) => out.push(r),
            Err(e) => {
                if let Some((_, name)) = ids.iter().find(|(id, _)| *id == e.id()) {
                    out.push((
                        *name,
                        Err(ControllerError::cancelled(format!(
                            "controller task failed: {e}"
                        ))),
                    ));
                }
            }
        }
    }
    out.sort_by_key(|(n, _)| *n);
    out
}

fn join_result(
    r: Result<Result<ControllerStats, ControllerError>, tokio::task::JoinError>,
) -> Result<ControllerStats, ControllerError> {
    r.unwrap_or_else(|e| {
        Err(ControllerError::cancelled(format!(
            "controller task failed: {e}"
        )))
    })
}

/// Read-only leader-election view (type-erased over the client).
trait LeaderView: Send + Sync {
    fn observed_leader(&self) -> Option<String>;
    fn is_leading(&self) -> bool;
}

impl<C: RkClient> LeaderView for LeaseElector<C> {
    fn observed_leader(&self) -> Option<String> {
        LeaseElector::observed_leader(self)
    }

    fn is_leading(&self) -> bool {
        self.current_term().is_some_and(|t| t.is_valid())
    }
}

/// Handle to a running manager.
pub struct ManagerHandle {
    entries: Arc<[Entry]>,
    tasks: BTreeMap<ControllerName, JoinHandle<Result<ControllerStats, ControllerError>>>,
    leader_task: Option<LeaderTask>,
    global: ShutdownController,
    informers: Option<FactoryHandle>,
    /// Keeps the shared informer factory alive (dropping it cancels its informers).
    _factory: Box<dyn core::any::Any + Send + Sync>,
    dry_run: Option<DryRunWriteSink>,
    gc_state: Option<GcState>,
    slot: TermSlot,
    elector: Option<Arc<dyn LeaderView>>,
    registry: ResourceRegistry,
}

impl fmt::Debug for ManagerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagerHandle")
            .field("controllers", &self.controllers())
            .field("dry_run", &self.dry_run.is_some())
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

impl ManagerHandle {
    /// Running (enabled) controllers.
    #[must_use]
    pub fn controllers(&self) -> Vec<ControllerName> {
        self.entries.iter().map(|e| e.name).collect()
    }

    /// Live counters for `name`.
    #[must_use]
    pub fn stats(&self, name: ControllerName) -> Option<ControllerStats> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.ctrl.stats())
    }

    /// Writes recorded in `--dry-run` mode.
    #[must_use]
    pub fn dry_run_writes(&self) -> Option<Vec<RecordedWrite>> {
        self.dry_run.as_ref().map(DryRunWriteSink::recorded_writes)
    }

    /// Garbage-collector graph + counters (when enabled).
    #[must_use]
    pub fn gc_state(&self) -> Option<&GcState> {
        self.gc_state.as_ref()
    }

    /// Shared resource registry.
    #[must_use]
    pub const fn registry(&self) -> &ResourceRegistry {
        &self.registry
    }

    /// `true` while this manager holds a valid leadership term (always `true`
    /// without leader election).
    #[must_use]
    pub fn is_leading(&self) -> bool {
        self.elector.as_ref().is_none_or(|e| e.is_leading())
    }

    /// Leader identity last observed on the Lease.
    #[must_use]
    pub fn observed_leader(&self) -> Option<String> {
        self.elector.as_ref().and_then(|e| e.observed_leader())
    }

    /// Waits until every shared informer has synced.
    pub async fn wait_for_cache_sync(&self) -> Result<(), ControllerError> {
        match &self.informers {
            Some(h) => h.wait_for_cache_sync().await.map_err(ControllerError::from),
            None => Ok(()),
        }
    }

    /// Gracefully stops one controller (drains in-flight work) and returns
    /// its result when it was running outside leader election.
    pub async fn stop_controller(
        &mut self,
        name: ControllerName,
    ) -> Option<Result<ControllerStats, ControllerError>> {
        let e = self.entries.iter().find(|e| e.name == name)?;
        e.stopped.store(true, Ordering::Release);
        e.stop.shutdown();
        let task = self.tasks.remove(&name)?;
        Some(join_result(task.await))
    }

    /// Stops every controller, the elector (releasing the lease), and the
    /// shared informers.
    pub async fn shutdown(mut self) -> ShutdownReport {
        self.global.shutdown();
        for e in self.entries.iter() {
            e.stopped.store(true, Ordering::Release);
            e.stop.shutdown();
        }
        let mut report = ShutdownReport::default();
        for (name, task) in core::mem::take(&mut self.tasks) {
            report.controllers.push((name, join_result(task.await)));
        }
        if let Some((task, results)) = self.leader_task.take() {
            report.elector = Some(
                task.await
                    .unwrap_or_else(|e| Err(ControllerError::cancelled(e.to_string()))),
            );
            report.controllers.extend(core::mem::take(
                &mut *results.lock().unwrap_or_else(PoisonError::into_inner),
            ));
        }
        if let Some(h) = self.informers.take() {
            report.informer_errors = h
                .shutdown_and_join()
                .await
                .into_iter()
                .filter_map(Result::err)
                .map(ControllerError::from)
                .collect();
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags() {
        let cfg = ControllerManagerConfig::parse_args([
            "--dry-run",
            "--controllers=*,-garbage-collector",
            "--concurrent-syncs=4",
            "--max-endpoints-per-slice=50",
            "--leader-elect=true",
            "--leader-elect-identity=me",
        ]);
        let cfg = cfg.unwrap_or_else(|e| panic!("{e}"));
        assert!(cfg.dry_run);
        assert_eq!(cfg.workers, 4);
        assert_eq!(cfg.max_endpoints_per_slice, 50);
        assert!(!cfg.controllers.contains(&ControllerName::GarbageCollector));
        assert!(cfg.controllers.contains(&ControllerName::Deployment));
        assert!(
            cfg.leader_election
                .as_ref()
                .is_some_and(|l| l.holder_identity == "me")
        );
        assert!(!cfg.is_enabled(ControllerName::RootCaPublisher));
        assert!(ControllerManagerConfig::parse_args(["--bogus"]).is_err());
        assert!(ControllerManagerConfig::parse_args(["--controllers=nope"]).is_err());
        let only =
            ControllerManagerConfig::parse_args(["--controllers=deployment,replicaset-controller"]);
        assert_eq!(
            only.map(|c| c.controllers).ok(),
            Some(vec![ControllerName::ReplicaSet, ControllerName::Deployment])
        );
    }

    #[test]
    fn names_round_trip() {
        for c in ControllerName::ALL {
            assert_eq!(ControllerName::parse(c.as_str()), Some(c));
        }
    }
}
