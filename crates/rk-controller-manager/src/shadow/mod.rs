//! # Read-only controller shadow mode (`--shadow-read-only`)
//!
//! Runs the real [`DeploymentController`], [`ReplicaSetController`] and
//! [`EndpointSliceController`] against a live cluster whose
//! `kube-controller-manager` (e.g. K3s) owns the writes, and reports, per
//! controller, where RustKube would have written something different.
//!
//! **Zero-write invariant (two independent layers):**
//! 1. Every controller writes through its OWN JSON [`DryRunWriteSink`]:
//!    intended writes are recorded in memory, never dispatched, and are
//!    attributed to the controller that emitted them.
//! 2. Every API call — informer LIST/WATCH, controller live re-checks, the
//!    observed-state snapshots — goes through a strict
//!    [`gate::ReadOnlyClient`], which refuses every `POST` / `PUT` /
//!    `PATCH` / `DELETE` (and impersonation) BEFORE the transport is
//!    touched, so even an over-privileged token can not be used to write.
//!    A refused request is counted ([`gate::GateSummary`]) and turns the
//!    verdict into [`Verdict::Incomplete`] (an intent escaped the recorder).
//!
//! The identity itself is meant to be read-only as well
//! ([`rbac::SHADOW_RBAC_RULES`], `get`/`list`/`watch` on the six watched
//! kinds plus `namespaces`), which [`rbac::preflight_read_only`] verifies
//! against the server.
//!
//! **Evaluation model ([`run_shadow`]):**
//! 1. *Settle* (`settle`, optional): informers + controllers run on fresh
//!    caches; their writes are discarded as warm-up, giving in-flight
//!    rollouts time to finish.
//! 2. Snapshot `before` (fresh LISTs).
//! 3. *Measure* (`measure`): a FRESH set of informers + controllers (new
//!    expectations, full initial reconcile of every object) runs against
//!    the settled cluster; every write it records is a candidate
//!    divergence: RustKube disagrees with what the cluster holds.
//! 4. Snapshot `after`, then [`diff::diff_intents`]: an intent that the
//!    cluster meanwhile matches (same normalized object, same net Pod
//!    delta per ReplicaSet, same endpoint multiset per Service) converged;
//!    everything else is a [`diff::Divergence`] with field-level diffs.
//!
//! A reconcile that returned an error (in either phase) may never have
//! recorded the write it meant to make, so any `reconcile_errors` turns the
//! verdict into [`Verdict::Incomplete`]: a run is never `zero-diff` without
//! every reconcile having succeeded.
//!
//! Reconcile counters are kept per phase (`warmup_reconciles` /
//! `measure_reconciles`, `reconciles` is their sum): only measure-phase
//! reconciles are activity evidence
//! ([`ShadowReport::measure_idle_controllers`]), while errors of BOTH
//! phases count in `reconcile_errors`.

pub mod diff;
pub mod gate;
pub mod rbac;

use core::hash::Hash;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_api_apps::{Deployment, ReplicaSet};
use rk_api_core::{Node, Pod, Service};
use rk_api_discovery::EndpointSlice;
use rk_client_api::{
    ClientError, ContentFormat, Identity, ListOptions, NamespaceScope, RequestContext,
    ResourceObject, RkClient,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ControllerStats,
    DEFAULT_EXPECTATIONS_TIMEOUT, DryRunWriteSink, Reconciler, RecordedWrite, RuntimeClock,
};
use rk_informer::{
    InformerConfig, InformerError, SharedIndexInformer, SharedInformerFactory, ShutdownController,
    ShutdownSignal,
};
use serde::Serialize;
use serde_json::Value;
use tokio::task::JoinHandle;

pub use self::diff::{
    ControllerDiff, DiffOutcome, Divergence, DivergenceKind, FieldDiff, ObservedCounts,
    ObservedState, ShadowController, WriteOp, diff_intents,
};
pub use self::gate::{GateMode, GateSummary, ReadOnlyClient};
pub use self::rbac::{RbacPreflight, preflight_read_only, render_rbac_yaml};
use crate::deployment::DeploymentController;
use crate::endpointslice::{DEFAULT_MAX_ENDPOINTS_PER_SLICE, EndpointSliceController};
use crate::manager::ControllerName;
use crate::replicaset::ReplicaSetController;
use crate::resource::{ApiKind, Kube};
use crate::util::ControllerContext;

/// `schema` of every [`ShadowReport`].
pub const REPORT_SCHEMA: &str = "rustkube.dev/controller-shadow-report/v1";
/// Request identity label of the shadow controllers (a remote transport
/// never sends it; authentication comes from the kubeconfig credentials).
pub const SHADOW_USER: &str = "system:serviceaccount:rustkube-shadow:rustkube-controller-shadow";

/// Shadow-run configuration.
#[derive(Clone, Debug)]
pub struct ShadowConfig {
    /// Warm-up window whose writes are discarded (`0` skips it).
    pub settle: Duration,
    /// Measurement window whose writes are diffed.
    pub measure: Duration,
    /// Upper bound on the initial informer sync of each phase.
    pub sync_timeout: Duration,
    /// Upper bound on draining a controller at the end of a phase.
    pub drain_grace: Duration,
    /// Workers per controller.
    pub workers: usize,
    /// Restrict namespaced informers / snapshots to one namespace.
    pub namespace: Option<String>,
    /// `--max-endpoints-per-slice` (match the shadowed cluster's setting).
    pub max_endpoints_per_slice: usize,
    /// Controllers to shadow.
    pub controllers: Vec<ShadowController>,
    /// Request identity of every API call.
    pub request: RequestContext,
    /// Clock injected into the controllers.
    pub clock: RuntimeClock,
}

impl Default for ShadowConfig {
    fn default() -> Self {
        Self {
            settle: Duration::from_secs(30),
            measure: Duration::from_secs(20),
            sync_timeout: Duration::from_secs(60),
            drain_grace: Duration::from_secs(2),
            workers: 2,
            namespace: None,
            max_endpoints_per_slice: DEFAULT_MAX_ENDPOINTS_PER_SLICE,
            controllers: ShadowController::ALL.to_vec(),
            request: RequestContext::new(Identity::new(SHADOW_USER)),
            clock: RuntimeClock::System,
        }
    }
}

impl ShadowConfig {
    fn enabled(&self, c: ShadowController) -> bool {
        self.controllers.contains(&c)
    }
}

/// Overall shadow verdict.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Every intended write converged with the observed state.
    ZeroDiff,
    /// At least one semantic divergence.
    Diverged,
    /// The run could not capture every intent (controller error or a
    /// mutating request refused by the gate); divergences are a lower bound.
    Incomplete,
}

impl Verdict {
    /// Process exit code (`0` zero-diff, `1` diverged, `3` incomplete).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::ZeroDiff => 0,
            Self::Diverged => 1,
            Self::Incomplete => 3,
        }
    }
}

/// Structured per-controller shadow report.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ShadowReport {
    /// [`REPORT_SCHEMA`].
    pub schema: &'static str,
    /// Always `shadow-read-only`.
    pub mode: &'static str,
    /// Overall verdict.
    pub verdict: Verdict,
    /// Sum of every reported controller's `diverged`.
    pub total_divergences: u64,
    /// Sum of every reported controller's `reconcile_errors` (any makes
    /// the verdict [`Verdict::Incomplete`]).
    pub reconcile_errors: u64,
    /// Settle window (ms).
    pub settle_ms: u64,
    /// Measure window (ms).
    pub measure_ms: u64,
    /// Wall-clock duration of the whole run (both phases + snapshots, ms).
    pub elapsed_ms: u64,
    /// Namespace restriction, if any.
    pub namespace: Option<String>,
    /// Read-only gate counters over the whole run.
    pub gate: GateSummary,
    /// RBAC preflight, when run (filled in by the caller).
    pub rbac_preflight: Option<RbacPreflight>,
    /// Writes recorded (and discarded) during the settle window.
    pub warmup_writes: u64,
    /// `true` when any observed object changed during the measure window
    /// (a busy cluster; a repeat run gives a cleaner signal).
    pub cluster_changed_during_measure: bool,
    /// Objects observed after the measure window.
    pub observed: ObservedCounts,
    /// Per shadowed controller.
    pub controllers: BTreeMap<&'static str, ControllerDiff>,
    /// Recorded writes outside the diffed kinds.
    pub ignored_writes: BTreeMap<String, u64>,
    /// Controller / informer errors (any makes the verdict incomplete).
    pub errors: Vec<String>,
}

impl ShadowReport {
    /// Pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        // Only non-string map keys can fail; the report has none.
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Reported controllers that ran NO reconcile during the measure phase
    /// (warm-up reconciles do not count): they never evaluated the measured
    /// cluster, so the run carries no evidence for them. The dogfood target
    /// gate refuses a report with any.
    #[must_use]
    pub fn measure_idle_controllers(&self) -> Vec<&'static str> {
        self.controllers
            .iter()
            .filter(|(_, d)| d.measure_reconciles == 0)
            .map(|(name, _)| *name)
            .collect()
    }

    /// Recomputes [`Self::verdict`] (e.g. after attaching a preflight).
    pub fn refresh_verdict(&mut self) {
        let incomplete = !self.errors.is_empty()
            || self.reconcile_errors > 0
            || self.controllers.values().any(|c| c.reconcile_errors > 0)
            || self.gate.mutations_blocked > 0
            || self.gate.mutations_forwarded > 0
            || self
                .rbac_preflight
                .as_ref()
                .is_some_and(|p| !p.writes_denied || !p.reads_allowed);
        self.verdict = if incomplete {
            Verdict::Incomplete
        } else if self.total_divergences > 0 {
            Verdict::Diverged
        } else {
            Verdict::ZeroDiff
        };
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cold]
#[inline(never)]
fn phase_err(msg: String) -> ControllerError {
    ControllerError::invalid_config(msg)
}

fn scoped<T: ResourceObject, C: RkClient + Clone + 'static>(
    f: &SharedInformerFactory<C>,
    cfg: &ShadowConfig,
) -> Result<SharedIndexInformer<T>, InformerError> {
    match (&cfg.namespace, T::is_namespaced()) {
        (Some(ns), true) => f.informer_with(
            InformerConfig::default()
                .with_request_context(cfg.request.clone())
                .with_scope(NamespaceScope::namespaced(ns.clone()))
                .with_strip_managed_fields(true),
        ),
        _ => f.informer(),
    }
}

fn spawn_controller<K, R>(
    ctrl: Arc<Controller<K, R>>,
    signal: ShutdownSignal,
) -> JoinHandle<Result<ControllerStats, ControllerError>>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    tokio::spawn(async move { ctrl.run(signal).await })
}

type Task = (
    ShadowController,
    JoinHandle<Result<ControllerStats, ControllerError>>,
);

/// Reconcile counters per controller.
type ReconcileStats = BTreeMap<ShadowController, ControllerStats>;

/// Intended writes, each paired with the controller that emitted it.
type AttributedWrites = Vec<(ShadowController, RecordedWrite)>;

/// Writes, errors and reconcile counters of one phase.
struct Phase {
    writes: AttributedWrites,
    errors: Vec<String>,
    stats: ReconcileStats,
}

/// Reconcile counters of both phases, kept apart.
#[derive(Default)]
struct PhaseStats {
    warmup: ReconcileStats,
    measure: ReconcileStats,
}

fn add_stats(into: &mut ReconcileStats, c: ShadowController, s: &ControllerStats) {
    let e = into.entry(c).or_default();
    e.reconciles = e.reconciles.saturating_add(s.reconciles);
    e.succeeded = e.succeeded.saturating_add(s.succeeded);
    e.requeued = e.requeued.saturating_add(s.requeued);
    e.requeued_after = e.requeued_after.saturating_add(s.requeued_after);
    e.errors = e.errors.saturating_add(s.errors);
    e.lease_aborts = e.lease_aborts.saturating_add(s.lease_aborts);
}

struct ShadowInformers {
    pods: SharedIndexInformer<Kube<Pod>>,
    rss: SharedIndexInformer<Kube<ReplicaSet>>,
    deps: SharedIndexInformer<Kube<Deployment>>,
    svcs: SharedIndexInformer<Kube<Service>>,
    nodes: SharedIndexInformer<Kube<Node>>,
    slices: SharedIndexInformer<Kube<EndpointSlice>>,
}

impl ShadowInformers {
    fn new<C: RkClient + Clone + 'static>(
        f: &SharedInformerFactory<C>,
        cfg: &ShadowConfig,
    ) -> Result<Self, InformerError> {
        Ok(Self {
            pods: scoped(f, cfg)?,
            rss: scoped(f, cfg)?,
            deps: scoped(f, cfg)?,
            svcs: scoped(f, cfg)?,
            nodes: f.informer()?,
            slices: scoped(f, cfg)?,
        })
    }
}

/// Spawns one built controller on a phase's stop signal.
type Starter = Box<dyn FnOnce(ShutdownSignal) -> Task + Send>;

/// The enabled controllers of a phase, each with its own recorder.
struct Built {
    starters: Vec<Starter>,
    sinks: Vec<(ShadowController, DryRunWriteSink)>,
}

impl Built {
    /// A fresh dry-run context whose writes are attributed to `c`.
    fn ctx_for<C: RkClient + Clone + 'static>(
        &mut self,
        c: ShadowController,
        gate: &ReadOnlyClient<C>,
        cfg: &ShadowConfig,
    ) -> ControllerContext<ReadOnlyClient<C>, DryRunWriteSink> {
        let sink = DryRunWriteSink::with_format(ContentFormat::Json);
        self.sinks.push((c, sink.clone()));
        ControllerContext::new(gate.clone(), sink, cfg.request.clone(), cfg.clock.clone())
    }

    /// Every recorded write, attributed to its emitting controller.
    fn recorded_writes(&self) -> AttributedWrites {
        self.sinks
            .iter()
            .flat_map(|(c, s)| s.recorded_writes().into_iter().map(move |w| (*c, w)))
            .collect()
    }
}

/// Builds the enabled controllers (before the informers start).
fn build_controllers<C: RkClient + Clone + 'static>(
    gate: &ReadOnlyClient<C>,
    inf: &ShadowInformers,
    cfg: &ShadowConfig,
) -> Result<Built, ControllerError> {
    let conf = |n: ControllerName| {
        ControllerConfig::new(n.as_str()).with_max_concurrent_reconciles(cfg.workers)
    };
    let mut built = Built {
        starters: Vec::new(),
        sinks: Vec::new(),
    };
    if cfg.enabled(ShadowController::ReplicaSet) {
        let ctx = built.ctx_for(ShadowController::ReplicaSet, gate, cfg);
        let exp =
            ControllerExpectations::with_ttl(DEFAULT_EXPECTATIONS_TIMEOUT, cfg.clock.clone())?;
        let c = Arc::new(
            ReplicaSetController::new(ctx, &inf.rss, &inf.pods, exp).into_controller(
                conf(ControllerName::ReplicaSet),
                &inf.rss,
                &inf.pods,
            )?,
        );
        built.starters.push(Box::new(move |s| {
            (ShadowController::ReplicaSet, spawn_controller(c, s))
        }));
    }
    if cfg.enabled(ShadowController::Deployment) {
        let ctx = built.ctx_for(ShadowController::Deployment, gate, cfg);
        let c = Arc::new(
            DeploymentController::new(ctx, &inf.deps, &inf.rss, &inf.pods).into_controller(
                conf(ControllerName::Deployment),
                &inf.deps,
                &inf.rss,
                &inf.pods,
            )?,
        );
        built.starters.push(Box::new(move |s| {
            (ShadowController::Deployment, spawn_controller(c, s))
        }));
    }
    if cfg.enabled(ShadowController::EndpointSlice) {
        let ctx = built.ctx_for(ShadowController::EndpointSlice, gate, cfg);
        let c = Arc::new(
            EndpointSliceController::new(
                ctx,
                &inf.svcs,
                &inf.pods,
                &inf.nodes,
                &inf.slices,
                cfg.max_endpoints_per_slice,
            )
            .into_controller(
                conf(ControllerName::EndpointSlice),
                &inf.svcs,
                &inf.pods,
                &inf.nodes,
                &inf.slices,
            )?,
        );
        built.starters.push(Box::new(move |s| {
            (ShadowController::EndpointSlice, spawn_controller(c, s))
        }));
    }
    Ok(built)
}

/// Joins every controller task, keeping its [`ControllerStats`] (the
/// reconcile errors decide the verdict) and its failure, if any.
async fn drain(
    tasks: Vec<Task>,
    grace: Duration,
    errors: &mut Vec<String>,
    stats: &mut ReconcileStats,
) {
    for (name, mut task) in tasks {
        match tokio::time::timeout(grace, &mut task).await {
            Ok(Ok(Ok(s))) => add_stats(stats, name, &s),
            Ok(Ok(Err(e))) => errors.push(format!("{}: {e}", name.as_str())),
            Ok(Err(e)) => errors.push(format!("{}: task failed: {e}", name.as_str())),
            Err(_elapsed) => {
                task.abort();
                errors.push(format!("{}: did not drain within {grace:?}", name.as_str()));
            }
        }
    }
}

/// One phase: fresh informers + controllers over `gate`, run for `window`.
async fn run_phase<C: RkClient + Clone + 'static>(
    gate: &ReadOnlyClient<C>,
    cfg: &ShadowConfig,
    window: Duration,
) -> Result<Phase, ControllerError> {
    let factory = SharedInformerFactory::with_default_config(
        gate.clone(),
        InformerConfig::default()
            .with_request_context(cfg.request.clone())
            .with_strip_managed_fields(true),
    );
    let inf = ShadowInformers::new(&factory, cfg)?;
    let mut built = build_controllers(gate, &inf, cfg)?;
    let starters = core::mem::take(&mut built.starters);
    let informers = factory.start()?;
    match tokio::time::timeout(cfg.sync_timeout, informers.wait_for_cache_sync()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            informers.shutdown();
            return Err(e.into());
        }
        Err(_elapsed) => {
            informers.shutdown();
            return Err(phase_err(format!(
                "informer caches did not sync within {:?} (is the identity allowed to list/watch pods, services, nodes, deployments, replicasets and endpointslices?)",
                cfg.sync_timeout
            )));
        }
    }
    let stop = ShutdownController::new();
    let tasks: Vec<Task> = starters.into_iter().map(|s| s(stop.signal())).collect();
    tokio::time::sleep(window).await;
    stop.shutdown();
    let mut errors = Vec::new();
    let mut stats = ReconcileStats::new();
    Box::pin(drain(tasks, cfg.drain_grace, &mut errors, &mut stats)).await;
    for r in Box::pin(informers.shutdown_and_join()).await {
        if let Err(e) = r {
            errors.push(format!("informer: {e}"));
        }
    }
    Ok(Phase {
        writes: built.recorded_writes(),
        errors,
        stats,
    })
}

async fn list_json<T: ApiKind, C: RkClient>(
    client: &C,
    cfg: &ShadowConfig,
) -> Result<Vec<Value>, ControllerError> {
    let scope = match (&cfg.namespace, T::NAMESPACED) {
        (Some(ns), true) => NamespaceScope::namespaced(ns.clone()),
        _ => NamespaceScope::cluster(),
    };
    let list = client
        .list_typed::<Kube<T>>(&cfg.request, scope, &ListOptions::default())
        .await?;
    list.items
        .iter()
        .map(|o| diff::object_json(o).map_err(|e| ControllerError::from(ClientError::codec(e))))
        .collect()
}

/// Fresh read-only snapshot of every diffed kind.
async fn snapshot<C: RkClient>(
    gate: &ReadOnlyClient<C>,
    cfg: &ShadowConfig,
) -> Result<ObservedState, ControllerError> {
    Ok(ObservedState {
        deployments: Box::pin(list_json::<Deployment, _>(gate, cfg)).await?,
        replicasets: Box::pin(list_json::<ReplicaSet, _>(gate, cfg)).await?,
        pods: Box::pin(list_json::<Pod, _>(gate, cfg)).await?,
        endpointslices: Box::pin(list_json::<EndpointSlice, _>(gate, cfg)).await?,
    })
}

/// Runs the shadow controllers over a strict [`ReadOnlyClient`] wrapping
/// `client` and returns the per-controller report (see the module docs).
///
/// # Errors
///
/// Informers could not sync (missing read permissions, unreachable API
/// server), or a snapshot LIST failed. Divergences are NOT errors; they
/// are in the report.
pub async fn run_shadow<C: RkClient + Clone + 'static>(
    client: C,
    cfg: &ShadowConfig,
) -> Result<ShadowReport, ControllerError> {
    if cfg.workers == 0 || cfg.measure.is_zero() || cfg.controllers.is_empty() {
        return Err(phase_err(
            "shadow mode needs workers >= 1, a non-zero measure window and at least one controller"
                .to_owned(),
        ));
    }
    let started = Instant::now();
    let gate = ReadOnlyClient::new(client);
    let mut errors = Vec::new();
    // Each phase runs FRESH controllers, so its stats are exactly that
    // phase's counters (the warm-up / measure boundary).
    let mut warmup = ReconcileStats::new();
    let mut warmup_writes = 0u64;
    if !cfg.settle.is_zero() {
        let p = Box::pin(run_phase(&gate, cfg, cfg.settle)).await?;
        warmup_writes = u64::try_from(p.writes.len()).unwrap_or(u64::MAX);
        errors.extend(p.errors.into_iter().map(|e| format!("settle: {e}")));
        warmup = p.stats;
    }
    let before = Box::pin(snapshot(&gate, cfg)).await?;
    let p = Box::pin(run_phase(&gate, cfg, cfg.measure)).await?;
    errors.extend(p.errors.into_iter().map(|e| format!("measure: {e}")));
    let after = Box::pin(snapshot(&gate, cfg)).await?;
    let outcome = diff_intents(&p.writes, &before, &after);
    let stats = PhaseStats {
        warmup,
        measure: p.stats,
    };
    let mut report = build_report(cfg, outcome, &stats, gate.stats().summary(), errors);
    report.warmup_writes = warmup_writes;
    report.cluster_changed_during_measure = before.fingerprint() != after.fingerprint();
    report.observed = after.counts();
    report.elapsed_ms = millis(started.elapsed());
    report.refresh_verdict();
    Ok(report)
}

/// Assembles the report of the ENABLED controllers: their diffs (every
/// intent attributed to its emitting controller), per-phase reconcile
/// counters (errors of both phases summed) and the totals over exactly the
/// controllers reported.
fn build_report(
    cfg: &ShadowConfig,
    outcome: DiffOutcome,
    stats: &PhaseStats,
    gate: GateSummary,
    errors: Vec<String>,
) -> ShadowReport {
    let controllers: BTreeMap<&'static str, ControllerDiff> = outcome
        .controllers
        .into_iter()
        .filter(|(c, _)| cfg.enabled(*c))
        .map(|(c, mut d)| {
            let (w, m) = (stats.warmup.get(&c), stats.measure.get(&c));
            d.warmup_reconciles = w.map_or(0, |s| s.reconciles);
            d.measure_reconciles = m.map_or(0, |s| s.reconciles);
            d.reconciles = d.warmup_reconciles.saturating_add(d.measure_reconciles);
            d.reconcile_errors = w
                .map_or(0, |s| s.errors)
                .saturating_add(m.map_or(0, |s| s.errors));
            (c.as_str(), d)
        })
        .collect();
    let sum = |f: fn(&ControllerDiff) -> u64| {
        controllers
            .values()
            .fold(0u64, |a, d| a.saturating_add(f(d)))
    };
    let mut report = ShadowReport {
        schema: REPORT_SCHEMA,
        mode: "shadow-read-only",
        verdict: Verdict::ZeroDiff,
        total_divergences: sum(|d| d.diverged),
        reconcile_errors: sum(|d| d.reconcile_errors),
        settle_ms: millis(cfg.settle),
        measure_ms: millis(cfg.measure),
        elapsed_ms: 0,
        namespace: cfg.namespace.clone(),
        gate,
        rbac_preflight: None,
        warmup_writes: 0,
        cluster_changed_during_measure: false,
        observed: ObservedCounts::default(),
        controllers,
        ignored_writes: outcome.ignored_writes,
        errors,
    };
    report.refresh_verdict();
    report
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use rk_client_api::{DeleteOptions, GroupVersionResource, ObjectRef};
    use rk_controller_runtime::DryRunOp;
    use serde_json::json;

    use super::*;

    /// Astra R1 P1 #3: reconciles that FAILED before recording a write
    /// leave zero intents, but must never produce `zero-diff` / exit 0.
    #[tokio::test]
    async fn reconcile_errors_without_writes_fail_the_verdict() {
        let tasks: Vec<Task> = vec![(
            ShadowController::ReplicaSet,
            tokio::spawn(async {
                Ok(ControllerStats {
                    reconciles: 3,
                    errors: 2,
                    ..ControllerStats::default()
                })
            }),
        )];
        let mut errors = Vec::new();
        let mut stats = ReconcileStats::new();
        Box::pin(drain(
            tasks,
            Duration::from_secs(5),
            &mut errors,
            &mut stats,
        ))
        .await;
        assert!(errors.is_empty(), "{errors:?}");
        let empty = ObservedState::default();
        let outcome = diff_intents(&[], &empty, &empty);
        let report = build_report(
            &ShadowConfig::default(),
            outcome,
            &PhaseStats {
                warmup: ReconcileStats::new(),
                measure: stats,
            },
            GateSummary::default(),
            errors,
        );
        assert_eq!(report.total_divergences, 0);
        assert_eq!(report.controllers["replicaset"].intended_writes, 0);
        assert_eq!(report.controllers["replicaset"].reconciles, 3);
        assert_eq!(report.controllers["replicaset"].reconcile_errors, 2);
        assert_eq!(report.reconcile_errors, 2);
        assert_eq!(report.verdict, Verdict::Incomplete);
        assert_ne!(report.verdict.exit_code(), 0);
        assert!(
            report.to_json().contains("\"reconcile_errors\": 2"),
            "{}",
            report.to_json()
        );

        // The same counters without errors are a clean zero-diff.
        let mut ok = ReconcileStats::new();
        add_stats(
            &mut ok,
            ShadowController::ReplicaSet,
            &ControllerStats {
                reconciles: 3,
                succeeded: 3,
                ..ControllerStats::default()
            },
        );
        let report = build_report(
            &ShadowConfig::default(),
            diff_intents(&[], &empty, &empty),
            &PhaseStats {
                warmup: ReconcileStats::new(),
                measure: ok,
            },
            GateSummary::default(),
            Vec::new(),
        );
        assert_eq!(report.verdict, Verdict::ZeroDiff);
        assert_eq!(report.controllers["replicaset"].measure_reconciles, 3);
    }

    fn stats_of(c: ShadowController, reconciles: u64, errors: u64) -> ReconcileStats {
        let mut out = ReconcileStats::new();
        add_stats(
            &mut out,
            c,
            &ControllerStats {
                reconciles,
                succeeded: reconciles.saturating_sub(errors),
                errors,
                ..ControllerStats::default()
            },
        );
        out
    }

    /// Astra R2 P1 #2: warm-up reconciles are NOT activity evidence. A
    /// controller that reconciled only while warming up (measure phase
    /// idle) is reported idle, and warm-up errors still fail the verdict.
    #[test]
    fn warmup_only_activity_is_reported_idle_and_warmup_errors_still_count() {
        let empty = ObservedState::default();
        let cfg = ShadowConfig {
            controllers: vec![ShadowController::ReplicaSet],
            ..ShadowConfig::default()
        };
        let warm_only = PhaseStats {
            warmup: stats_of(ShadowController::ReplicaSet, 5, 0),
            measure: ReconcileStats::new(),
        };
        let report = build_report(
            &cfg,
            diff_intents(&[], &empty, &empty),
            &warm_only,
            GateSummary::default(),
            Vec::new(),
        );
        let d = &report.controllers["replicaset"];
        assert_eq!(
            (d.warmup_reconciles, d.measure_reconciles, d.reconciles),
            (5, 0, 5),
            "{d:?}"
        );
        assert_eq!(report.measure_idle_controllers(), ["replicaset"]);
        let json = report.to_json();
        assert!(json.contains("\"measure_reconciles\": 0"), "{json}");
        assert!(json.contains("\"warmup_reconciles\": 5"), "{json}");

        // Measure-phase activity clears it.
        let measured = PhaseStats {
            warmup: stats_of(ShadowController::ReplicaSet, 5, 0),
            measure: stats_of(ShadowController::ReplicaSet, 2, 0),
        };
        let report = build_report(
            &cfg,
            diff_intents(&[], &empty, &empty),
            &measured,
            GateSummary::default(),
            Vec::new(),
        );
        assert!(report.measure_idle_controllers().is_empty());
        assert_eq!(report.controllers["replicaset"].reconciles, 7);
        assert_eq!(report.verdict, Verdict::ZeroDiff);

        // A warm-up error fails the verdict even with a clean measure phase.
        let warm_err = PhaseStats {
            warmup: stats_of(ShadowController::ReplicaSet, 5, 1),
            measure: stats_of(ShadowController::ReplicaSet, 2, 0),
        };
        let report = build_report(
            &cfg,
            diff_intents(&[], &empty, &empty),
            &warm_err,
            GateSummary::default(),
            Vec::new(),
        );
        assert_eq!(report.controllers["replicaset"].reconcile_errors, 1);
        assert_eq!(report.reconcile_errors, 1);
        assert_eq!(report.verdict, Verdict::Incomplete);
    }

    /// Astra R1 P1 #4: with `--controllers deployment`, the ReplicaSet
    /// writes the Deployment controller emitted stay in the report details
    /// and the totals count exactly the reported divergences.
    #[test]
    fn deployment_only_report_keeps_its_replicaset_intents_and_totals() {
        let rs = GroupVersionResource::new("apps", "v1", "replicasets");
        let observed = ObservedState {
            replicasets: vec![json!({"metadata": {"namespace": "a", "name": "web-old"}})],
            ..ObservedState::default()
        };
        let write = RecordedWrite {
            seq: 1,
            identity: Identity::new("shadow-test"),
            fencing_token: None,
            op: DryRunOp::Delete {
                target: ObjectRef::namespaced(rs, "a", "web-old"),
                options: DeleteOptions::default(),
            },
        };
        let outcome = diff_intents(
            &[(ShadowController::Deployment, write)],
            &observed,
            &observed,
        );
        let cfg = ShadowConfig {
            controllers: vec![ShadowController::Deployment],
            ..ShadowConfig::default()
        };
        let report = build_report(
            &cfg,
            outcome,
            &PhaseStats::default(),
            GateSummary::default(),
            Vec::new(),
        );
        assert_eq!(
            report.controllers.keys().copied().collect::<Vec<_>>(),
            ["deployment"]
        );
        let d = &report.controllers["deployment"];
        assert_eq!(d.intended_writes, 1, "{d:?}");
        assert_eq!(d.diverged, 1, "{d:?}");
        assert_eq!(d.divergences.len(), 1, "{d:?}");
        assert!(d.divergences[0].object.ends_with("/a/web-old"), "{d:?}");
        assert_eq!(report.total_divergences, 1);
        assert_eq!(report.verdict, Verdict::Diverged);
    }
}
