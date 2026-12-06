//! # Read-only controller shadow mode (`--shadow-read-only`)
//!
//! Runs the real [`DeploymentController`], [`ReplicaSetController`] and
//! [`EndpointSliceController`] against a live cluster whose
//! `kube-controller-manager` (e.g. K3s) owns the writes, and reports, per
//! controller, where RustKube would have written something different.
//!
//! **Zero-write invariant (two independent layers):**
//! 1. Every controller writes through a JSON [`DryRunWriteSink`]: intended
//!    writes are recorded in memory, never dispatched.
//! 2. Every API call — informer LIST/WATCH, controller live re-checks, the
//!    observed-state snapshots — goes through a strict
//!    [`gate::ReadOnlyClient`], which refuses every `POST` / `PUT` /
//!    `PATCH` / `DELETE` (and impersonation) BEFORE the transport is
//!    touched, so even an over-privileged token can not be used to write.
//!    A refused request is counted ([`gate::GateSummary`]) and turns the
//!    verdict into [`Verdict::Incomplete`] (an intent escaped the recorder).
//!
//! The identity itself is meant to be read-only as well
//! ([`rbac::SHADOW_RBAC_RULES`], `get`/`list`/`watch` on six kinds), which
//! [`rbac::preflight_read_only`] verifies against the server.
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

pub mod diff;
pub mod gate;
pub mod rbac;

use core::hash::Hash;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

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
    /// Sum of every controller's `diverged`.
    pub total_divergences: u64,
    /// Settle window (ms).
    pub settle_ms: u64,
    /// Measure window (ms).
    pub measure_ms: u64,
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

    /// Recomputes [`Self::verdict`] (e.g. after attaching a preflight).
    pub fn refresh_verdict(&mut self) {
        let incomplete = !self.errors.is_empty()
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
                .with_scope(NamespaceScope::namespaced(ns.clone())),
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

/// Writes and errors of one phase.
struct Phase {
    writes: Vec<RecordedWrite>,
    errors: Vec<String>,
}

type ShadowCtx<C> = ControllerContext<ReadOnlyClient<C>, DryRunWriteSink>;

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

/// Builds the enabled controllers (before the informers start).
fn build_controllers<C: RkClient + Clone + 'static>(
    ctx: &ShadowCtx<C>,
    inf: &ShadowInformers,
    cfg: &ShadowConfig,
) -> Result<Vec<Starter>, ControllerError> {
    let conf = |n: ControllerName| {
        ControllerConfig::new(n.as_str()).with_max_concurrent_reconciles(cfg.workers)
    };
    let mut out: Vec<Starter> = Vec::new();
    if cfg.enabled(ShadowController::ReplicaSet) {
        let exp =
            ControllerExpectations::with_ttl(DEFAULT_EXPECTATIONS_TIMEOUT, cfg.clock.clone())?;
        let c = Arc::new(
            ReplicaSetController::new(ctx.clone(), &inf.rss, &inf.pods, exp).into_controller(
                conf(ControllerName::ReplicaSet),
                &inf.rss,
                &inf.pods,
            )?,
        );
        out.push(Box::new(move |s| {
            (ShadowController::ReplicaSet, spawn_controller(c, s))
        }));
    }
    if cfg.enabled(ShadowController::Deployment) {
        let c = Arc::new(
            DeploymentController::new(ctx.clone(), &inf.deps, &inf.rss, &inf.pods)
                .into_controller(
                    conf(ControllerName::Deployment),
                    &inf.deps,
                    &inf.rss,
                    &inf.pods,
                )?,
        );
        out.push(Box::new(move |s| {
            (ShadowController::Deployment, spawn_controller(c, s))
        }));
    }
    if cfg.enabled(ShadowController::EndpointSlice) {
        let c = Arc::new(
            EndpointSliceController::new(
                ctx.clone(),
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
        out.push(Box::new(move |s| {
            (ShadowController::EndpointSlice, spawn_controller(c, s))
        }));
    }
    Ok(out)
}

async fn drain(tasks: Vec<Task>, grace: Duration, errors: &mut Vec<String>) {
    for (name, mut task) in tasks {
        match tokio::time::timeout(grace, &mut task).await {
            Ok(Ok(Ok(_))) => {}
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
        InformerConfig::default().with_request_context(cfg.request.clone()),
    );
    let inf = ShadowInformers::new(&factory, cfg)?;
    let sink = DryRunWriteSink::with_format(ContentFormat::Json);
    let ctx = ControllerContext::new(
        gate.clone(),
        sink.clone(),
        cfg.request.clone(),
        cfg.clock.clone(),
    );
    let starters = build_controllers(&ctx, &inf, cfg)?;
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
    Box::pin(drain(tasks, cfg.drain_grace, &mut errors)).await;
    for r in Box::pin(informers.shutdown_and_join()).await {
        if let Err(e) = r {
            errors.push(format!("informer: {e}"));
        }
    }
    Ok(Phase {
        writes: sink.recorded_writes(),
        errors,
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
    let gate = ReadOnlyClient::new(client);
    let mut errors = Vec::new();
    let mut warmup_writes = 0u64;
    if !cfg.settle.is_zero() {
        let p = Box::pin(run_phase(&gate, cfg, cfg.settle)).await?;
        warmup_writes = u64::try_from(p.writes.len()).unwrap_or(u64::MAX);
        errors.extend(p.errors.into_iter().map(|e| format!("settle: {e}")));
    }
    let before = Box::pin(snapshot(&gate, cfg)).await?;
    let p = Box::pin(run_phase(&gate, cfg, cfg.measure)).await?;
    errors.extend(p.errors.into_iter().map(|e| format!("measure: {e}")));
    let after = Box::pin(snapshot(&gate, cfg)).await?;
    let outcome = diff_intents(&p.writes, &before, &after);
    let total_divergences = outcome.total_divergences();
    let mut report = ShadowReport {
        schema: REPORT_SCHEMA,
        mode: "shadow-read-only",
        verdict: Verdict::ZeroDiff,
        total_divergences,
        settle_ms: millis(cfg.settle),
        measure_ms: millis(cfg.measure),
        namespace: cfg.namespace.clone(),
        gate: gate.stats().summary(),
        rbac_preflight: None,
        warmup_writes,
        cluster_changed_during_measure: before.fingerprint() != after.fingerprint(),
        observed: after.counts(),
        controllers: outcome
            .controllers
            .into_iter()
            .filter(|(c, _)| cfg.enabled(*c))
            .map(|(c, d)| (c.as_str(), d))
            .collect(),
        ignored_writes: outcome.ignored_writes,
        errors,
    };
    report.refresh_verdict();
    Ok(report)
}
