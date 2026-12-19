//! Native NetworkPolicy enforcement (`--network-policy=native`).
//!
//! Informers on `NetworkPolicy`, `Pod` and `Namespace` feed the pure
//! [`rk_netpol`] compiler; the node's rules ([`rk_netpol::Scope::Node`]) are
//! programmed into `inet rustkube_netpol` by [`rk_netpol_nft::NetpolApplier`].
//!
//! Fail-closed choices (same family as Calico and kube-router):
//! * **Startup**: [`NetpolHandle::wait_synced`] resolves only after the
//!   first successful sync; the server and agent wait for it before
//!   reporting started, exactly like the Service proxy.
//! * **Syncing / degraded**: a failed sync leaves the previous generation in
//!   the kernel and retries with backoff; the fail-closed gate keeps pod IPs
//!   the agent has not programmed yet (new pods) unreachable meanwhile,
//!   but only while at least one NetworkPolicy exists cluster-wide (with
//!   none, nothing can be selected, so lag never blocks pod traffic).
//! * **Degraded is visible** ([`NetpolHandle::degraded_watch`]): the reason
//!   of a failed sync (e.g. a cutover over the netlink datagram limit, F-191:
//!   retried, the previous generation keeps enforcing) or an unmet node
//!   precondition, for the node's `NetworkPolicyDegraded` condition. Both
//!   are live (F-229): the precondition follows its owner's re-checks
//!   ([`NetpolHandle::set_precondition`]); a failing sync's reason wins
//!   over the precondition's while it lasts.
//! * **Kernel drift**: every [`NetpolControllerConfig::resync_interval`]
//!   the whole ruleset is reprogrammed as a new generation
//!   ([`rk_netpol_nft::NetpolApplier::resync`]), so a known set flushed by
//!   hand (a fail-closed outage while policies exist) or any other edit
//!   is repaired within one interval.
//! * **Shutdown / crash**: the table is never deleted, so enforcement
//!   survives agent restarts; only `--network-policy=off` removes it
//!   ([`rk_netpol_nft::NetpolApplier::remove_table`]).
//!
//! Scope (node traffic is implementation-defined upstream): only the
//! `forward` hook is filtered, so pod-to-pod traffic is enforced on routed
//! CNIs (`ptp`, the built-in default) and, with `br_netfilter`, on bridged
//! ones. Traffic between a pod and its own node (host to pod, and pod to a
//! node address via the `input` hook) is not filtered: an egress policy does
//! not block a pod from reaching its node.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use rk_client_api::RkClient;
use rk_informer::{
    EventSubscription, InformerConfig, Lister, OverflowPolicy, SharedInformerFactory,
    ShutdownSignal, SubscriptionConfig,
};
use rk_metrics::ProxyMetrics;
use rk_netpol::{Cidr, NamespaceInfo, PodInfo, Ruleset, Scope, compile};
use rk_netpol_nft::NetpolApplier;
use rk_proxy_nft::{NftBackend, NftError};
use tokio::sync::watch;

use crate::error::{ProxyError, ProxyErrorKind};
use crate::resources::{NamespaceResource, NetworkPolicyResource, PodResource};

/// `--network-policy` / YAML `network-policy`.
///
/// The default is [`Self::Native`] (the data plane passed the real-kernel,
/// real-CNI end-to-end gate). With an enforcing CNI (Cilium, Calico) choose
/// `off`; both enforcing is harmless but double work. On the server, `native`
/// also keeps a node-wide read grant (`system:nodes` may list and watch Pods,
/// Namespaces and NetworkPolicies cluster-wide, for joined agents), reconciled
/// like upstream's auto-updated bootstrap RBAC; the supported way to drop it
/// is `off`, which removes it (an administrator's `autoupdate: "false"` on it
/// is also honoured). `native` enforces pod-to-pod traffic only; pod-to-own-node traffic is not
/// filtered (see the module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkPolicyMode {
    /// Enforce NetworkPolicies with the built-in nftables data plane.
    #[default]
    Native,
    /// Do not enforce (an external CNI such as Cilium or Calico does); a
    /// table left by an earlier native run is removed at startup.
    Off,
}

impl NetworkPolicyMode {
    /// Parses `native` / `off`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "native" => Some(Self::Native),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// The flag spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Off => "off",
        }
    }
}

/// CNI plugins that enforce NetworkPolicy themselves, matched against the
/// file names they install under the CNI config directory.
/// [`detect_enforcing_cni`] uses it to warn about double enforcement.
pub const ENFORCING_CNIS: [&str; 2] = ["cilium", "calico"];

/// Returns the name of a NetworkPolicy-enforcing CNI found in
/// `cni_conf_names` (file names under the CNI config directory) or, for
/// Cilium, its `cilium_host` interface in `host_ifaces`.
#[must_use]
pub fn detect_enforcing_cni<'a>(
    cni_conf_names: impl IntoIterator<Item = &'a str>,
    host_ifaces: &[&str],
) -> Option<&'static str> {
    let names: Vec<String> = cni_conf_names
        .into_iter()
        .map(str::to_ascii_lowercase)
        .collect();
    ENFORCING_CNIS.into_iter().find(|cni| {
        names.iter().any(|n| n.contains(cni))
            || (*cni == "cilium" && host_ifaces.contains(&"cilium_host"))
    })
}

/// Default debounce coalescing informer bursts into one sync.
pub const DEFAULT_NETPOL_DEBOUNCE: Duration = Duration::from_millis(100);

/// Default period of the drift-repairing full resync.
pub const DEFAULT_NETPOL_RESYNC_INTERVAL: Duration = Duration::from_secs(60);

/// Controller settings.
#[derive(Clone, Debug)]
pub struct NetpolControllerConfig {
    /// This node (`spec.nodeName` of the pods it enforces for).
    pub node_name: String,
    /// Pod ranges the fail-closed gate covers at start: the cluster pool the
    /// default CNI allocates from, or this node's own range. Node objects
    /// are not read (no cluster-wide Node access for node identities); empty
    /// means no gate, so pods not yet programmed are reachable meanwhile.
    /// Replaced at runtime by [`NetpolHandle::set_gate_cidrs`].
    pub extra_gate_cidrs: Vec<Cidr>,
    /// Debounce window.
    pub debounce: Duration,
    /// Period of the full resync that reprograms the kernel from the
    /// informer caches even when nothing changed, repairing drift (a flushed
    /// set, a deleted chain). Measured from the last full program; every
    /// write is one (no deltas), so pod churn repairs at least as often.
    /// `Duration::ZERO` disables it.
    pub resync_interval: Duration,
    /// First retry delay after a failed sync.
    pub retry_base: Duration,
    /// Retry delay cap.
    pub retry_max: Duration,
    /// Per-informer event queue capacity.
    pub subscription_capacity: usize,
}

impl NetpolControllerConfig {
    /// Defaults for `node_name`.
    #[must_use]
    pub fn for_node(node_name: impl Into<String>) -> Self {
        Self {
            node_name: node_name.into(),
            extra_gate_cidrs: Vec::new(),
            debounce: DEFAULT_NETPOL_DEBOUNCE,
            resync_interval: DEFAULT_NETPOL_RESYNC_INTERVAL,
            retry_base: Duration::from_millis(200),
            retry_max: Duration::from_secs(10),
            subscription_capacity: 1024,
        }
    }
}

#[derive(Default)]
struct Stats {
    syncs: AtomicU64,
    errors: AtomicU64,
    generation: AtomicU64,
    isolated_pods: AtomicU64,
    issues: AtomicU64,
    repairs: AtomicU64,
    stale_objects: AtomicU64,
    degraded: AtomicBool,
}

/// Point-in-time controller counters (exported as metrics by the agent).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetpolStatsSnapshot {
    /// Successful syncs that changed the ruleset.
    pub syncs: u64,
    /// Failed syncs.
    pub errors: u64,
    /// Generation enforcing now.
    pub generation: u64,
    /// Local pods isolated in at least one direction.
    pub isolated_pods: u64,
    /// Policy problems found by the last compile.
    pub issues: u64,
    /// Periodic resyncs that reprogrammed an unchanged ruleset (drift repair).
    pub repairs: u64,
    /// F-247: per-generation nft objects of no live generation the last
    /// sync left in the table (retried every [`NetpolControllerConfig::retry_max`]
    /// until `0`; they only cost memory, never enforcement).
    pub stale_objects: u64,
    /// The last sync failed (the previous generation is enforcing).
    pub degraded: bool,
}

/// Observes a running [`NetpolController`].
#[derive(Clone)]
pub struct NetpolHandle {
    synced: watch::Receiver<bool>,
    degraded: watch::Receiver<Option<String>>,
    degraded_state: Arc<DegradedState>,
    gate: Arc<watch::Sender<Vec<Cidr>>>,
    gate_applied: watch::Receiver<Vec<Cidr>>,
    coverage: watch::Receiver<Option<String>>,
    stale: watch::Receiver<u64>,
    stats: Arc<Stats>,
}

impl NetpolHandle {
    /// Replaces the fail-closed gate's pod ranges
    /// ([`NetpolControllerConfig::extra_gate_cidrs`]); the controller
    /// reprograms on the change (F-207: a range learned after start, such as
    /// this Node's `spec.podCIDRs`).
    pub fn set_gate_cidrs(&self, cidrs: Vec<Cidr>) {
        self.gate.send_if_modified(|g| {
            let changed = *g != cidrs;
            *g = cidrs;
            changed
        });
    }

    /// F-219: local pod addresses outside the gate's ranges ([`gate_coverage`];
    /// `None`: covered), updated after every successful sync. Not a sync
    /// failure: the ruleset is programmed, but a CNI allocating elsewhere
    /// leaves its unprogrammed pods ungated.
    #[must_use]
    pub fn gate_coverage_watch(&self) -> watch::Receiver<Option<String>> {
        self.coverage.clone()
    }

    /// F-247: per-generation nft objects of no live generation left in the
    /// table ([`NetpolStatsSnapshot::stale_objects`]), updated after every
    /// sync, failed ones included. Not a sync failure: they cost kernel
    /// memory, never enforcement, and the controller retries the reclaim
    /// every [`NetpolControllerConfig::retry_max`] until `0`.
    #[must_use]
    pub fn stale_objects_watch(&self) -> watch::Receiver<u64> {
        self.stale.clone()
    }

    /// Resolves `true` once a successful sync programmed exactly `want` as
    /// the gate's ranges, `false` if the controller exits first.
    pub async fn wait_gate_applied(&self, want: &[Cidr]) -> bool {
        let mut rx = self.gate_applied.clone();
        rx.wait_for(|g| g.as_slice() == want).await.is_ok()
    }

    /// The gate's requested pod ranges.
    #[must_use]
    pub fn gate_cidrs(&self) -> Vec<Cidr> {
        self.gate.borrow().clone()
    }

    /// True once the first sync succeeded.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        *self.synced.borrow()
    }

    /// Resolves `true` after the first successful sync, `false` if the
    /// controller exits first.
    pub async fn wait_synced(&self) -> bool {
        let mut rx = self.synced.clone();
        rx.wait_for(|s| *s).await.is_ok()
    }

    /// Why enforcement is degraded (`None`: healthy), updated on every
    /// transition and reason change.
    #[must_use]
    pub fn degraded_watch(&self) -> watch::Receiver<Option<String>> {
        self.degraded.clone()
    }

    /// F-229: the node precondition as its owner re-checks it (`None`: met;
    /// e.g. the bridge filter, `br_netfilter`). Applied at once to
    /// [`Self::degraded_watch`], the `degraded` counter and
    /// `rustkube_network_policy_degraded`, unless a failing sync's reason
    /// takes precedence (then it applies once the sync recovers).
    pub fn set_precondition(&self, why: Option<String>) {
        self.degraded_state.update(&self.stats, |_, pre| *pre = why);
    }

    /// Current counters.
    #[must_use]
    pub fn stats(&self) -> NetpolStatsSnapshot {
        let s = &self.stats;
        NetpolStatsSnapshot {
            syncs: s.syncs.load(Ordering::Relaxed),
            errors: s.errors.load(Ordering::Relaxed),
            generation: s.generation.load(Ordering::Relaxed),
            isolated_pods: s.isolated_pods.load(Ordering::Relaxed),
            issues: s.issues.load(Ordering::Relaxed),
            repairs: s.repairs.load(Ordering::Relaxed),
            stale_objects: s.stale_objects.load(Ordering::Relaxed),
            degraded: s.degraded.load(Ordering::Relaxed),
        }
    }
}

/// Builds this node's [`Ruleset`] from informer snapshots; also returns the
/// number of compile issues.
#[must_use]
pub fn build_ruleset(
    config: &NetpolControllerConfig,
    policies: &[Arc<NetworkPolicyResource>],
    pods: &[Arc<PodResource>],
    namespaces: &[Arc<NamespaceResource>],
) -> (Ruleset, usize) {
    let policies: Vec<_> = policies.iter().map(|p| p.0.clone()).collect();
    let pods: Vec<PodInfo> = pods
        .iter()
        .filter_map(|p| PodInfo::from_pod(&p.0))
        .collect();
    let nss: Vec<NamespaceInfo> = namespaces
        .iter()
        .map(|n| NamespaceInfo::from_namespace(&n.0))
        .collect();
    let gate: BTreeSet<Cidr> = config.extra_gate_cidrs.iter().copied().collect();
    let gate: Vec<Cidr> = gate.into_iter().collect();
    let compiled = compile(&policies, &pods, &nss, Scope::Node(&config.node_name));
    let issues = compiled.issues.len();
    (Ruleset::plan(&compiled, &pods, &gate), issues)
}

/// The back-off before retry `attempt` (then counted).
fn retry_delay(config: &NetpolControllerConfig, attempt: &mut u32) -> Duration {
    let shift = (*attempt).min(16);
    *attempt = attempt.saturating_add(1);
    config
        .retry_base
        .saturating_mul(1u32 << shift)
        .min(config.retry_max)
}

/// When the drift-repairing resync is next due (`None`: disabled).
fn next_resync(interval: Duration) -> Option<tokio::time::Instant> {
    (!interval.is_zero()).then(|| tokio::time::Instant::now() + interval)
}

async fn sleep_until_or_never(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// One successful [`NetpolApplier`] call, for [`record_success`].
struct Written {
    rep: rk_netpol_nft::SyncReport,
    /// The ruleset differed from the applied one (a policy change, not a repair).
    changed: bool,
    since_woke: Duration,
    /// Time inside the applier (the kernel program).
    took: Duration,
    isolated: usize,
}

/// Local pods isolated in at least one direction, and the gate's coverage
/// problem ([`gate_coverage`] over the configured ranges, armed or not).
fn summarize(rs: &Ruleset, gate: &[Cidr]) -> (usize, Option<String>) {
    let isolated = rs
        .pods
        .iter()
        .filter(|p| p.ingress.is_some() || p.egress.is_some())
        .count();
    (isolated, gate_coverage(gate, &rs.pods))
}

/// Most pod addresses a [`gate_coverage`] message names.
const UNCOVERED_NAMED: usize = 3;

/// F-219: the local pod addresses no `gate` range covers (`None`: all
/// covered, or no range configured). A CNI with its own IPAM can allocate
/// outside the ranges the gate was given (e.g. the Node's podCIDRs), so an
/// unprogrammed pod there would not be gated: reported as degraded with the
/// fix, never silently. IPv4 and IPv6 alike (F-218).
#[must_use]
pub fn gate_coverage(gate: &[Cidr], pods: &[rk_netpol::PodPlan]) -> Option<String> {
    if gate.is_empty() {
        return None;
    }
    let outside: Vec<String> = pods
        .iter()
        .flat_map(|p| {
            p.ips
                .iter()
                .filter(|ip| !gate.iter().any(|c| c.contains(**ip)))
                .map(move |ip| format!("{}/{} {ip}", p.namespace, p.name))
        })
        .collect();
    if outside.is_empty() {
        return None;
    }
    let named: Vec<&str> = outside
        .iter()
        .take(UNCOVERED_NAMED)
        .map(String::as_str)
        .collect();
    let ranges: Vec<String> = gate.iter().map(ToString::to_string).collect();
    Some(format!(
        "{} local pod address(es) outside the NetworkPolicy gate ranges [{}] (e.g. {}): the CNI \
         allocates pod addresses elsewhere, so an unprogrammed pod there is not gated; fix: pass \
         --pod-cidr with the CNI's pod range, or run with --network-policy=off if the CNI \
         enforces NetworkPolicy",
        outside.len(),
        ranges.join(", "),
        named.join(", ")
    ))
}

/// Publishes `why` (`None`: healthy) when it changed.
fn set_degraded(tx: &watch::Sender<Option<String>>, why: Option<String>) {
    tx.send_if_modified(|d| {
        let changed = *d != why;
        *d = why;
        changed
    });
}

/// F-229: why enforcement is degraded, from two live sources: the last
/// sync (its failure, retried) and the node precondition (re-checked by its
/// owner, [`NetpolHandle::set_precondition`]). Both are updated under one
/// lock and published by priority: a failing sync's reason (the previous
/// generation is enforcing), else the precondition's, else healthy.
struct DegradedState {
    /// (last sync failure, unmet node precondition).
    sources: Mutex<(Option<String>, Option<String>)>,
    tx: watch::Sender<Option<String>>,
    /// `rustkube_network_policy_degraded` ([`NetpolController::with_metrics`]).
    metrics: OnceLock<&'static ProxyMetrics>,
}

impl DegradedState {
    fn new() -> Self {
        Self {
            sources: Mutex::new((None, None)),
            tx: watch::channel(None).0,
            metrics: OnceLock::new(),
        }
    }

    /// Applies `f` to (sync failure, precondition) and publishes the result
    /// to the watch, `stats.degraded` and the metric.
    fn update(&self, stats: &Stats, f: impl FnOnce(&mut Option<String>, &mut Option<String>)) {
        let mut g = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let (sync, pre) = &mut *g;
        f(sync, pre);
        let why = sync.clone().or_else(|| pre.clone());
        let degraded = why.is_some();
        stats.degraded.store(degraded, Ordering::Relaxed);
        if let Some(m) = self.metrics.get() {
            m.set_network_policy_degraded(degraded);
        }
        set_degraded(&self.tx, why);
    }
}

/// After every sync, failed ones included: the compile issues and the
/// stale objects it left (F-247, [`NetpolHandle::stale_objects_watch`]).
fn publish_sync(stats: &Stats, stale_tx: &watch::Sender<u64>, issues: usize, residue: usize) {
    stats
        .issues
        .store(u64::try_from(issues).unwrap_or(u64::MAX), Ordering::Relaxed);
    let stale = u64::try_from(residue).unwrap_or(u64::MAX);
    stats.stale_objects.store(stale, Ordering::Relaxed);
    stale_tx.send_if_modified(|n| std::mem::replace(n, stale) != stale);
}

/// A failed sync: counted, degraded (stats, metric and the watch with `e`).
fn record_failure(stats: &Stats, degraded: &DegradedState, e: &NftError) {
    stats.errors.fetch_add(1, Ordering::Relaxed);
    degraded.update(stats, |sync, _| {
        *sync = Some(format!("NetworkPolicy sync failed: {e}"));
    });
}

fn record_success(
    stats: &Stats,
    metrics: Option<&'static ProxyMetrics>,
    degraded: &DegradedState,
    w: &Written,
) {
    degraded.update(stats, |sync, _| *sync = None);
    if let Some(m) = metrics {
        if w.changed {
            m.observe_network_policy_sync(w.since_woke);
        }
        if !w.rep.unchanged {
            m.observe_network_policy_program(w.took);
        }
    }
    if w.rep.unchanged {
        return;
    }
    let counter = if w.changed {
        &stats.syncs
    } else {
        &stats.repairs
    };
    counter.fetch_add(1, Ordering::Relaxed);
    stats.generation.store(w.rep.generation, Ordering::Relaxed);
    stats.isolated_pods.store(
        u64::try_from(w.isolated).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
}

struct Informers {
    np: (
        Lister<NetworkPolicyResource>,
        EventSubscription<NetworkPolicyResource>,
    ),
    pod: (Lister<PodResource>, EventSubscription<PodResource>),
    ns: (
        Lister<NamespaceResource>,
        EventSubscription<NamespaceResource>,
    ),
}

impl Informers {
    fn drain(&mut self) {
        while self.np.1.try_recv().is_ok() {}
        while self.pod.1.try_recv().is_ok() {}
        while self.ns.1.try_recv().is_ok() {}
        let _ = self.np.1.clear_resync_flag();
        let _ = self.pod.1.clear_resync_flag();
        let _ = self.ns.1.clear_resync_flag();
    }

    /// Waits for any event; `false` when a subscription closed.
    async fn changed(&mut self) -> bool {
        tokio::select! {
            ev = self.np.1.recv() => ev.is_some(),
            ev = self.pod.1.recv() => ev.is_some(),
            ev = self.ns.1.recv() => ev.is_some(),
        }
    }
}

/// Informer-driven NetworkPolicy controller for one node.
pub struct NetpolController<B: NftBackend> {
    config: NetpolControllerConfig,
    applier: NetpolApplier<B>,
    synced_tx: watch::Sender<bool>,
    /// The degraded reason's live sources (F-229, shared with handles).
    degraded: Arc<DegradedState>,
    gate_tx: Arc<watch::Sender<Vec<Cidr>>>,
    /// [`gate_coverage`] of the last successful sync.
    coverage_tx: watch::Sender<Option<String>>,
    /// [`NetpolApplier::residue`] after the last sync (F-247).
    stale_tx: watch::Sender<u64>,
    /// The gate ranges of the last successful sync.
    gate_applied_tx: watch::Sender<Vec<Cidr>>,
    stats: Arc<Stats>,
    metrics: Option<&'static ProxyMetrics>,
}

/// Strips fields that [`rk_netpol::PodInfo::from_pod`] never reads from cached
/// cluster-wide `v1/Pod` objects (`managedFields`, `annotations`,
/// `ownerReferences`, `finalizers`, container envs/args/mounts/probes, volumes,
/// statuses other than `phase`/`podIP`/`podIPs`). Keeps only `metadata`
/// identity + `labels`, `spec.{nodeName, hostNetwork}` + minimal named-port
/// stubs, and `status.{phase, podIP, podIPs}`.
fn strip_netpol_pod(pod: &mut PodResource) {
    let p = &mut pod.0;
    p.metadata.managed_fields = Vec::new();
    p.metadata.annotations = None;
    p.metadata.owner_references = Vec::new();
    p.metadata.finalizers = Vec::new();

    let node_name = core::mem::take(&mut p.spec.node_name);
    let host_network = p.spec.host_network;
    let strip_ports = |mut c: rk_api_core::Container| -> Option<rk_api_core::Container> {
        c.ports.retain(|port| !port.name.is_empty());
        if c.ports.is_empty() {
            return None;
        }
        Some(rk_api_core::Container {
            ports: c.ports,
            ..rk_api_core::Container::default()
        })
    };
    let containers = p
        .spec
        .containers
        .take()
        .map(|cs| cs.into_iter().filter_map(strip_ports).collect::<Vec<_>>());
    let init_containers = core::mem::take(&mut p.spec.init_containers)
        .into_iter()
        .filter_map(strip_ports)
        .collect::<Vec<_>>();
    p.spec = rk_api_core::PodSpec {
        node_name,
        host_network,
        containers,
        init_containers,
        ..rk_api_core::PodSpec::default()
    };

    let phase = core::mem::take(&mut p.status.phase);
    let pod_ip = core::mem::take(&mut p.status.pod_ip);
    let pod_ips = core::mem::take(&mut p.status.pod_ips);
    p.status = rk_api_core::PodStatus {
        phase,
        pod_ip,
        pod_ips,
        ..rk_api_core::PodStatus::default()
    };
}

/// Strips fields that [`rk_netpol::NamespaceInfo::from_namespace`] never reads
/// from cached `v1/Namespace` objects (retaining `metadata.{name, uid,
/// resourceVersion, labels}`).
fn strip_netpol_namespace(ns: &mut NamespaceResource) {
    let n = &mut ns.0;
    n.metadata.managed_fields = Vec::new();
    n.metadata.annotations = None;
    n.metadata.owner_references = Vec::new();
    n.metadata.finalizers = Vec::new();
    n.spec = Default::default();
    n.status = Default::default();
}

/// Strips unused metadata (`managedFields`, `annotations`, `ownerReferences`,
/// `finalizers`) from cached `networking.k8s.io/v1/NetworkPolicy` objects.
fn strip_netpol_policy(np: &mut NetworkPolicyResource) {
    let meta = &mut np.0.metadata;
    meta.managed_fields = Vec::new();
    meta.annotations = None;
    meta.owner_references = Vec::new();
    meta.finalizers = Vec::new();
}

fn sub_with_transform<T: rk_client_api::ResourceObject>(
    factory: &SharedInformerFactory<impl RkClient + Clone + 'static>,
    capacity: usize,
    transform: fn(&mut T),
) -> Result<(Lister<T>, EventSubscription<T>), ProxyError> {
    let inf_cfg = InformerConfig::default().with_strip_managed_fields(true);
    let inf = factory.informer_with_transform::<T>(inf_cfg, Arc::new(transform))?;
    let cfg = SubscriptionConfig::new(capacity)
        .with_overflow_policy(OverflowPolicy::DropAndFlagResync)
        .with_initial_snapshot(false);
    Ok((inf.lister(), inf.subscribe(cfg)?))
}

impl<B: NftBackend + Send + 'static> NetpolController<B> {
    /// `marker` is the node's persisted netpol owner marker.
    ///
    /// # Errors
    /// [`ProxyErrorKind::InvalidConfig`] for a bad marker.
    pub fn new(
        config: NetpolControllerConfig,
        backend: B,
        marker: Vec<u8>,
    ) -> Result<Self, ProxyError> {
        let applier = NetpolApplier::new(backend, marker)
            .map_err(|e| ProxyError::new(ProxyErrorKind::InvalidConfig, e.to_string()))?;
        let (synced_tx, _) = watch::channel(false);
        let (gate_tx, _) = watch::channel(config.extra_gate_cidrs.clone());
        Ok(Self {
            config,
            applier,
            synced_tx,
            degraded: Arc::new(DegradedState::new()),
            gate_tx: Arc::new(gate_tx),
            gate_applied_tx: watch::channel(Vec::new()).0,
            coverage_tx: watch::channel(None).0,
            stale_tx: watch::channel(0).0,
            stats: Arc::default(),
            metrics: None,
        })
    }

    /// Marks a node precondition as unmet (e.g. `br_netfilter` could not be
    /// ensured on a bridged CNI): rules are still programmed, but the enforcer stays
    /// degraded (stats and `rustkube_network_policy_degraded`) because some
    /// traffic it should filter never reaches it. This is the state at
    /// start; its owner keeps it live ([`NetpolHandle::set_precondition`]).
    #[must_use]
    pub fn with_precondition_failure(self, failed: bool) -> Self {
        self.with_precondition_reason(failed.then(|| "a node precondition is unmet".to_owned()))
    }

    /// [`Self::with_precondition_failure`] with the reason reported by
    /// [`NetpolHandle::degraded_watch`] (`None`: met).
    #[must_use]
    pub fn with_precondition_reason(self, why: Option<String>) -> Self {
        self.degraded.update(&self.stats, |_, pre| *pre = why);
        self
    }

    /// Records `rustkube_network_policy_sync_duration_seconds` (from the
    /// change that woke the controller to the kernel holding it, debounce and
    /// retries included), `rustkube_network_policy_program_duration_seconds`
    /// (each full kernel program, drift repairs included) and `rustkube_network_policy_degraded` into
    /// `metrics` (normally `rk_metrics::global().proxy()`).
    #[must_use]
    pub fn with_metrics(mut self, metrics: &'static ProxyMetrics) -> Self {
        self.metrics = Some(metrics);
        if self.degraded.metrics.set(metrics).is_ok() {
            let degraded = self.stats.degraded.load(Ordering::Relaxed);
            metrics.set_network_policy_degraded(degraded);
        }
        self
    }

    /// A handle for readiness and metrics.
    #[must_use]
    pub fn handle(&self) -> NetpolHandle {
        NetpolHandle {
            synced: self.synced_tx.subscribe(),
            degraded: self.degraded.tx.subscribe(),
            degraded_state: Arc::clone(&self.degraded),
            gate: Arc::clone(&self.gate_tx),
            gate_applied: self.gate_applied_tx.subscribe(),
            coverage: self.coverage_tx.subscribe(),
            stale: self.stale_tx.subscribe(),
            stats: Arc::clone(&self.stats),
        }
    }

    /// Runs until `shutdown`. Never deletes the table (fail-closed).
    ///
    /// # Errors
    /// Informer failures and permanent data-plane errors (`EPERM`, a foreign
    /// table); transient errors, an oversized cutover included (F-191), are
    /// retried with the previous generation enforcing.
    pub async fn run<C: RkClient + Clone + 'static>(
        self,
        factory: &SharedInformerFactory<C>,
        mut shutdown: ShutdownSignal,
    ) -> Result<(), ProxyError> {
        let Self {
            mut config,
            applier,
            synced_tx,
            degraded,
            gate_tx,
            coverage_tx,
            stale_tx,
            gate_applied_tx,
            stats,
            metrics,
        } = self;
        let cap = config.subscription_capacity;
        let mut inf = Informers {
            np: sub_with_transform(factory, cap, strip_netpol_policy)?,
            pod: sub_with_transform(factory, cap, strip_netpol_pod)?,
            ns: sub_with_transform(factory, cap, strip_netpol_namespace)?,
        };
        let mut gate = gate_tx.subscribe();
        let handle = factory.start()?;
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            res = handle.wait_for_cache_sync() => res?,
        }
        let mut applier = Some(applier);
        let mut attempt = 0u32;
        let mut woke = Instant::now();
        // A drift-repairing resync is due (the timer fired, or it failed).
        let mut repair = false;
        let mut resync_at = None;
        loop {
            inf.drain();
            config
                .extra_gate_cidrs
                .clone_from(&gate.borrow_and_update());
            let (rs, issues) = build_ruleset(
                &config,
                &inf.np.0.list_all(),
                &inf.pod.0.list_all(),
                &inf.ns.0.list_all(),
            );
            let (isolated, uncovered) = summarize(&rs, &config.extra_gate_cidrs);
            let mut ap = applier
                .take()
                .ok_or_else(|| ProxyError::new(ProxyErrorKind::Dataplane, "netpol applier lost"))?;
            let changed = ap.applied() != Some(&rs);
            let (ap, res, took) = tokio::task::spawn_blocking(move || {
                let t0 = Instant::now();
                let r = if repair { ap.resync(&rs) } else { ap.sync(&rs) };
                (ap, r, t0.elapsed())
            })
            .await
            .map_err(|e| {
                ProxyError::new(ProxyErrorKind::Dataplane, format!("netpol sync task: {e}"))
            })?;
            publish_sync(&stats, &stale_tx, issues, ap.residue());
            applier = Some(ap);
            let cleanup_at;
            match res {
                Ok(rep) => {
                    attempt = 0;
                    // Every write is a full program (a new generation whose
                    // cutover flushes and refills every set and map; there
                    // are no deltas), so it repairs drift exactly like the
                    // periodic resync and restarts its timer.
                    if !rep.unchanged || resync_at.is_none() {
                        resync_at = next_resync(config.resync_interval);
                    }
                    repair = false;
                    // F-247: stale generations a sync left are reclaimed
                    // again by an unchanged sync after `retry_max`.
                    cleanup_at =
                        (rep.residue > 0).then(|| tokio::time::Instant::now() + config.retry_max);
                    let written = Written {
                        rep,
                        changed,
                        since_woke: woke.elapsed(),
                        took,
                        isolated,
                    };
                    record_success(&stats, metrics, &degraded, &written);
                    set_degraded(&coverage_tx, uncovered);
                    gate_applied_tx.send_replace(config.extra_gate_cidrs.clone());
                    synced_tx.send_replace(true);
                }
                Err(e) => {
                    record_failure(&stats, &degraded, &e);
                    if e.is_permanent() {
                        return Err(ProxyError::from(e));
                    }
                    let delay = retry_delay(&config, &mut attempt);
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => return Ok(()),
                        () = tokio::time::sleep(delay) => {}
                    }
                    continue;
                }
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(()),
                open = inf.changed() => if !open {
                    return Err(ProxyError::new(ProxyErrorKind::Informer, "netpol informer closed"));
                },
                // `gate_tx` is held here, so this never errs.
                Ok(()) = gate.changed() => {}
                () = sleep_until_or_never(resync_at) => {
                    repair = true;
                    woke = Instant::now();
                    continue;
                }
                () = sleep_until_or_never(cleanup_at) => {
                    woke = Instant::now();
                    continue;
                }
            }
            woke = Instant::now();
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(()),
                () = tokio::time::sleep(config.debounce) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(name: &str, ips: &[&str]) -> rk_netpol::PodPlan {
        rk_netpol::PodPlan {
            namespace: "ns".into(),
            name: name.into(),
            ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            ingress: None,
            egress: None,
        }
    }

    fn cidrs(v: &[&str]) -> Vec<Cidr> {
        v.iter().map(|c| Cidr::parse(c).unwrap()).collect()
    }

    /// F-219: a pod address no gate range covers (an external CNI's own
    /// IPAM) is reported, naming the pod and the fix; covered pods and an
    /// unconfigured gate are not.
    #[test]
    fn gate_coverage_names_pods_outside_the_gate() {
        let gate = cidrs(&["10.77.1.0/24"]);
        assert_eq!(gate_coverage(&gate, &[pod("in", &["10.77.1.5"])]), None);
        assert_eq!(gate_coverage(&[], &[pod("any", &["10.88.0.5"])]), None);
        let why = gate_coverage(
            &gate,
            &[pod("in", &["10.77.1.5"]), pod("out", &["10.88.0.5"])],
        )
        .expect("a pod outside the gate is reported");
        assert!(why.starts_with("1 local pod address(es)"), "{why}");
        assert!(why.contains("[10.77.1.0/24]"), "{why}");
        assert!(why.contains("ns/out 10.88.0.5"), "{why}");
        assert!(!why.contains("ns/in"), "{why}");
        assert!(why.contains("--pod-cidr"), "{why}");
    }

    /// F-218/F-219: IPv6 pod addresses are checked like IPv4: a dual-stack
    /// pod whose v6 address is outside a v4-only gate is reported, and a
    /// gate with the v6 range covers it.
    #[test]
    fn gate_coverage_checks_ipv6_pod_addresses() {
        let dual = [pod("dual", &["10.77.1.5", "fd00:77:1::5"])];
        let why = gate_coverage(&cidrs(&["10.77.1.0/24"]), &dual)
            .expect("the v6 address outside a v4-only gate is reported");
        assert!(why.contains("ns/dual fd00:77:1::5"), "{why}");
        assert!(!why.contains("10.77.1.5 "), "{why}");
        assert_eq!(
            gate_coverage(&cidrs(&["10.77.1.0/24", "fd00:77:1::/64"]), &dual),
            None
        );
    }

    /// The message names at most [`UNCOVERED_NAMED`] addresses but counts all.
    #[test]
    fn gate_coverage_bounds_the_named_pods() {
        let pods: Vec<_> = (0..5)
            .map(|i| pod(&format!("p{i}"), &[&format!("10.88.0.{i}")]))
            .collect();
        let why = gate_coverage(&cidrs(&["10.77.1.0/24"]), &pods).unwrap();
        assert!(why.starts_with("5 local pod address(es)"), "{why}");
        assert!(why.contains("ns/p2 ") && !why.contains("ns/p3 "), "{why}");
    }

    #[test]
    fn unmet_precondition_reports_degraded() {
        let marker = format!("{}n", rk_netpol_nft::NETPOL_OWNER_PREFIX).into_bytes();
        let cfg = NetpolControllerConfig::for_node("n");
        let fake = rk_proxy_nft::FakeNftBackend::new;
        let ok = NetpolController::new(cfg.clone(), fake(), marker.clone()).unwrap();
        assert!(!ok.handle().stats().degraded);
        let bad = NetpolController::new(cfg, fake(), marker)
            .unwrap()
            .with_precondition_failure(true);
        assert!(bad.handle().stats().degraded);
    }

    #[test]
    fn mode_parses_flag_values() {
        assert_eq!(
            NetworkPolicyMode::parse("native"),
            Some(NetworkPolicyMode::Native)
        );
        assert_eq!(
            NetworkPolicyMode::parse("off"),
            Some(NetworkPolicyMode::Off)
        );
        assert_eq!(NetworkPolicyMode::parse("on"), None);
        assert_eq!(NetworkPolicyMode::default().as_str(), "native");
    }

    #[test]
    fn detects_enforcing_cnis() {
        assert_eq!(
            detect_enforcing_cni(["10-calico.conflist"], &[]),
            Some("calico")
        );
        assert_eq!(
            detect_enforcing_cni(["05-cilium.conflist"], &[]),
            Some("cilium")
        );
        assert_eq!(
            detect_enforcing_cni([], &["cilium_host", "eth0"]),
            Some("cilium")
        );
        assert_eq!(
            detect_enforcing_cni(["10-rustkube.conflist", "10-flannel.conflist"], &["tunl0"]),
            None
        );
    }

    #[test]
    fn strip_netpol_preserves_pod_info_and_drops_heavy_fields() {
        let mut p = rk_api_core::Pod::default();
        p.metadata.name = "web-0".to_owned();
        p.metadata.namespace = "prod".to_owned();
        p.metadata.labels = Some([("app".to_owned(), "web".to_owned())].into());
        p.metadata.annotations = Some([("huge".to_owned(), "x".repeat(4096))].into());
        p.spec.node_name = "worker-1".to_owned();
        p.spec.host_network = false;
        let mut c1 = rk_api_core::Container {
            name: "app".to_owned(),
            image: "nginx:1.27".to_owned(),
            args: vec!["--flag".to_owned(); 16],
            ..rk_api_core::Container::default()
        };
        c1.ports.push(rk_api_core::ContainerPort {
            name: "http".to_owned(),
            container_port: 8080,
            protocol: "TCP".to_owned(),
            ..rk_api_core::ContainerPort::default()
        });
        c1.ports.push(rk_api_core::ContainerPort {
            name: String::new(),
            container_port: 9090,
            protocol: "TCP".to_owned(),
            ..rk_api_core::ContainerPort::default()
        });
        let c2 = rk_api_core::Container {
            name: "sidecar-no-ports".to_owned(),
            image: "busybox".to_owned(),
            ..rk_api_core::Container::default()
        };
        p.spec.containers = Some(vec![c1, c2]);
        p.status.phase = "Running".to_owned();
        p.status.pod_ip = "10.244.1.9".to_owned();
        p.status.pod_ips = vec![rk_api_core::PodIP {
            ip: "10.244.1.9".to_owned(),
        }];
        p.status.message = "verbose status".to_owned();

        let before = PodInfo::from_pod(&p);
        let mut res = PodResource(p);
        strip_netpol_pod(&mut res);
        let after = PodInfo::from_pod(&res.0);

        assert_eq!(before, after);
        assert!(res.0.metadata.annotations.is_none());
        assert!(res.0.status.message.is_empty());
        let containers = res.0.spec.containers.as_ref().unwrap();
        assert_eq!(containers.len(), 1);
        assert!(containers[0].image.is_empty());
        assert!(containers[0].args.is_empty());
        assert_eq!(containers[0].ports.len(), 1);
        assert_eq!(containers[0].ports[0].name, "http");
    }
}
