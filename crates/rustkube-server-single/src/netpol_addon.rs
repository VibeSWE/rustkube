//! Native NetworkPolicy enforcement add-on (`--network-policy=native|off`).
//!
//! * `native` (the default): ensures the `br_netfilter` precondition for bridged CNIs
//!   ([`rk_proxy::bridge_nf`]; when it cannot, F-208: new pod networks are
//!   held and the node is `Ready=False` while it is retried, and it is
//!   re-checked after release, see [`watch_bridge_filtering`]), an
//!   exclusive [`TableOwnership`] lock on `inet rustkube_netpol`, then
//!   [`NetpolController`] over the netlink backend; startup waits for its
//!   first successful sync (readiness gate).
//!   On stop the table is left in place on purpose (fail-closed, see
//!   [`rk_proxy::netpol`]).
//! * `off`: a table left by an earlier native run on this node is removed,
//!   so its fail-closed gate cannot keep dropping new pods; nothing else runs.
//!
//! A failing sync (e.g. a cutover over the netlink datagram limit, F-191)
//! keeps the previous generation enforcing and is retried; while it lasts
//! the node reports `NetworkPolicyDegraded=True` ([`follow_degraded`]).
//! So does an unmet bridge prerequisite, live (F-229): every outcome of
//! [`watch_bridge_filtering`]'s re-checks is fed to the controller
//! ([`rk_proxy::NetpolHandle::set_precondition`]), so the condition clears
//! when the prerequisite recovers and sets when it breaks later.
//!
//! A warning is logged when a NetworkPolicy-enforcing CNI (Cilium, Calico)
//! is detected, so operators can pick `off`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rk_client_api::{Identity, RequestContext, RkClient};
use rk_informer::{SharedInformerFactory, ShutdownController, ShutdownSignal};
use rk_kubelet::node::{NodeHealth, PodNetworkHold};
use rk_proxy::bridge_nf::{self, BRIDGE_NF_FIX, BridgeNfOutcome, SysBridgeHost};
use rk_proxy::netpol::detect_enforcing_cni;
use rk_proxy::rk_netpol::Cidr;
use rk_proxy::rk_netpol_nft::{NETPOL_OWNER_PREFIX, NETPOL_TABLE, NetpolApplier};
use rk_proxy::rk_proxy_nft::{NetlinkNftBackend, TableOwnership};
use rk_proxy::{NetpolController, NetpolControllerConfig, NetpolHandle, NetworkPolicyMode};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::ServerConfig;
use crate::error::{ServerError, err_server};
use crate::log;
use crate::netpol_gate::{GateTarget, NodeCidrsWatch, netpol_gate_learner};

/// A running native NetworkPolicy controller.
pub(crate) struct NetpolRuntime {
    stop: ShutdownController,
    task: JoinHandle<Result<(), rk_proxy::ProxyError>>,
    degraded: watch::Receiver<Option<String>>,
    /// Local pod addresses outside the gate ranges (F-219).
    coverage: watch::Receiver<Option<String>>,
    /// The controller's handle: the bridge watch keeps its precondition
    /// live (F-229).
    handle: NetpolHandle,
    /// The bridge prerequisite at start (F-208) and where to retry it.
    bridge: BridgeNfOutcome,
    conf_dir: PathBuf,
    /// The kubelet hold driven by the bridge prerequisite; stopped with
    /// this runtime.
    bridge_watch: Option<BridgeWatch>,
    /// The gate's Node families (F-245): held until every family this
    /// server's Node allocates is gated.
    gate: ServerGate<NetpolHandle>,
    _ownership: TableOwnership,
}

/// Reads this Node's podCIDRs for the gate learner (`None`: the read
/// failed, e.g. the Node is not registered yet).
pub(crate) type NodeCidrsRead =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<Vec<Cidr>>> + Send>> + Send + Sync>;

/// A fresh [`NodeCidrsRead`] per gate learner (F-255: each owns its watch,
/// whose first read is the Node's current state).
pub(crate) type NodeCidrsReads = Arc<dyn Fn() -> NodeCidrsRead + Send + Sync>;

/// F-245 (rc7 Astra RC7-04, embedded enforcer): the server's gate starts
/// from `--pod-cidr` ([`server_gate_cidrs`], IPv4 only), so its first sync
/// covers IPv4 only. Like a joined agent, the server holds new pod networks
/// ([`crate::netpol_gate::gate_hold`]) from before the kubelet starts until
/// every family its own Node's `spec.podCIDRs` allocates is gated (a
/// dual-stack Node's IPv6 range included,
/// [`crate::netpol_gate::learn_netpol_gate`]).
pub(crate) struct ServerGate<G> {
    target: G,
    configured: Vec<Cidr>,
    reads: NodeCidrsReads,
    learner: Option<JoinHandle<()>>,
}

impl<G: GateTarget + Clone> ServerGate<G> {
    pub(crate) fn new(target: G, configured: Vec<Cidr>, reads: NodeCidrsReads) -> Self {
        Self {
            target,
            configured,
            reads,
            learner: None,
        }
    }

    /// Takes the gate hold on `health` now (before the caller starts the
    /// kubelet) and spawns the learner that releases it; it ends with
    /// `stop` (or the controller: the hold then stays, fail closed).
    pub(crate) fn hold_until_families_gated(
        &mut self,
        node: &str,
        health: &Arc<NodeHealth>,
        stop: ShutdownSignal,
    ) {
        let read = (self.reads)();
        let learner = netpol_gate_learner(
            move || read(),
            self.target.clone(),
            Arc::clone(health),
            node.to_owned(),
            self.configured.clone(),
            stop,
        );
        if let Some(old) = self.learner.replace(tokio::spawn(learner)) {
            old.abort();
        }
    }
}

impl<G> Drop for ServerGate<G> {
    fn drop(&mut self) {
        if let Some(learner) = self.learner.take() {
            learner.abort();
        }
    }
}

/// The ranges the server's gate is configured with: its `--pod-cidr`.
pub(crate) fn server_gate_cidrs(config: &ServerConfig) -> Vec<Cidr> {
    let pc = config.pod_cidr;
    Cidr::new(IpAddr::V4(pc.addr), pc.prefix)
        .into_iter()
        .chain(
            config
                .ipv6_node_network
                .and_then(|n| Cidr::parse(&n.pods.to_string())),
        )
        .collect()
}

/// [`NodeCidrsReads`] of `node` over `client` (the controller manager's
/// identity, as the enforcer's informers): each reader is one
/// field-selector watch ([`NodeCidrsWatch`], F-255).
fn node_cidrs_reads<C: RkClient + Clone + Send + Sync + 'static>(
    client: C,
    node: &str,
) -> NodeCidrsReads {
    let node = node.to_owned();
    Arc::new(move || -> NodeCidrsRead {
        let ctx = RequestContext::new(Identity::kube_controller_manager());
        let watch = Arc::new(NodeCidrsWatch::new(client.clone(), ctx, node.clone()));
        Arc::new(move || {
            let watch = Arc::clone(&watch);
            Box::pin(async move { watch.read().await })
        })
    })
}

impl NetpolRuntime {
    /// Reports this controller's degraded state and gate coverage on the
    /// kubelet's node conditions ([`follow_degraded`],
    /// [`follow_gate_coverage`]) until the controller exits.
    pub(crate) fn report_degraded(&self, node: &str, health: &Arc<NodeHealth>) {
        drop(follow_degraded(node, self.degraded.clone(), health));
        drop(follow_gate_coverage(node, self.coverage.clone(), health));
        drop(follow_stale_objects(
            node,
            self.handle.stale_objects_watch(),
        ));
    }
}

/// Mirrors a controller's sync failures ([`follow_degraded`], F-191) and
/// gate coverage ([`follow_gate_coverage`], F-219) into `health` until the
/// controller exits.
pub fn follow_netpol_health(node: &str, handle: &rk_proxy::NetpolHandle, health: &Arc<NodeHealth>) {
    drop(follow_degraded(node, handle.degraded_watch(), health));
    drop(follow_gate_coverage(
        node,
        handle.gate_coverage_watch(),
        health,
    ));
    drop(follow_stale_objects(node, handle.stale_objects_watch()));
}

/// F-247: logs a `WARN` when the controller starts leaving stale
/// per-generation nft objects behind
/// ([`rk_proxy::NetpolHandle::stale_objects_watch`] going from `0` to more)
/// and an `INFO` once they are reclaimed, until the controller drops its
/// sender. Not a node condition: they cost kernel memory, never enforcement.
pub fn follow_stale_objects(node: &str, mut rx: watch::Receiver<u64>) -> JoinHandle<()> {
    let node = log::quote_value(node);
    tokio::spawn(async move {
        let mut was = 0u64;
        loop {
            let now = *rx.borrow_and_update();
            if now > 0 && was == 0 {
                log::warn(
                    "netpol",
                    "stale_objects",
                    format!(
                        "node={node} objects={now} impact={}",
                        log::quote_value(
                            "kernel memory only, enforcement unaffected; the reclaim is retried"
                        )
                    ),
                );
            } else if now == 0 && was > 0 {
                log::info("netpol", "stale_objects_reclaimed", format!("node={node}"));
            }
            was = now;
            if rx.changed().await.is_err() {
                return;
            }
        }
    })
}

/// F-219: mirrors a controller's gate coverage
/// ([`rk_proxy::NetpolHandle::gate_coverage_watch`]) into `health`
/// (`NetworkPolicyDegraded`, reason `PodAddressesOutsideGate`) and logs every
/// new mismatch with the pods it names, until the controller drops its
/// sender.
pub fn follow_gate_coverage(
    node: &str,
    mut rx: watch::Receiver<Option<String>>,
    health: &Arc<NodeHealth>,
) -> JoinHandle<()> {
    let node = log::quote_value(node);
    let health = Arc::clone(health);
    tokio::spawn(async move {
        loop {
            let why = rx.borrow_and_update().clone();
            health.set_netpol_gate_uncovered(why.is_some());
            if let Some(why) = &why {
                log::warn(
                    "netpol",
                    "gate_uncovered",
                    format!("node={node} reason={}", log::quote_value(why)),
                );
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    })
}

/// Spawns a task mirroring a NetworkPolicy controller's degraded watch
/// ([`rk_proxy::NetpolHandle::degraded_watch`]) into `health`
/// (`NetworkPolicyDegraded`) and logging every reason change, until the
/// controller drops its sender (F-191: a failing sync is otherwise only a
/// metric). The last state stays reported after the controller exits.
pub fn follow_degraded(
    node: &str,
    mut rx: watch::Receiver<Option<String>>,
    health: &Arc<NodeHealth>,
) -> JoinHandle<()> {
    let node = log::quote_value(node);
    let health = Arc::clone(health);
    tokio::spawn(async move {
        let mut was_degraded = false;
        loop {
            let why = rx.borrow_and_update().clone();
            health.set_netpol_degraded(why.is_some());
            match &why {
                Some(why) => log::error(
                    "netpol",
                    "degraded",
                    format!(
                        "node={node} reason={} impact={}",
                        log::quote_value(why),
                        log::quote_value("the previous policy generation stays enforced")
                    ),
                ),
                None if was_degraded => log::info("netpol", "recovered", format!("node={node}")),
                None => {}
            }
            was_degraded = why.is_some();
            if rx.changed().await.is_err() {
                return;
            }
        }
    })
}

impl NetpolRuntime {
    /// F-208: holds the kubelet's new pod networks whenever the bridge
    /// prerequisite fails, from start and on every later re-check
    /// ([`watch_bridge_filtering`]); the watch is owned by this runtime.
    /// F-245: and until every IP family this Node allocates is gated
    /// ([`ServerGate`]).
    pub(crate) fn hold_pod_network(&mut self, node: &str, health: &Arc<NodeHealth>) {
        self.gate
            .hold_until_families_gated(node, health, self.stop.signal());
        let conf_dir = self.conf_dir.clone();
        let probe: BridgeProbe =
            Arc::new(move || bridge_nf::ensure(&mut SysBridgeHost::new(conf_dir.clone())));
        self.bridge_watch = Some(watch_bridge_filtering(
            node,
            &self.bridge,
            probe,
            health,
            Some(self.handle.clone()),
            BRIDGE_RETRY_BASE,
            BRIDGE_RECHECK,
        ));
    }
}

/// Re-runs the bridge prerequisite ([`bridge_nf::ensure`] on the enforcer's
/// host or netns).
pub type BridgeProbe = Arc<dyn Fn() -> BridgeNfOutcome + Send + Sync>;

/// First wait of [`watch_bridge_filtering`] while held (doubling, capped
/// at [`BRIDGE_RETRY_MAX`]).
pub const BRIDGE_RETRY_BASE: Duration = Duration::from_secs(1);
/// Longest wait between two bridge prerequisite attempts.
pub const BRIDGE_RETRY_MAX: Duration = Duration::from_secs(60);
/// Re-check period of a met bridge prerequisite (a later `rmmod` or sysctl
/// change holds new pod networks again).
pub const BRIDGE_RECHECK: Duration = Duration::from_secs(30);

/// A running [`watch_bridge_filtering`] task: aborted by [`Self::stop`] or
/// on drop, so it never outlives its owner (the agent or the server's
/// NetworkPolicy runtime).
#[derive(Debug)]
pub struct BridgeWatch(JoinHandle<()>);

impl BridgeWatch {
    /// Stops the watch (a held reason stays held: the node is stopping).
    pub async fn stop(mut self) {
        self.0.abort();
        let _stopped = (&mut self.0).await;
    }
}

impl Drop for BridgeWatch {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// F-208: native NetworkPolicy owns this node's policy, so while the
/// bridge prerequisite fails, bridged pod-to-pod traffic would pass
/// unfiltered. New pod networks are held instead
/// ([`PodNetworkHold::BridgeFilter`] on `health`: `Ready=False` naming the
/// fix, no CNI `ADD`). `first` is the outcome at start; `probe` is retried
/// with back-off from `base` while held, and re-checked every `recheck`
/// after release (or when `first` was met), holding again on a failure.
/// F-229: every hold and release is also the controller's precondition
/// (`netpol`, [`NetpolHandle::set_precondition`]), so `NetworkPolicyDegraded`
/// tracks the live prerequisite, not the one at start.
#[must_use]
pub fn watch_bridge_filtering(
    node: &str,
    first: &BridgeNfOutcome,
    probe: BridgeProbe,
    health: &Arc<NodeHealth>,
    netpol: Option<NetpolHandle>,
    base: Duration,
    recheck: Duration,
) -> BridgeWatch {
    let node = log::quote_value(node);
    let report = move |why: Option<&str>| {
        if let Some(h) = &netpol {
            h.set_precondition(why.map(bridge_precondition));
        }
    };
    report(first.failure());
    let mut held = first.failure().is_some_and(|why| {
        hold_bridge(&node, why, health);
        true
    });
    let health = Arc::clone(health);
    BridgeWatch(tokio::spawn(async move {
        let mut wait = base;
        loop {
            tokio::time::sleep(if held { wait } else { recheck }).await;
            let p = Arc::clone(&probe);
            let outcome = tokio::task::spawn_blocking(move || p())
                .await
                .unwrap_or_else(|e| BridgeNfOutcome::Failed(e.to_string()));
            match (held, outcome.failure()) {
                (true, None) => {
                    held = false;
                    wait = base;
                    report(None);
                    health.release_pod_network(PodNetworkHold::BridgeFilter);
                    log::info(
                        "netpol",
                        "pod_network_released",
                        format!("node={node} bridge={outcome:?}"),
                    );
                }
                (false, Some(why)) => {
                    held = true;
                    report(Some(why));
                    hold_bridge(&node, why, &health);
                }
                (true, Some(_)) => wait = wait.saturating_mul(2).min(BRIDGE_RETRY_MAX.max(base)),
                (false, None) => {}
            }
        }
    }))
}

/// The controller's precondition reason for a failed bridge prerequisite.
#[must_use]
pub fn bridge_precondition(why: &str) -> String {
    format!("bridged pod traffic is not filtered ({why}); fix: {BRIDGE_NF_FIX}")
}

/// Holds new pod networks and logs why, with both fixes.
fn hold_bridge(node: &str, why: &str, health: &NodeHealth) {
    log::error(
        "netpol",
        "pod_network_held",
        format!(
            "node={node} error={} impact={} fix={} or={}",
            log::quote_value(why),
            log::quote_value(
                "node NotReady, new pods get no network until bridged traffic is filtered"
            ),
            log::quote_value(BRIDGE_NF_FIX),
            log::quote_value("--network-policy=off when another CNI enforces NetworkPolicy")
        ),
    );
    health.hold_pod_network(PodNetworkHold::BridgeFilter);
}

/// This node's owner marker: stable across restarts (so a restarted agent
/// re-adopts its own table) and distinct per node (so a table another
/// node's agent left in a shared netns is refused, never taken over).
#[must_use]
pub fn netpol_owner_marker(node_name: &str) -> Vec<u8> {
    let node: String = node_name
        .chars()
        .filter(char::is_ascii_graphic)
        .take(96)
        .collect();
    format!("{NETPOL_OWNER_PREFIX}{node}").into_bytes()
}

/// Logs a warning when the CNI config directory or host interfaces show a
/// CNI that enforces NetworkPolicy itself.
fn warn_on_enforcing_cni(node: &str, conf_dir: &Path) {
    let names: Vec<String> = std::fs::read_dir(conf_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let ifaces: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let iface_refs: Vec<&str> = ifaces.iter().map(String::as_str).collect();
    if let Some(cni) = detect_enforcing_cni(names.iter().map(String::as_str), &iface_refs) {
        log::warn(
            "netpol",
            "enforcing_cni_detected",
            format!(
                "node={} cni={cni} hint={}",
                log::quote_value(node),
                log::quote_value(
                    "this CNI enforces NetworkPolicy itself; consider --network-policy=off"
                )
            ),
        );
    }
}

/// `--network-policy=off`: removes a table an earlier native run left.
async fn remove_stale_table(node: &str) -> Result<(), ServerError> {
    let res = tokio::task::spawn_blocking(|| {
        let backend = NetlinkNftBackend::open()?;
        NetpolApplier::remove_table(&backend)
    })
    .await
    .map_err(|e| err_server(format!("netpol cleanup task: {e}")))?;
    match res {
        Ok(true) => log::info(
            "netpol",
            "stale_table_removed",
            format!("node={} table={NETPOL_TABLE}", log::quote_value(node)),
        ),
        Ok(false) => {}
        Err(e) => log::warn(
            "netpol",
            "stale_table_kept",
            format!(
                "node={} error={}",
                log::quote_value(node),
                log::quote_value(&e.to_string())
            ),
        ),
    }
    Ok(())
}

/// Ensures the `br_netfilter` precondition (host netns) and logs an error
/// naming the fix when it cannot be ensured.
fn ensure_bridge_netfilter(node: &str, conf_dir: &Path) -> BridgeNfOutcome {
    let outcome = bridge_nf::ensure(&mut SysBridgeHost::new(conf_dir));
    match &outcome {
        BridgeNfOutcome::Failed(why) => log::error(
            "netpol",
            "bridge_netfilter_unavailable",
            format!(
                "node={} error={} impact={} fix={}",
                log::quote_value(node),
                log::quote_value(why),
                log::quote_value("same-node bridged pod traffic is NOT enforced"),
                log::quote_value(BRIDGE_NF_FIX)
            ),
        ),
        BridgeNfOutcome::Enabled { loaded_module } => log::info(
            "netpol",
            "bridge_netfilter_enabled",
            format!(
                "node={} loaded_module={loaded_module}",
                log::quote_value(node)
            ),
        ),
        BridgeNfOutcome::NotNeeded | BridgeNfOutcome::AlreadyEnabled => {}
    }
    outcome
}

/// Starts enforcement per `config.network_policy` (`None` for `off`) and
/// waits for the first sync, bounded by `deadline`.
///
/// # Errors
/// Ownership/backend failures, the controller exiting before its first
/// sync, or the deadline passing.
pub(crate) async fn start_netpol<C: RkClient + Clone + 'static>(
    config: &ServerConfig,
    client: &C,
    deadline: tokio::time::Instant,
) -> Result<Option<NetpolRuntime>, ServerError> {
    let node = config.node_name.as_str();
    if config.network_policy == NetworkPolicyMode::Off {
        remove_stale_table(node).await?;
        return Ok(None);
    }
    warn_on_enforcing_cni(node, &config.cni.conf_dir);
    let bridge = ensure_bridge_netfilter(node, &config.cni.conf_dir);
    let ownership = TableOwnership::acquire(NETPOL_TABLE)
        .map_err(|e| err_server(format!("netpol table ownership: {e}")))?;
    let backend = NetlinkNftBackend::open()
        .map_err(|e| err_server(format!("netpol netlink backend: {e}")))?;
    let mut cfg = NetpolControllerConfig::for_node(node);
    let configured = server_gate_cidrs(config);
    cfg.extra_gate_cidrs.clone_from(&configured);
    // Exported on the server's `/metrics` (joined agents serve none).
    let ctl = NetpolController::new(cfg, backend, netpol_owner_marker(node))
        .map_err(|e| err_server(format!("netpol controller: {e}")))?
        .with_metrics(rk_metrics::global().proxy())
        .with_precondition_reason(bridge.failure().map(bridge_precondition));
    let handle = ctl.handle();
    let degraded = handle.degraded_watch();
    let coverage = handle.gate_coverage_watch();
    let stop = ShutdownController::new();
    let sig = stop.signal();
    let node_reads = node_cidrs_reads(client.clone(), node);
    let client = client.clone();
    let task = tokio::spawn(async move {
        let factory = SharedInformerFactory::new(client);
        Box::pin(ctl.run(&factory, sig)).await
    });
    let rt = NetpolRuntime {
        stop,
        task,
        degraded,
        coverage,
        handle: handle.clone(),
        bridge: bridge.clone(),
        conf_dir: config.cni.conf_dir.clone(),
        bridge_watch: None,
        gate: ServerGate::new(handle.clone(), configured, node_reads),
        _ownership: ownership,
    };
    tokio::select! {
        () = tokio::time::sleep_until(deadline) => {
            stop_netpol(rt).await;
            Err(err_server("timed out waiting for the first NetworkPolicy sync"))
        }
        ok = handle.wait_synced() => if ok {
            if bridge.failure().is_some() {
                log::error(
                    "netpol",
                    "started_degraded",
                    format!(
                        "node={} mode=native pod_network=held-until-bridge-filtering hint={}",
                        log::quote_value(node),
                        log::quote_value(BRIDGE_NF_FIX)
                    ),
                );
            } else {
                log::info("netpol", "started", format!("node={} mode=native", log::quote_value(node)));
            }
            Ok(Some(rt))
        } else {
            let detail = match rt.task.await {
                Ok(Err(e)) => e.to_string(),
                Ok(Ok(())) => "exited".to_owned(),
                Err(e) => e.to_string(),
            };
            Err(err_server(format!("NetworkPolicy controller failed before its first sync: {detail}")))
        },
    }
}

/// Stops the controller; the table stays (fail-closed).
pub(crate) async fn stop_netpol(mut rt: NetpolRuntime) {
    if let Some(w) = rt.bridge_watch.take() {
        w.stop().await;
    }
    rt.stop.shutdown();
    match rt.task.await {
        Ok(Ok(())) => log::info("netpol", "stopped", "table=kept"),
        Ok(Err(e)) => log::error(
            "netpol",
            "stop_failed",
            format!("error={}", log::quote_value(&e.to_string())),
        ),
        Err(e) => log::error(
            "netpol",
            "stop_failed",
            format!("error={}", log::quote_value(&e.to_string())),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_marker_is_stable_per_node_and_valid() {
        let a = netpol_owner_marker("node-1");
        assert_eq!(a, netpol_owner_marker("node-1"));
        assert_ne!(a, netpol_owner_marker("node-2"));
        assert!(a.starts_with(NETPOL_OWNER_PREFIX.as_bytes()));
        let fake = rk_proxy::rk_proxy_nft::FakeNftBackend::new();
        assert!(NetpolApplier::new(fake, netpol_owner_marker(&"n".repeat(500))).is_ok());
    }

    /// F-191: the node condition follows the controller's degraded watch
    /// both ways, and the bridge ends with the controller.
    #[tokio::test]
    async fn node_health_follows_the_degraded_watch() {
        let health = Arc::new(NodeHealth::default());
        let (tx, rx) = watch::channel(None);
        let task = follow_degraded("n", rx, &health);
        let wait = |want: bool| {
            let health = Arc::clone(&health);
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while health.snapshot().netpol_degraded != want {
                        health.changed().await;
                    }
                })
                .await
                .expect("health follows the watch");
            }
        };
        tx.send_replace(Some("cutover too large".to_owned()));
        wait(true).await;
        tx.send_replace(None);
        wait(false).await;
        tx.send_replace(Some("again".to_owned()));
        wait(true).await;
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("bridge ends with the controller")
            .expect("join");
        assert!(health.snapshot().netpol_degraded, "last state kept");
    }

    /// F-247: stale objects appearing are a `WARN` (once, not per count
    /// change) and their reclaim an `INFO`.
    #[tokio::test]
    async fn stale_objects_are_logged_when_they_appear_and_when_reclaimed() {
        let node = "f247-stale-objects-node";
        let mine = |since: u64| {
            log::entries_since(since)
                .into_iter()
                .filter(|e| e.component == "netpol" && e.detail.contains(node))
                .map(|e| (e.level, e.event, e.detail))
                .collect::<Vec<_>>()
        };
        let mark = log::cursor();
        let (tx, rx) = watch::channel(0u64);
        let task = follow_stale_objects(node, rx);
        tx.send_replace(7);
        eventually("the WARN", || !mine(mark).is_empty()).await;
        tx.send_replace(3);
        tx.send_replace(0);
        eventually("the INFO", || mine(mark).len() >= 2).await;
        drop(tx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("ends with the controller")
            .expect("join");
        let got = mine(mark);
        let [warn, info] = got.as_slice() else {
            panic!("one WARN and one INFO: {got:?}");
        };
        assert_eq!(
            (warn.0, warn.1),
            (log::LogLevel::Warn, "stale_objects"),
            "stale objects appearing must be a WARN: {got:?}"
        );
        assert!(warn.2.contains("objects=7"), "{got:?}");
        assert_eq!(
            (info.0, info.1),
            (log::LogLevel::Info, "stale_objects_reclaimed"),
            "{got:?}"
        );
    }

    async fn eventually(what: &str, cond: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"));
    }

    fn switch_probe() -> (
        BridgeProbe,
        Arc<std::sync::atomic::AtomicBool>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let ok = Arc::new(AtomicBool::new(false));
        let tries = Arc::new(AtomicUsize::new(0));
        let (o, t) = (Arc::clone(&ok), Arc::clone(&tries));
        let probe: BridgeProbe = Arc::new(move || {
            t.fetch_add(1, Ordering::SeqCst);
            if o.load(Ordering::SeqCst) {
                BridgeNfOutcome::AlreadyEnabled
            } else {
                BridgeNfOutcome::Failed("br_netfilter missing".to_owned())
            }
        });
        (probe, ok, tries)
    }

    /// F-208: a failed bridge prerequisite holds new pod networks until a
    /// retry succeeds; a met one holds nothing.
    #[tokio::test]
    async fn a_failed_bridge_prerequisite_holds_pod_networks_until_a_retry_succeeds() {
        use std::sync::atomic::Ordering;
        let health = Arc::new(NodeHealth::default());
        let (probe, ok, tries) = switch_probe();
        let first = BridgeNfOutcome::Failed("br_netfilter missing".to_owned());
        let ms = Duration::from_millis(1);
        let _watch = watch_bridge_filtering(
            "n",
            &first,
            probe,
            &health,
            None,
            ms,
            Duration::from_secs(3600),
        );
        assert!(health.snapshot().pod_network_held(), "held from the start");
        eventually("two failed retries", || tries.load(Ordering::SeqCst) >= 2).await;
        assert!(health.snapshot().pod_network_held());
        ok.store(true, Ordering::SeqCst);
        eventually("released", || !health.snapshot().pod_network_held()).await;
    }

    /// F-208 r2: a met prerequisite is re-checked: losing it later holds
    /// new pod networks again (and recovering releases them); the watch is
    /// owned, so stopping it stops the re-checks.
    #[tokio::test]
    async fn the_bridge_prerequisite_is_rechecked_after_release_until_the_watch_stops() {
        use std::sync::atomic::Ordering;
        let health = Arc::new(NodeHealth::default());
        let (probe, ok, tries) = switch_probe();
        ok.store(true, Ordering::SeqCst);
        let ms = Duration::from_millis(1);
        let watch = watch_bridge_filtering(
            "n",
            &BridgeNfOutcome::AlreadyEnabled,
            probe,
            &health,
            None,
            ms,
            ms,
        );
        assert!(!health.snapshot().pod_network_held(), "met at start");
        eventually("re-checked", || tries.load(Ordering::SeqCst) >= 2).await;
        ok.store(false, Ordering::SeqCst);
        eventually("held again", || health.snapshot().pod_network_held()).await;
        ok.store(true, Ordering::SeqCst);
        eventually("released again", || !health.snapshot().pod_network_held()).await;

        watch.stop().await;
        // A probe already queued on the blocking pool may still finish.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let after = tries.load(Ordering::SeqCst);
        ok.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(tries.load(Ordering::SeqCst), after, "no probe after stop");
        assert!(!health.snapshot().pod_network_held());
    }

    /// A controller on a fake backend (never run): its precondition and
    /// degraded watch are live without a sync.
    fn fake_netpol(failed: bool) -> NetpolHandle {
        let fake = Arc::new(rk_proxy::rk_proxy_nft::FakeNftBackend::new());
        let ctl = NetpolController::new(
            NetpolControllerConfig::for_node("n"),
            fake,
            netpol_owner_marker("n"),
        )
        .unwrap_or_else(|e| panic!("{e}"))
        .with_precondition_reason(failed.then(|| bridge_precondition("br_netfilter missing")));
        ctl.handle()
    }

    /// F-229 (a): degraded at start because the bridge prerequisite failed;
    /// once a retry meets it, `NetworkPolicyDegraded` clears (it was a
    /// startup snapshot: it stayed for the process lifetime).
    #[tokio::test]
    async fn the_degraded_condition_clears_when_the_bridge_prerequisite_recovers() {
        use std::sync::atomic::Ordering;
        let health = Arc::new(NodeHealth::default());
        let netpol = fake_netpol(true);
        let _follow = follow_degraded("n", netpol.degraded_watch(), &health);
        eventually("degraded at start", || health.snapshot().netpol_degraded).await;
        let (probe, ok, _) = switch_probe();
        let first = BridgeNfOutcome::Failed("br_netfilter missing".to_owned());
        let ms = Duration::from_millis(1);
        let _watch = watch_bridge_filtering(
            "n",
            &first,
            probe,
            &health,
            Some(netpol.clone()),
            ms,
            Duration::from_secs(3600),
        );
        ok.store(true, Ordering::SeqCst);
        eventually("released", || !health.snapshot().pod_network_held()).await;
        eventually("condition cleared", || !health.snapshot().netpol_degraded).await;
        assert_eq!(*netpol.degraded_watch().borrow(), None);
        assert!(!netpol.stats().degraded);
    }

    /// F-229 (b): healthy at start; the prerequisite breaks later (a
    /// re-check fails), so `NetworkPolicyDegraded` sets with the reason, and
    /// clears again when it recovers.
    #[tokio::test]
    async fn the_degraded_condition_sets_when_the_bridge_prerequisite_breaks_later() {
        use std::sync::atomic::Ordering;
        let health = Arc::new(NodeHealth::default());
        let netpol = fake_netpol(false);
        let _follow = follow_degraded("n", netpol.degraded_watch(), &health);
        let (probe, ok, tries) = switch_probe();
        ok.store(true, Ordering::SeqCst);
        let ms = Duration::from_millis(1);
        let _watch = watch_bridge_filtering(
            "n",
            &BridgeNfOutcome::AlreadyEnabled,
            probe,
            &health,
            Some(netpol.clone()),
            ms,
            ms,
        );
        eventually("re-checked", || tries.load(Ordering::SeqCst) >= 2).await;
        assert!(!health.snapshot().netpol_degraded, "healthy at start");
        ok.store(false, Ordering::SeqCst);
        eventually("condition set", || health.snapshot().netpol_degraded).await;
        let why = netpol.degraded_watch().borrow().clone().unwrap_or_default();
        assert!(
            why.contains("br_netfilter missing") && why.contains("modprobe br_netfilter"),
            "{why}"
        );
        assert!(netpol.stats().degraded);
        ok.store(true, Ordering::SeqCst);
        eventually("condition cleared again", || {
            !health.snapshot().netpol_degraded
        })
        .await;
    }

    /// [`GateTarget`] whose syncs the test acknowledges (`applied`: what
    /// the last sync programmed; every requested gate is recorded).
    #[derive(Clone)]
    struct FakeGate {
        requested: Arc<std::sync::Mutex<Vec<Vec<Cidr>>>>,
        applied: Arc<watch::Sender<Vec<Cidr>>>,
    }

    impl GateTarget for FakeGate {
        fn set_gate(&self, gate: Vec<Cidr>) {
            if let Ok(mut r) = self.requested.lock() {
                r.push(gate);
            }
        }

        fn gate_applied(&self, gate: &[Cidr]) -> impl Future<Output = bool> + Send {
            let mut rx = self.applied.subscribe();
            let want = gate.to_vec();
            async move { rx.wait_for(|g| *g == want).await.is_ok() }
        }
    }

    fn gate_held(health: &NodeHealth) -> bool {
        let holds = health.snapshot().pod_network_holds;
        holds.contains(PodNetworkHold::NetpolGate)
            || holds.contains(PodNetworkHold::NetpolGateFamilies)
    }

    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !cond() {
            assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// F-255 (audit2 r2): every learner [`ServerGate`] spawns reads the
    /// Node through its own watch, whose first read is the current state;
    /// a learner re-spawned on a reused watch would wait for a podCIDR
    /// change that never comes (they are immutable) and hold forever.
    #[tokio::test]
    async fn a_respawned_server_gate_learner_reads_the_current_node() {
        use rk_client_api::{ContentFormat, CreateOptions, mock::MockClient};
        let mock = MockClient::with_format(ContentFormat::Json);
        let mut node = rk_api_core::core_v1::Node::default();
        node.metadata.name = "server".to_owned();
        node.spec.pod_cidrs = vec!["10.42.3.0/24".to_owned()];
        mock.create_typed(
            &RequestContext::new(Identity::new("test-admin")),
            &rk_kubelet::api::Typed(node),
            &CreateOptions::default(),
        )
        .await
        .expect("create node");
        let configured = vec![Cidr::parse("10.42.0.0/16").expect("v4")];
        let gate = FakeGate {
            requested: Arc::default(),
            applied: Arc::new(watch::channel(configured.clone()).0),
        };
        let mut server_gate = ServerGate::new(gate, configured, node_cidrs_reads(mock, "server"));
        let health = Arc::new(NodeHealth::default());
        let stop = ShutdownController::new();
        server_gate.hold_until_families_gated("server", &health, stop.signal());
        until("the first learner releases the hold", || {
            !gate_held(&health)
        })
        .await;
        server_gate.hold_until_families_gated("server", &health, stop.signal());
        until(
            "a re-spawned learner must release the hold from the Node's current state",
            || !gate_held(&health),
        )
        .await;
        stop.shutdown();
    }

    /// F-245 slice 2 (rc7 Astra RC7-04): the embedded enforcer's gate is the
    /// server's IPv4 `--pod-cidr` only, so its first sync covers IPv4 only.
    /// On a dual-stack server Node, new pod networks are held from before
    /// the kubelet starts, through the Node not being registered yet and the
    /// interval before the sync that adds the Node's IPv6 range, and
    /// released only once that sync programmed both families.
    #[tokio::test]
    async fn the_embedded_enforcer_holds_pod_networks_until_the_nodes_ipv6_range_is_gated() {
        let mut config = ServerConfig::for_tests("/nonexistent");
        config.pod_cidr = crate::config::Ipv4Cidr {
            addr: std::net::Ipv4Addr::new(10, 42, 0, 0),
            prefix: 16,
        };
        let configured = server_gate_cidrs(&config);
        let v4 = Cidr::parse("10.42.0.0/16").expect("v4");
        let v6 = Cidr::parse("fd00:42:7::/64").expect("v6");
        assert_eq!(configured, [v4], "the server's gate is its --pod-cidr");

        let node: Arc<std::sync::Mutex<Option<Vec<Cidr>>>> = Arc::default();
        // F-255: `read` returns the current podCIDRs first (and after a
        // failed read), then only once they changed (NodeCidrsWatch).
        let reads: NodeCidrsReads = {
            let node = Arc::clone(&node);
            Arc::new(move || -> NodeCidrsRead {
                let node = Arc::clone(&node);
                let last: Arc<std::sync::Mutex<Option<Vec<Cidr>>>> = Arc::default();
                Arc::new(move || {
                    let (node, last) = (Arc::clone(&node), Arc::clone(&last));
                    Box::pin(async move {
                        loop {
                            let now = node.lock().ok().and_then(|c| c.clone());
                            if let Ok(mut prev) = last.lock() {
                                if prev.is_none() || *prev != now {
                                    prev.clone_from(&now);
                                    return now;
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    })
                })
            })
        };
        // The first sync (awaited by start_netpol) applied IPv4 only.
        let gate = FakeGate {
            requested: Arc::default(),
            applied: Arc::new(watch::channel(configured.clone()).0),
        };
        let mut server_gate = ServerGate::new(gate.clone(), configured, reads);
        let health = Arc::new(NodeHealth::default());
        let stop = ShutdownController::new();
        server_gate.hold_until_families_gated("server", &health, stop.signal());
        assert!(
            gate_held(&health),
            "new pod networks must be held before the kubelet starts"
        );
        tokio::time::sleep(crate::netpol_gate::NETPOL_GATE_FIRST_RETRY * 3).await;
        assert!(gate_held(&health), "held while the Node is not registered");

        if let Ok(mut c) = node.lock() {
            *c = Some(vec![Cidr::parse("10.42.3.0/24").expect("node v4"), v6]);
        }
        let both = vec![v4, v6];
        until("the Node's IPv6 range is requested", || {
            gate.requested
                .lock()
                .ok()
                .and_then(|r| r.last().cloned())
                .as_ref()
                == Some(&both)
        })
        .await;
        tokio::time::sleep(crate::netpol_gate::NETPOL_GATE_FIRST_RETRY * 3).await;
        assert!(
            gate_held(&health),
            "held in the interval before the sync that adds IPv6"
        );
        gate.applied.send_replace(both);
        until("released once both families are gated", || {
            !gate_held(&health)
        })
        .await;
        stop.shutdown();
    }
}
