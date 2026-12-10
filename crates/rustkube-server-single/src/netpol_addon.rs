//! Native NetworkPolicy enforcement add-on (`--network-policy=native|off`).
//!
//! * `native` (the default): ensures the `br_netfilter` precondition for bridged CNIs
//!   ([`rk_proxy::bridge_nf`]; when it cannot, F-208: new pod networks are
//!   held and the node is `Ready=False` while it is retried, see
//!   [`hold_until_bridge_filtering`]), an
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
//!
//! A warning is logged when a NetworkPolicy-enforcing CNI (Cilium, Calico)
//! is detected, so operators can pick `off`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rk_client_api::RkClient;
use rk_informer::{SharedInformerFactory, ShutdownController};
use rk_kubelet::node::NodeHealth;
use rk_proxy::bridge_nf::{self, BRIDGE_NF_FIX, BridgeNfOutcome, SysBridgeHost};
use rk_proxy::netpol::detect_enforcing_cni;
use rk_proxy::rk_netpol::Cidr;
use rk_proxy::rk_netpol_nft::{NETPOL_OWNER_PREFIX, NETPOL_TABLE, NetpolApplier};
use rk_proxy::rk_proxy_nft::{NetlinkNftBackend, TableOwnership};
use rk_proxy::{NetpolController, NetpolControllerConfig, NetworkPolicyMode};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::ServerConfig;
use crate::error::{ServerError, err_server};
use crate::log;

/// A running native NetworkPolicy controller.
pub(crate) struct NetpolRuntime {
    stop: ShutdownController,
    task: JoinHandle<Result<(), rk_proxy::ProxyError>>,
    degraded: watch::Receiver<Option<String>>,
    /// The bridge prerequisite at start (F-208) and where to retry it.
    bridge: BridgeNfOutcome,
    conf_dir: PathBuf,
    _ownership: TableOwnership,
}

impl NetpolRuntime {
    /// Reports this controller's degraded state on the kubelet's node
    /// conditions ([`follow_degraded`]) until the controller exits.
    pub(crate) fn report_degraded(&self, node: &str, health: &Arc<NodeHealth>) {
        drop(follow_degraded(node, self.degraded.clone(), health));
    }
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
    /// F-208: holds the kubelet's new pod networks while the bridge
    /// prerequisite failed at start, retrying it until enforcement covers
    /// bridged traffic ([`hold_until_bridge_filtering`]).
    pub(crate) fn hold_pod_network(&self, node: &str, health: &Arc<NodeHealth>) {
        let conf_dir = self.conf_dir.clone();
        let probe: BridgeProbe =
            Arc::new(move || bridge_nf::ensure(&mut SysBridgeHost::new(conf_dir.clone())));
        drop(hold_until_bridge_filtering(
            node,
            &self.bridge,
            probe,
            health,
            BRIDGE_RETRY_BASE,
        ));
    }
}

/// Re-runs the bridge prerequisite ([`bridge_nf::ensure`] on the enforcer's
/// host or netns).
pub type BridgeProbe = Arc<dyn Fn() -> BridgeNfOutcome + Send + Sync>;

/// First wait of [`hold_until_bridge_filtering`] (doubling, capped at
/// [`BRIDGE_RETRY_MAX`]).
pub const BRIDGE_RETRY_BASE: Duration = Duration::from_secs(1);
/// Longest wait between two bridge prerequisite attempts.
pub const BRIDGE_RETRY_MAX: Duration = Duration::from_secs(60);

/// F-208: when native NetworkPolicy owns this node's policy but `first`
/// (the bridge prerequisite) failed, bridged pod-to-pod traffic would pass
/// unfiltered. New pod networks are held instead (`health`'s
/// `pod_network_held`: `Ready=False`, no CNI `ADD`) and `probe` is retried
/// with back-off from `base` until it succeeds, which releases them.
/// `None` when nothing is held.
pub fn hold_until_bridge_filtering(
    node: &str,
    first: &BridgeNfOutcome,
    probe: BridgeProbe,
    health: &Arc<NodeHealth>,
    base: Duration,
) -> Option<JoinHandle<()>> {
    let why = first.failure()?;
    let node = log::quote_value(node);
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
    health.set_pod_network_held(true);
    let health = Arc::clone(health);
    Some(tokio::spawn(async move {
        let mut wait = base;
        loop {
            tokio::time::sleep(wait).await;
            let p = Arc::clone(&probe);
            let outcome = tokio::task::spawn_blocking(move || p())
                .await
                .unwrap_or_else(|e| BridgeNfOutcome::Failed(e.to_string()));
            if outcome.failure().is_none() {
                health.set_pod_network_held(false);
                log::info(
                    "netpol",
                    "pod_network_released",
                    format!("node={node} bridge={outcome:?}"),
                );
                return;
            }
            wait = wait.saturating_mul(2).min(BRIDGE_RETRY_MAX.max(base));
        }
    }))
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
    let pc = config.pod_cidr;
    cfg.extra_gate_cidrs
        .extend(Cidr::new(IpAddr::V4(pc.addr), pc.prefix));
    // Exported on the server's `/metrics` (joined agents serve none).
    let ctl = NetpolController::new(cfg, backend, netpol_owner_marker(node))
        .map_err(|e| err_server(format!("netpol controller: {e}")))?
        .with_metrics(rk_metrics::global().proxy())
        .with_precondition_failure(bridge.failure().is_some());
    let handle = ctl.handle();
    let degraded = handle.degraded_watch();
    let stop = ShutdownController::new();
    let sig = stop.signal();
    let client = client.clone();
    let task = tokio::spawn(async move {
        let factory = SharedInformerFactory::new(client);
        Box::pin(ctl.run(&factory, sig)).await
    });
    let rt = NetpolRuntime {
        stop,
        task,
        degraded,
        bridge: bridge.clone(),
        conf_dir: config.cni.conf_dir.clone(),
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
pub(crate) async fn stop_netpol(rt: NetpolRuntime) {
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

    /// F-208: a failed bridge prerequisite holds new pod networks until a
    /// retry succeeds; a met one holds nothing.
    #[tokio::test]
    async fn a_failed_bridge_prerequisite_holds_pod_networks_until_a_retry_succeeds() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let health = Arc::new(NodeHealth::default());
        let ok: BridgeProbe = Arc::new(|| BridgeNfOutcome::AlreadyEnabled);
        assert!(
            hold_until_bridge_filtering(
                "n",
                &BridgeNfOutcome::NotNeeded,
                ok,
                &health,
                Duration::ZERO
            )
            .is_none()
        );
        assert!(!health.snapshot().pod_network_held);

        let tries = Arc::new(AtomicUsize::new(0));
        let t = Arc::clone(&tries);
        let probe: BridgeProbe = Arc::new(move || {
            if t.fetch_add(1, Ordering::SeqCst) < 2 {
                BridgeNfOutcome::Failed("br_netfilter missing".to_owned())
            } else {
                BridgeNfOutcome::Enabled {
                    loaded_module: true,
                }
            }
        });
        let first = BridgeNfOutcome::Failed("br_netfilter missing".to_owned());
        let task =
            hold_until_bridge_filtering("n", &first, probe, &health, Duration::from_millis(1))
                .expect("held");
        assert!(health.snapshot().pod_network_held, "held from the start");
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("released after the retries")
            .expect("join");
        assert!(!health.snapshot().pod_network_held);
        assert_eq!(tries.load(Ordering::SeqCst), 3);
    }
}
