//! Shared lifecycle of the in-process cluster add-ons: the Phase-1
//! `rk-controller-manager` core controllers and the `rk-proxy` nftables
//! Service proxy.
//!
//! Healthy startup, degraded-boot repair, and [`crate::server::ServerHandle`]
//! shutdown all go through [`Addons::start`] / [`Addons::stop`], so a
//! repaired degraded boot can never flip `/readyz` to `200` without the
//! controllers and the Service proxy running.
//!
//! RC16FC-07: what a stop does with the owned `inet` table follows what it
//! does with the pods ([`ProxyTableOnStop`]). A default stop, restart or
//! upgrade detaches the managed runtime and every pod keeps running, so the
//! table stays programmed: Service and ClusterIP traffic keeps flowing
//! while no server runs, and the next start re-adopts it under the node's
//! persisted owner marker and reconciles it with a blue/green generation
//! cutover (never a flush). Only a stop that also tears every pod down
//! (`--stop-runtime-on-exit`, a dead runtime anchor, a node shutdown)
//! removes it; `rustkube uninstall` deletes every `rustkube_*` table.
//!
//! Teardown contract ([`teardown_owned_table`]): exclusive ownership of the
//! `(netns, table)` pair ([`TableOwnership`]) is taken **before** the proxy
//! can create its table and held until teardown; `DeleteTable` is issued
//! only through the applier the proxy run loop itself programmed the table
//! with, and only under that ownership. A fresh applier is never constructed
//! to delete a table this instance did not establish; foreign tables are
//! never touched. R6 P1-3: only an `ENOENT` from the generation-pinned
//! `DeleteTable` itself (issued after the live owner probe verified our
//! marker) counts as an already-absent table; an `ENOENT` from the
//! generation read or the owner probe is a real teardown error.
//! The run loop hands that applier back on every exit, error or not
//! ([`rk_proxy::ProxyRunOutcome`]), and [`finish_proxy_run`] (when asked to
//! remove the table) deletes it **before** the run error is propagated.
//!
//! R6 P1-2: the proxy's table owner marker is a stable per-node marker
//! persisted under `--data-dir` ([`crate::proxy_owner`]) before the table can
//! be created, so a restart after a crash re-adopts the table its
//! predecessor left behind instead of refusing it as foreign.

use rk_controller_manager::ManagerHandle;
use rk_informer::ShutdownSignal;
use rk_proxy::rk_proxy_nft::{
    NftBackend, NftError, OwnedTeardown, ProxyNftApplier, TableOwnership,
};

use rk_raft_store::RaftStore;

use crate::audit::AuditingLoopback;
use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::log;
use crate::storage_protection::{StorageProtectionHandle, start_storage_protection_controllers};
use crate::store::ControlPlaneStore;
use crate::volume_controllers::{
    StorageSnapshotSlot, VolumeControllersHandle, start_volume_controllers,
};

#[cfg(target_os = "linux")]
use crate::config::RuntimeMode;
#[cfg(target_os = "linux")]
use crate::error::{ErrorCode, err_cancelled, err_server};
#[cfg(target_os = "linux")]
use crate::kubelet_env::{NodeNftBackend, open_node_netlink_proxy};
#[cfg(target_os = "linux")]
use rk_informer::{InformerConfig, SharedInformerFactory, ShutdownController};
#[cfg(target_os = "linux")]
use rk_proxy::{ProxyControllerConfig, ProxyErrorKind, ProxyHandle, ProxyRunOutcome};
#[cfg(target_os = "linux")]
use tokio::task::JoinHandle;

/// What [`Addons::stop`] does with the proxy's owned `inet` table
/// (RC16FC-07).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProxyTableOnStop {
    /// Leave it programmed: the pods keep running (detached runtime, or a
    /// startup that failed before it owned them), so their Service traffic
    /// must keep its DNAT until the next start re-adopts and reconciles
    /// the table without a flush window.
    ///
    /// RC16FC-07-R4-5, R5-4: starting an **older release** (or K3s) over a
    /// kept table is unsupported: it may neither adopt the table (with the
    /// proxy disabled it keeps translating) nor reconcile the UDP flows this
    /// release translated. The supported rollback is this release's
    /// `rustkube uninstall --keep-data`, which deletes the table and the UDP
    /// conntrack entries it translated (`rustkube::uninstall`), **then a host
    /// reboot**, which clears whatever no table names any more (a proxy
    /// retired earlier, a failed cleanup), then the older release.
    Keep,
    /// Delete it (ownership-gated, through the programming applier): every
    /// pod is being torn down with this stop.
    Remove,
}

impl ProxyTableOnStop {
    /// [`Self::Remove`] only for a stop that tears every pod down
    /// (`--stop-runtime-on-exit`, a dead runtime anchor, a node shutdown);
    /// a default stop, restart or upgrade keeps the table.
    #[must_use]
    pub(crate) const fn for_stop(tears_down_pods: bool) -> Self {
        if tears_down_pods {
            Self::Remove
        } else {
            Self::Keep
        }
    }
}

/// Running add-ons; [`Addons::none`] when nothing is enabled or started.
pub(crate) struct Addons<S: ControlPlaneStore = RaftStore>
where
    S::Watch: 'static,
{
    controller_mgr: Option<Box<ManagerHandle>>,
    storage_protection: Option<Box<StorageProtectionHandle<S::RuntimeClient>>>,
    volume_controllers: Option<Box<VolumeControllersHandle<S::RuntimeClient>>>,
    storage_snapshot: StorageSnapshotSlot,
    #[cfg(target_os = "linux")]
    proxy: Option<Box<ProxyRuntime>>,
    #[cfg(target_os = "linux")]
    netpol: Option<Box<crate::netpol_addon::NetpolRuntime>>,
    /// This node's layer-2 load-balancer speaker (`--lb-mode=l2`).
    #[cfg(target_os = "linux")]
    lb_speaker: Option<LbSpeaker>,
}

impl<S: ControlPlaneStore> Default for Addons<S>
where
    S::Watch: 'static,
{
    fn default() -> Self {
        Self::none()
    }
}

/// A started `rk-proxy` with everything needed to stop it and remove its
/// owned table even when its run loop did not hand the applier back.
#[cfg(target_os = "linux")]
struct ProxyRuntime {
    handle: ProxyHandle,
    stop: ShutdownController,
    task: JoinHandle<ProxyRunOutcome<NodeNftBackend>>,
    /// Exclusive `(netns, table)` ownership, held from before the table can
    /// exist until teardown finished.
    ownership: TableOwnership,
    /// Node-local kube-proxy self-check URLs (`/healthz` :10256, `/proxyMode`
    /// :10249), when their fixed ports could be bound.
    status_servers: Option<crate::kube_proxy_urls::KubeProxyStatusServers>,
}

impl<S: ControlPlaneStore> Addons<S>
where
    S::Watch: 'static,
{
    /// No add-ons running.
    pub(crate) fn none() -> Self {
        Self {
            controller_mgr: None,
            storage_protection: None,
            volume_controllers: None,
            storage_snapshot: StorageSnapshotSlot::new(),
            #[cfg(target_os = "linux")]
            proxy: None,
            #[cfg(target_os = "linux")]
            netpol: None,
            #[cfg(target_os = "linux")]
            lb_speaker: None,
        }
    }

    /// Attaches the shared storage snapshot slot used by the controller-manager
    /// metrics listener.
    pub(crate) fn with_storage_snapshot(mut self, slot: StorageSnapshotSlot) -> Self {
        self.storage_snapshot = slot;
        self
    }

    /// Whether an `rk-proxy` run is held (and so owns the table on stop).
    pub(crate) fn has_proxy(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.proxy.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Attach the local speaker before the kubelet's first lease renewal.
    #[cfg(target_os = "linux")]
    pub(crate) fn track_lb_speaker(&self, lease: &rk_kubelet::lease::LeaseController) {
        if let Some(speaker) = &self.lb_speaker {
            lease.track_l2_speaker(speaker.ready.clone(), speaker.every);
        }
    }

    /// Reports the NetworkPolicy controller's degraded state (F-191) on the
    /// in-process kubelet's `NetworkPolicyDegraded` node condition.
    pub(crate) fn report_netpol_degraded(
        &self,
        node: &str,
        health: &std::sync::Arc<rk_kubelet::node::NodeHealth>,
    ) {
        #[cfg(target_os = "linux")]
        if let Some(np) = &self.netpol {
            np.report_degraded(node, health);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (node, health);
    }

    /// F-208: holds the in-process kubelet's new pod networks while native
    /// NetworkPolicy cannot filter bridged traffic (retried, re-checked
    /// after release; the watch stops with [`Self::stop`]).
    pub(crate) fn hold_pod_network_until_netpol_verified(
        &mut self,
        node: &str,
        health: &std::sync::Arc<rk_kubelet::node::NodeHealth>,
    ) {
        #[cfg(target_os = "linux")]
        if let Some(np) = &mut self.netpol {
            np.hold_pod_network(node, health);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (node, health);
    }

    /// Live liveness flags for the running controller-manager tasks (core
    /// controller manager, storage-protection and volume controllers).
    pub(crate) fn controller_liveness(&self) -> Vec<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        let mut out = Vec::new();
        if let Some(cm) = &self.controller_mgr {
            out.push(cm.liveness());
        }
        if let Some(sp) = &self.storage_protection {
            out.push(sp.liveness());
        }
        if let Some(vc) = &self.volume_controllers {
            out.push(vc.liveness());
        }
        out
    }

    /// Starts the enabled add-ons: the core controller manager, then (with a
    /// real node runtime — `RuntimeMode::Rt`, or the opt-in `RuntimeMode::Cri`
    /// — on Linux) `rk-proxy`, waiting (bounded by
    /// `deadline`, cancellable via `cancel`) for its initial nftables sync.
    ///
    /// On error everything this call started is stopped again before
    /// returning ([`Self::stop_failed_start`]).
    ///
    /// # Errors
    /// [`ServerError`] if a component fails to start, the proxy exits or
    /// times out before its initial sync, or `cancel` fires.
    pub(crate) async fn start(
        config: &ServerConfig,
        loopback: &AuditingLoopback<S>,
        root_ca_pem: &str,
        hpa_metrics: Option<rk_controller_manager::podautoscaler::metrics::MetricsFetch>,
        storage_snapshot: StorageSnapshotSlot,
        cancel: &mut ShutdownSignal,
        deadline: tokio::time::Instant,
    ) -> Result<Self, ServerError> {
        let mut addons = Self::none().with_storage_snapshot(storage_snapshot);
        let runtime_client = S::wrap_runtime_client(loopback.clone());
        log::info("lb", "config", crate::lb::summary(&config.lb));
        if config.enable_controllers {
            match crate::server::start_core_controllers(
                config,
                &runtime_client,
                loopback.inner().pipeline(),
                root_ca_pem,
                hpa_metrics,
            ) {
                Ok(mgr) => {
                    let names: Vec<&str> = crate::authz::CORE_CONTROLLERS
                        .into_iter()
                        .map(rk_controller_manager::ControllerName::as_str)
                        .collect();
                    log::info(
                        "controller-manager",
                        "started",
                        format!("controllers={}", names.join(",")),
                    );
                    addons.controller_mgr = Some(Box::new(mgr));
                }
                Err(e) => {
                    log::error(
                        "controller-manager",
                        "start_failed",
                        format!("error={}", log::quote_value(&e.to_string())),
                    );
                    return Err(e);
                }
            }
            match start_storage_protection_controllers(&runtime_client) {
                Ok(h) => addons.storage_protection = Some(Box::new(h)),
                Err(e) => {
                    let _teardown =
                        Box::pin(addons.stop_failed_start(config.tears_down_pods_on_stop())).await;
                    return Err(e);
                }
            }
            match start_volume_controllers(&runtime_client) {
                Ok(h) => {
                    addons.storage_snapshot.set(h.metric_source());
                    addons.volume_controllers = Some(Box::new(h));
                }
                Err(e) => {
                    let _teardown =
                        Box::pin(addons.stop_failed_start(config.tears_down_pods_on_stop())).await;
                    return Err(e);
                }
            }
        }
        #[cfg(target_os = "linux")]
        if runs_proxy(config) {
            if let Err(e) = addons.start_proxy(config, loopback, cancel, deadline).await {
                log::error(
                    "rk-proxy",
                    "start_failed",
                    format!(
                        "node={} error={}",
                        log::quote_value(&config.node_name),
                        log::quote_value(&e.to_string())
                    ),
                );
                // Best effort: the startup error is the one worth reporting.
                let _teardown =
                    Box::pin(addons.stop_failed_start(config.tears_down_pods_on_stop())).await;
                return Err(e);
            }
            log::info(
                "rk-proxy",
                "started",
                format!("node={}", log::quote_value(&config.node_name)),
            );
        }
        #[cfg(target_os = "linux")]
        if !config.disable_agent && config.runtime != RuntimeMode::Fake {
            match crate::netpol_addon::start_netpol(config, loopback, deadline).await {
                Ok(rt) => addons.netpol = rt.map(Box::new),
                Err(e) => {
                    log::error(
                        "netpol",
                        "start_failed",
                        format!("error={}", log::quote_value(&e.to_string())),
                    );
                    let _teardown =
                        Box::pin(addons.stop_failed_start(config.tears_down_pods_on_stop())).await;
                    return Err(e);
                }
            }
        }
        #[cfg(target_os = "linux")]
        if !config.disable_agent
            && config.runtime != RuntimeMode::Fake
            && config.lb.mode == rk_lb::LbMode::L2
        {
            addons.lb_speaker = Some(start_lb_speaker(config, loopback)?);
        }
        #[cfg(not(target_os = "linux"))]
        let _unused = (cancel, deadline);
        Ok(addons)
    }

    /// [`Self::stop`] after a failed server start: the proxy's owned table
    /// is removed only when the server tears its pods down on stop
    /// (`tears_down_pods`: [`ServerConfig::tears_down_pods_on_stop`]); a
    /// failed restart leaves the Service traffic of the pods it detached
    /// from running.
    ///
    /// # Errors
    /// As [`Self::stop`].
    pub(crate) async fn stop_failed_start(self, tears_down_pods: bool) -> Result<(), ServerError> {
        Box::pin(self.stop(ProxyTableOnStop::for_stop(tears_down_pods))).await
    }

    #[cfg(target_os = "linux")]
    async fn start_proxy(
        &mut self,
        config: &ServerConfig,
        loopback: &AuditingLoopback<S>,
        cancel: &mut ShutdownSignal,
        deadline: tokio::time::Instant,
    ) -> Result<(), ServerError> {
        let proxy_cfg = proxy_controller_config(config);
        // Before any netlink write: a second live instance in this netns
        // (or any process holding the lock) makes startup fail here, never
        // share or later delete a table it did not create.
        let ownership = TableOwnership::acquire(&proxy_cfg.table_name)
            .map_err(|e| err_server(format!("rk-proxy table ownership: {e}")))?;
        let proxy = open_node_netlink_proxy(proxy_cfg)
            .map_err(|e| err_server(format!("start rk-proxy netlink backend: {e}")))?;
        // R6 P1-2: under the ownership lock and before the first sync can
        // create the table, adopt (or durably persist) the node's marker.
        let proxy = crate::proxy_owner::adopt_persisted_owner_marker(proxy, &config.data_dir)?;
        let handle = proxy.handle();
        let stop = ShutdownController::new();
        let sig = stop.signal();
        let client = S::wrap_runtime_client(loopback.clone());
        let task = tokio::spawn(async move {
            let factory = SharedInformerFactory::with_default_config(
                client,
                InformerConfig::new().with_strip_managed_fields(true),
            );
            Box::pin(proxy.run_retaining(&factory, sig)).await
        });
        let synced_handle = handle.clone();
        let status_servers =
            crate::kube_proxy_urls::KubeProxyStatusServers::start(config.proxy_mode.as_str())
                .await
                .ok();
        self.proxy = Some(Box::new(ProxyRuntime {
            handle,
            stop,
            task,
            ownership,
            status_servers,
        }));
        tokio::select! {
            () = cancel.cancelled() => Err(err_cancelled("startup cancelled during rk-proxy sync")),
            () = tokio::time::sleep_until(deadline) => Err(err_server("timed out waiting for rk-proxy initial nftables sync").with_code(ErrorCode::ProxyNotSynced)),
            ok = synced_handle.wait_synced() => if ok {
                Ok(())
            } else {
                Err(err_server("rk-proxy exited before initial nftables sync").with_code(ErrorCode::ProxyNotSynced))
            },
        }
    }

    /// Stops the controller manager, then stops `rk-proxy`. With
    /// [`ProxyTableOnStop::Remove`] its owned nftables table is deleted
    /// through the applier its run loop returned, under the held
    /// [`TableOwnership`] ([`finish_proxy_run`]) — also when the run loop
    /// itself failed, whose error is reported only after the delete; with
    /// [`ProxyTableOnStop::Keep`] the table stays programmed for the pods
    /// that keep running. The NetworkPolicy table is never deleted here
    /// (fail-closed).
    ///
    /// # Errors
    /// [`ServerError`] if the run loop failed or, with
    /// [`ProxyTableOnStop::Remove`], the owned table could not be removed
    /// or the run loop lost its applier (the table is then left in place,
    /// never deleted through a fresh applier).
    pub(crate) async fn stop(mut self, on_stop: ProxyTableOnStop) -> Result<(), ServerError> {
        if let Some(vc) = self.volume_controllers.take() {
            self.storage_snapshot.clear();
            Box::pin(vc.shutdown()).await;
        }
        if let Some(sp) = self.storage_protection.take() {
            Box::pin(sp.shutdown()).await;
        }
        if let Some(mgr) = self.controller_mgr.take() {
            let _report = Box::pin(mgr.shutdown()).await;
            log::info("controller-manager", "stopped", "");
        }
        #[cfg(target_os = "linux")]
        if let Some(speaker) = self.lb_speaker.take() {
            speaker.stop.shutdown();
            let _joined = speaker.task.await;
        }
        #[cfg(target_os = "linux")]
        if let Some(np) = self.netpol.take() {
            crate::netpol_addon::stop_netpol(*np).await;
        }
        #[cfg(target_os = "linux")]
        if let Some(p) = self.proxy.take() {
            let ProxyRuntime {
                handle,
                stop,
                task,
                ownership,
                status_servers,
            } = *p;
            stop.shutdown();
            handle.shutdown();
            let outcome = task.await.unwrap_or_else(|e| ProxyRunOutcome {
                applier: None,
                result: Err(rk_proxy::ProxyError::new(
                    ProxyErrorKind::Dataplane,
                    format!("rk-proxy run task failed: {e}"),
                )),
            });
            if let Some(servers) = status_servers {
                servers.shutdown().await;
            }
            let res = tokio::task::spawn_blocking(move || {
                let out = finish_proxy_run(outcome, &ownership, on_stop);
                drop(ownership);
                out
            })
            .await
            .unwrap_or_else(|e| Err(err_server(format!("rk-proxy teardown task failed: {e}"))));
            match &res {
                Ok(()) => log::info("rk-proxy", "stopped", ""),
                Err(e) => log::error(
                    "rk-proxy",
                    "stop_failed",
                    format!("error={}", log::quote_value(&e.to_string())),
                ),
            }
            return res;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = on_stop;
        Ok(())
    }
}

/// R3 P1-6: ends a stopped `rk-proxy` run.
///
/// * [`ProxyTableOnStop::Keep`] (RC16FC-07, a default stop): nothing is
///   issued; the table stays programmed with its last reconciled state and
///   the node's persisted owner marker, which the next start re-adopts.
///   Only the run error (a cancellation this shutdown requested is not
///   one) is reported.
/// * [`ProxyTableOnStop::Remove`]: deletes the owned table through the
///   applier the run loop handed back ([`teardown_owned_table`])
///   **first**, whatever the run loop returned, and only then propagates
///   the run error.
///
/// # Errors
/// [`ServerError`] naming the run error and/or the teardown failure; with
/// [`ProxyTableOnStop::Remove`] a missing applier (table left in place)
/// is always an error.
#[cfg(target_os = "linux")]
pub(crate) fn finish_proxy_run<B: NftBackend>(
    outcome: ProxyRunOutcome<B>,
    ownership: &TableOwnership,
    on_stop: ProxyTableOnStop,
) -> Result<(), ServerError> {
    let ProxyRunOutcome { applier, result } = outcome;
    let run_err = result
        .err()
        .filter(|e| e.kind() != ProxyErrorKind::Cancelled)
        .map(|e| format!("; rk-proxy run loop failed: {e}"));
    if on_stop == ProxyTableOnStop::Keep {
        // Dropping the applier issues nothing: the table stays live.
        drop(applier);
        return match run_err {
            None => Ok(()),
            Some(e) => Err(err_server(format!(
                "rk-proxy stopped (owned nftables table kept for the running pods){e}"
            ))),
        };
    }
    let teardown = teardown_owned_table(applier, ownership);
    let run_err = run_err.as_deref().unwrap_or("");
    match teardown {
        Ok(TableTeardown::NoApplier) => Err(err_server(format!(
            "rk-proxy run loop exited without its applier: owned nftables table left \
             in place (never deleted through a fresh applier){run_err}"
        ))),
        Ok(_) if run_err.is_empty() => Ok(()),
        Ok(t) => Err(err_server(format!(
            "rk-proxy stopped with an error after owned-table teardown ({t:?}){run_err}"
        ))),
        Err(e) => Err(err_server(format!(
            "remove rk-proxy nftables table on shutdown: {e}{run_err}"
        ))),
    }
}

/// `true` when this server runs `rk-proxy`: the local agent is enabled
/// with a real node runtime (`rustkube-rt`, or an opt-in CRI runtime) and
/// the proxy is not disabled (`--no-proxy`, `--disable=proxy`).
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn runs_proxy(config: &ServerConfig) -> bool {
    !config.disable_agent && config.enable_proxy && config.runtime != RuntimeMode::Fake
}

/// RC16FC-07-A2-1 / A2-3: retires the host's `inet rustkube_proxy` table
/// a previous run from `data_dir` kept, when nothing will reconcile it
/// ([`crate::proxy_owner::retire_persisted_owner_table`]: only with a
/// persisted marker, under the table lock, only a table carrying exactly
/// that marker).
///
/// # Errors
/// [`ServerError`] when the lock is held by a running proxy, netlink
/// cannot be opened, or the probe or delete fails.
#[cfg(target_os = "linux")]
pub(crate) fn retire_kept_proxy_table(
    data_dir: &std::path::Path,
) -> Result<crate::proxy_owner::Retired, ServerError> {
    use rk_proxy::rk_proxy_nft::RUSTKUBE_TABLE;
    crate::proxy_owner::retire_persisted_owner_table(data_dir, RUSTKUBE_TABLE, || {
        let ownership = TableOwnership::acquire(RUSTKUBE_TABLE)?;
        Ok((
            rk_proxy::rk_proxy_nft::NetlinkNftBackend::open()?,
            ownership,
        ))
    })
}

/// RC16FC-07-A2-1 / R3-4: a start that will not run `rk-proxy`
/// ([`runs_proxy`]) cannot reconcile the table a previous run from this data
/// dir kept, so it retires it ([`retire_kept_proxy_table`]) before serving
/// anything: healthy or degraded, before any node workload starts.
///
/// # Errors
/// [`ServerError`] when the table could not be retired; the start fails
/// closed.
pub(crate) fn retire_disabled_proxy_table(config: &ServerConfig) -> Result<(), ServerError> {
    #[cfg(target_os = "linux")]
    if let Some(reason @ "proxy_disabled") = start_retirement_reason(config, false) {
        return retire_logged(&config.data_dir, reason);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = config;
    Ok(())
}

/// RC16FC-07 (verifier `degraded_boot_retires`): a DEGRADED boot (corrupt
/// persisted RBAC or admission configuration) starts no add-on, `rk-proxy`
/// included, until the repair lets its bringup finish, so nothing reconciles
/// a table a previous run kept. It is retired **immediately**, before the
/// degraded handle is returned, exactly like a start without the proxy
/// ([`retire_disabled_proxy_table`]): the running pods lose Service
/// forwarding while degraded rather than keep it towards backends nothing
/// checks; the bringup's `rk-proxy` programs a fresh table (and reconciles
/// UDP conntrack on its first apply) once repaired.
///
/// # Errors
/// [`ServerError`] when the table could not be retired; the start fails
/// closed.
pub(crate) fn retire_for_degraded_boot(config: &ServerConfig) -> Result<(), ServerError> {
    #[cfg(target_os = "linux")]
    if let Some(reason @ "degraded_boot") = start_retirement_reason(config, true) {
        return retire_logged(&config.data_dir, reason);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = config;
    Ok(())
}

/// Why a start retires a kept proxy table before serving: `proxy_disabled`
/// when it will not run `rk-proxy` at all ([`runs_proxy`], retired before
/// anything else), `degraded_boot` when it runs it but boots `degraded`
/// ([`retire_for_degraded_boot`]); `None` when its `rk-proxy` adopts it.
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn start_retirement_reason(
    config: &ServerConfig,
    degraded: bool,
) -> Option<&'static str> {
    if !runs_proxy(config) {
        Some("proxy_disabled")
    } else if degraded {
        Some("degraded_boot")
    } else {
        None
    }
}

/// RC16FC-07-R3-4: a stop that takes the pods down
/// ([`ProxyTableOnStop::Remove`]) while no `rk-proxy` run is held (a degraded
/// boot whose bringup never started it, or a start without the proxy) retires
/// a table a previous run from `data_dir` kept; idempotent.
///
/// # Errors
/// [`ServerError`] when the table could not be retired.
pub(crate) fn retire_after_terminal_stop(data_dir: &std::path::Path) -> Result<(), ServerError> {
    #[cfg(target_os = "linux")]
    {
        retire_logged(data_dir, "runtime_stopped")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = data_dir;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn retire_logged(data_dir: &std::path::Path, reason: &str) -> Result<(), ServerError> {
    match retire_kept_proxy_table(data_dir) {
        Ok(crate::proxy_owner::Retired::Deleted) => {
            log::info("rk-proxy", "retired_kept_table", format!("reason={reason}"));
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(e) => {
            log::error(
                "rk-proxy",
                "retire_failed",
                format!("reason={reason} error={}", log::quote_value(&e.to_string())),
            );
            Err(e)
        }
    }
}

/// What [`teardown_owned_table`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TableTeardown {
    /// `DeleteTable` committed.
    Deleted,
    /// Nothing issued: the retained applier never created the table, or
    /// its pre-delete owner probe found it gone (e.g. an operator `nft
    /// delete table`) or replaced by a table without our owner marker.
    NotProgrammed,
    /// Ownership was verified, then the generation-pinned delete itself
    /// reported `ENOENT` (R6 P1-3: the only `ENOENT` that counts).
    AlreadyAbsent,
    /// The run loop returned no applier: nothing issued.
    NoApplier,
}

/// Deletes the proxy's owned `inet` table through `retained` (the applier the
/// proxy run loop programmed it with) under `ownership`
/// ([`ProxyNftApplier::teardown_owned`]). No applier is ever constructed
/// here: without the programming applier nothing is deleted.
///
/// # Errors
/// The [`NftError`] of the generation read, owner probe or delete (R6 P1-3:
/// a probe or generation-read `ENOENT` included; only the pinned delete's
/// own `ENOENT` is [`TableTeardown::AlreadyAbsent`]).
pub(crate) fn teardown_owned_table<B: NftBackend>(
    retained: Option<ProxyNftApplier<B>>,
    ownership: &TableOwnership,
) -> Result<TableTeardown, NftError> {
    let Some(mut applier) = retained else {
        return Ok(TableTeardown::NoApplier);
    };
    Ok(match applier.teardown_owned_outcome(ownership)? {
        OwnedTeardown::Deleted(_stats) => TableTeardown::Deleted,
        OwnedTeardown::NotOwned => TableTeardown::NotProgrammed,
        OwnedTeardown::AlreadyAbsent => TableTeardown::AlreadyAbsent,
    })
}

/// The `rk-proxy` configuration the server runs with (the exact wiring the
/// add-on startup uses):
///
/// * `--proxy-mode`, node name, and the node InternalIP as NodePort address;
/// * P1-5 / R2 P1-6: socket LB scoped to the managed runtime's own owned
///   pod cgroup subtree, attached through a `dup` of its identity-verified
///   PINNED fd (never the path, never root `/sys/fs/cgroup`);
/// * R2 P1-5: pod network namespaces only (the server's host netns denied);
/// * R2 P1-4 / R3 P1-2: reverse translation pinned under
///   [`ServerConfig::socket_lb_pin_dir`] (the bpffs-encoded node name below
///   [`ServerConfig::proxy_bpf_pin_root`]), which the loader then requires.
///   R5 P1: handed over as configured, never filtered by a lookup here; in
///   `hybrid` mode it is exactly [`ServerConfig::socket_lb_loader_pin_dir`],
///   which the managed runtime recorded at spawn (also when that lookup
///   was denied then), so shutdown and crash recovery release whatever the
///   loader pins there.
///
/// Without a pinned pod cgroup — or without a usable pin directory —
/// `cgroup_path` stays `None` and `hybrid` degrades cleanly to
/// nftables-only (no forward rewrite whose reverse translation could not
/// survive a restart).
#[cfg(target_os = "linux")]
#[must_use]
pub fn proxy_controller_config(config: &ServerConfig) -> ProxyControllerConfig {
    let mut proxy_cfg =
        ProxyControllerConfig::for_node(&config.node_name).with_mode(config.proxy_mode);
    proxy_cfg.informer_config = proxy_cfg.informer_config.with_strip_managed_fields(true);
    if let Ok(cidr) =
        rk_proxy::rk_proxy_model::Ipv4Cidr::new(config.pod_cidr.addr, config.pod_cidr.prefix)
    {
        proxy_cfg.proxy.cluster_cidrs = vec![rk_proxy::rk_proxy_model::IpCidr::V4(cidr)];
    }
    proxy_cfg.proxy.node_port_range = (
        config.service_node_port_range.start(),
        config.service_node_port_range.end(),
    );
    proxy_cfg.watch_node_zone = true;
    // NodePorts on the node InternalIP take the socket-LB fast path when admissible.
    proxy_cfg.ebpf.node_addresses = vec![config.node_ip];
    if let Some(net) = config.ipv6_node_network {
        proxy_cfg.ebpf.node_addresses.push(net.address.into());
        if let Ok(cidr) = rk_proxy::rk_proxy_model::IpCidr::parse(&net.pods.to_string()) {
            proxy_cfg.proxy.cluster_cidrs.push(cidr);
        }
    }
    let cgroup = socket_lb_cgroup(
        config.rt_pod_cgroup_parent.as_deref(),
        config.rt_pod_cgroup_root.as_ref(),
    );
    if let (Some((path, fd)), Some(pin_dir)) = (cgroup, config.socket_lb_pin_dir()) {
        proxy_cfg.ebpf.cgroup_path = Some(path);
        // R2 P1-6: attach to the identity-verified fd, never the path.
        proxy_cfg.ebpf.cgroup_fd = Some(fd);
        // R2 P1-5: pod netns only (the host netns this server runs in is
        // denied), so host-network workloads keep nftables masquerade.
        proxy_cfg.ebpf.netns_scope = rk_proxy::rk_proxy_ebpf::NetnsScope::PodNetns {
            host_netns_cookies: Vec::new(),
        };
        // R2 P1-4 / R3 P1-2: required pins, so established sockets keep
        // their Service peer address across fallback and restart.
        proxy_cfg.ebpf.pin_dir = Some(pin_dir);
    }
    proxy_cfg
}

/// R4 P1-2: one line describing the `rk-proxy` dataplane wiring of
/// [`proxy_controller_config`] — what `rustkube-server-single` prints at
/// startup (`rustkube-server-single proxy: ...`) once `--spawn-runtime`
/// handed the add-ons its owned pod cgroup, so the shipped binary's wiring
/// is observable from outside the process:
///
/// * `proxy=disabled` (`--disable-agent`, `--no-proxy`, or `--fake-runtime`);
/// * `proxy-mode=nftables`;
/// * `proxy-mode=hybrid socket-lb=on cgroup=<path> cgroup-id=<st_ino of the
///   verified fd> pin-dir=<node pin dir>` — the loader attaches to that
///   cgroup and pins under `<pin-dir>/cg-<cgroup-id>`;
/// * `proxy-mode=hybrid socket-lb=off (...)` — nftables-only (no managed
///   pod cgroup, or no bpffs-safe node pin directory).
#[cfg(target_os = "linux")]
#[must_use]
pub fn describe_socket_lb_wiring(config: &ServerConfig) -> String {
    use std::os::unix::fs::MetadataExt as _;

    if config.disable_agent || !config.enable_proxy || config.runtime == RuntimeMode::Fake {
        return "proxy=disabled".to_owned();
    }
    if config.proxy_mode != rk_proxy::ProxyMode::Hybrid {
        return format!("proxy-mode={}", config.proxy_mode.as_str());
    }
    let pc = proxy_controller_config(config);
    let wired = (
        pc.ebpf.cgroup_path.as_deref(),
        pc.ebpf.cgroup_fd.as_ref(),
        pc.ebpf.pin_dir.as_deref(),
    );
    let (Some(path), Some(fd), Some(pin_dir)) = wired else {
        return "proxy-mode=hybrid socket-lb=off (nftables-only: no managed pod cgroup or no \
                bpffs-safe node pin directory)"
            .to_owned();
    };
    let id = fd
        .fd()
        .try_clone_to_owned()
        .and_then(|fd| std::fs::File::from(fd).metadata())
        .map_or_else(|e| format!("? ({e})"), |m| m.ino().to_string());
    format!(
        "proxy-mode=hybrid socket-lb=on cgroup={} cgroup-id={id} pin-dir={}",
        path.display(),
        pin_dir.display()
    )
}

/// R2 P1-6: the managed pod cgroup for socket LB as its diagnostics path
/// plus a `dup` of the server's identity-verified PINNED fd (`dup` shares the
/// open file description: the same directory, never a fresh path lookup).
/// `None` (hybrid degrades to nftables-only) without a pinned subtree.
#[cfg(target_os = "linux")]
fn socket_lb_cgroup(
    parent: Option<&std::path::Path>,
    pinned: Option<&rustkube_kubelet_rt::PinnedDir>,
) -> Option<(std::path::PathBuf, rk_proxy::rk_proxy_ebpf::CgroupDirFd)> {
    let path = parent?.to_path_buf();
    let fd = pinned?.fd().try_clone_to_owned().ok()?;
    Some((path, rk_proxy::rk_proxy_ebpf::CgroupDirFd::new(fd)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    /// RC16FC-07 (verifier `degraded_boot_retires`): a start that runs
    /// `rk-proxy` but boots DEGRADED retires a kept table immediately (no
    /// `rk-proxy` runs until the repair); a healthy one adopts it; one
    /// without the proxy retires it before anything else, degraded or not.
    #[cfg(target_os = "linux")]
    #[test]
    fn degraded_boot_retires_the_kept_proxy_table() {
        use super::start_retirement_reason;
        use crate::config::{RuntimeMode, ServerConfig};

        let mut c = ServerConfig::for_tests("/tmp/rk-unused");
        c.enable_proxy = true;
        c.runtime = RuntimeMode::Rt {
            socket: "/run/rk-unused/rt.sock".into(),
        };
        assert_eq!(start_retirement_reason(&c, false), None, "adopted");
        assert_eq!(start_retirement_reason(&c, true), Some("degraded_boot"));
        c.enable_proxy = false;
        for degraded in [false, true] {
            assert_eq!(
                start_retirement_reason(&c, degraded),
                Some("proxy_disabled")
            );
        }
    }

    use std::collections::BTreeMap;

    use rk_api_core::{Service, ServicePort, ServiceSpec};
    use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
    use rk_api_meta::{IntOrString, ObjectMeta};
    use rk_proxy::rk_proxy_model::{LABEL_SERVICE_NAME, ProxyConfig, ProxyState};
    use rk_proxy::rk_proxy_nft::{
        ERRNO_ENOENT, ERRNO_EPERM, FakeNftBackend, NftError, NftErrorKind, ProxyNftApplier,
        TableOwnership,
    };
    use rk_proxy::{ProxyError, ProxyErrorKind, ProxyRunOutcome};

    use super::{ProxyTableOnStop, TableTeardown, finish_proxy_run, teardown_owned_table};

    const NFPROTO_INET: u8 = 1;

    fn unique(tag: &str) -> String {
        format!("rk_{tag}_{}", std::process::id())
    }

    fn applier(b: &Arc<FakeNftBackend>, table: &str) -> ProxyNftApplier<Arc<FakeNftBackend>> {
        let cfg = ProxyConfig::for_node("n1");
        let mut a = ProxyNftApplier::with_proxy_config(Arc::clone(b), table, &cfg).unwrap();
        a.bootstrap().unwrap();
        a
    }

    fn has_table(b: &FakeNftBackend, name: &str) -> bool {
        b.state_snapshot()
            .tables
            .contains_key(&(NFPROTO_INET, name.to_owned()))
    }

    /// P1-8: the retained applier deletes ONLY the owned table; a foreign
    /// table in the same backend survives, and a second teardown (table
    /// already torn down) issues nothing.
    #[test]
    fn teardown_removes_only_the_owned_table_and_is_idempotent() {
        let t = unique("own");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let mut owned = applier(&b, &t);
        let _foreign = applier(&b, "foreign_tbl");
        assert!(has_table(&b, &t) && has_table(&b, "foreign_tbl"));
        assert!(owned.teardown_owned(&own).unwrap().is_some());
        assert!(!has_table(&b, &t));
        assert!(has_table(&b, "foreign_tbl"));
        // Torn down already: not programmed any more, nothing issued.
        assert_eq!(
            teardown_owned_table(Some(owned), &own).unwrap(),
            TableTeardown::NotProgrammed
        );
        assert!(has_table(&b, "foreign_tbl"));
    }

    /// R2 P1-6: without the applier that programmed the table, nothing is
    /// deleted — never through a fresh applier — even under ownership.
    #[test]
    fn teardown_without_retained_applier_never_deletes() {
        let t = unique("lost");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        drop(applier(&b, &t));
        assert!(has_table(&b, &t));
        assert_eq!(
            teardown_owned_table::<Arc<FakeNftBackend>>(None, &own).unwrap(),
            TableTeardown::NoApplier
        );
        assert!(
            has_table(&b, &t),
            "table deleted without its programming applier"
        );
    }

    /// R2 P1-6: an applier that never programmed the table (e.g. the run
    /// loop stopped before its initial sync) issues no `DeleteTable`, even if
    /// a same-named table exists (created by someone else).
    #[test]
    fn unprogrammed_applier_never_deletes_a_foreign_same_named_table() {
        let t = unique("never");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        drop(applier(&b, &t)); // "someone else" programmed it
        let cfg = ProxyConfig::for_node("n1");
        let fresh = ProxyNftApplier::with_proxy_config(Arc::clone(&b), t.as_str(), &cfg).unwrap();
        assert_eq!(
            teardown_owned_table(Some(fresh), &own).unwrap(),
            TableTeardown::NotProgrammed
        );
        assert!(has_table(&b, &t));
    }

    /// R2 P1-6: ownership must cover exactly the applier's table, and a
    /// second live owner of the same `(netns, table)` is refused.
    #[test]
    fn ownership_gates_teardown_and_is_exclusive() {
        let t = unique("gate");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        assert!(
            TableOwnership::acquire(&t).is_err(),
            "second owner admitted"
        );
        let other = TableOwnership::acquire(&unique("other")).unwrap();
        let mut a = applier(&b, &t);
        assert!(a.teardown_owned(&other).is_err());
        assert!(has_table(&b, &t));
        assert_eq!(
            teardown_owned_table(Some(a), &own).unwrap(),
            TableTeardown::Deleted
        );
        assert!(!has_table(&b, &t));
    }

    /// `n` ClusterIP services with one ready local endpoint each.
    fn big_state(n: u16) -> ProxyState {
        let cfg = ProxyConfig::for_node("n1");
        let (mut svcs, mut slices) = (Vec::new(), Vec::new());
        for i in 0..n {
            let name = format!("svc-{i}");
            let [hi, lo] = i.to_be_bytes();
            svcs.push(Service {
                metadata: ObjectMeta {
                    namespace: "default".to_owned(),
                    name: name.clone(),
                    ..ObjectMeta::default()
                },
                spec: ServiceSpec {
                    type_: "ClusterIP".to_owned(),
                    cluster_ip: format!("10.96.{hi}.{lo}"),
                    ports: vec![ServicePort {
                        name: "p".to_owned(),
                        protocol: "TCP".to_owned(),
                        port: 80,
                        target_port: IntOrString::from_int(8080),
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
                ..Service::default()
            });
            slices.push(EndpointSlice {
                metadata: ObjectMeta {
                    namespace: "default".to_owned(),
                    name: format!("{name}-eps"),
                    labels: Some(BTreeMap::from([(LABEL_SERVICE_NAME.to_owned(), name)])),
                    ..ObjectMeta::default()
                },
                address_type: "IPv4".to_owned(),
                ports: Some(vec![EndpointPort {
                    name: Some("p".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                }]),
                endpoints: Some(vec![Endpoint {
                    addresses: Some(vec![format!("10.244.{hi}.{lo}")]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    node_name: Some("n1".to_owned()),
                    ..Endpoint::default()
                }]),
                ..EndpointSlice::default()
            });
        }
        ProxyState::from_snapshots(&cfg, &svcs, &slices)
    }

    /// R3 P1-6 (a): the run loop's final reconcile (shutdown flush) failed
    /// — the outcome still carries the applier, and the owned table is
    /// deleted before the run error is propagated.
    #[test]
    fn failed_final_reconcile_still_deletes_owned_table() {
        let t = unique("finalfail");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let mut a = applier(&b, &t);
        b.inject_error(NftError::new(
            NftErrorKind::Io,
            "final flush",
            "commit failed",
        ));
        let err = a.sync_full(&big_state(3)).unwrap_err();
        assert!(has_table(&b, &t));
        let outcome = ProxyRunOutcome {
            applier: Some(a),
            result: Err(ProxyError::from(err)),
        };
        let res = finish_proxy_run(outcome, &own, ProxyTableOnStop::Remove);
        assert!(!has_table(&b, &t), "owned table left behind");
        let msg = res.unwrap_err().to_string();
        assert!(msg.contains("commit failed"), "run error lost: {msg}");
    }

    /// R3 P1-6 (b): a multi-batch initial sync whose table-creating first
    /// prepare batch committed, then a permanent failure before cutover —
    /// never bootstrapped, yet the applier owns the table and it is deleted.
    #[test]
    fn failure_after_table_creation_batch_still_deletes_owned_table() {
        let t = unique("precut");
        let b = Arc::new(FakeNftBackend::new().with_max_datagram_bytes(4096));
        let own = TableOwnership::acquire(&t).unwrap();
        let cfg = ProxyConfig::for_node("n1");
        let mut a = ProxyNftApplier::with_proxy_config(Arc::clone(&b), t.as_str(), &cfg).unwrap();
        b.inject_error_after(1, NftError::kernel(ERRNO_EPERM, "prepare", "denied"));
        let err = a.sync_full(&big_state(64)).unwrap_err();
        assert!(err.is_permanent());
        assert!(has_table(&b, &t), "first batch must have created the table");
        assert!(!a.is_bootstrapped(), "failed before cutover");
        assert!(a.owns_programmed_table());
        let outcome = ProxyRunOutcome {
            applier: Some(a),
            result: Err(ProxyError::from(err)),
        };
        let res = finish_proxy_run(outcome, &own, ProxyTableOnStop::Remove);
        assert!(!has_table(&b, &t), "pre-cutover table left behind");
        assert!(res.unwrap_err().to_string().contains("denied"));
    }

    /// A clean or self-requested (cancelled) stop with a deleted table is
    /// success.
    #[test]
    fn requested_cancellation_is_not_a_stop_error() {
        let t = unique("cancel");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let outcome = ProxyRunOutcome {
            applier: Some(applier(&b, &t)),
            result: Err(ProxyError::new(ProxyErrorKind::Cancelled, "stop")),
        };
        finish_proxy_run(outcome, &own, ProxyTableOnStop::Remove).unwrap();
        assert!(!has_table(&b, &t));
    }

    /// RC16FC-07: a default (detaching) stop issues nothing — the table
    /// stays exactly as last reconciled, Service DNAT included, under the
    /// owner marker the next start re-adopts — whether the run loop ended
    /// cleanly, by the requested cancellation, or with its applier lost.
    #[test]
    fn default_stop_keeps_the_programmed_table() {
        let t = unique("keep");
        let own = TableOwnership::acquire(&t).unwrap();
        for result in [
            Ok(()),
            Err(ProxyError::new(ProxyErrorKind::Cancelled, "stop")),
        ] {
            // A fresh kernel each round: the kept table carries the
            // previous applier's (random) marker.
            let b = Arc::new(FakeNftBackend::new());
            let mut a = applier(&b, &t);
            a.sync_full(&big_state(3)).unwrap();
            let (before, n) = (b.state_snapshot(), b.batch_count());
            let outcome = ProxyRunOutcome {
                applier: Some(a),
                result,
            };
            finish_proxy_run(outcome, &own, ProxyTableOnStop::Keep).unwrap();
            assert_eq!(b.batch_count(), n, "a default stop issues no batch");
            assert_eq!(b.state_snapshot(), before, "table kept as programmed");
        }
        let b = Arc::new(FakeNftBackend::new());
        drop(applier(&b, &t));
        let outcome = ProxyRunOutcome::<Arc<FakeNftBackend>> {
            applier: None,
            result: Err(ProxyError::new(ProxyErrorKind::Dataplane, "task died")),
        };
        let err = finish_proxy_run(outcome, &own, ProxyTableOnStop::Keep).unwrap_err();
        assert!(err.to_string().contains("task died"), "{err}");
        assert!(has_table(&b, &t));
    }

    /// RC16FC-07: a default stop still reports a failed run loop, and
    /// keeps the table rather than deleting it.
    #[test]
    fn default_stop_reports_a_run_error_and_keeps_the_table() {
        let t = unique("keepfail");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let outcome = ProxyRunOutcome {
            applier: Some(applier(&b, &t)),
            result: Err(ProxyError::new(ProxyErrorKind::Dataplane, "boom")),
        };
        let err = finish_proxy_run(outcome, &own, ProxyTableOnStop::Keep).unwrap_err();
        assert!(err.to_string().contains("boom"), "{err}");
        assert!(has_table(&b, &t), "kept despite the run error");
    }

    /// RC16FC-07: only a stop that tears the pods down removes the table.
    #[test]
    fn only_a_pod_tearing_stop_removes_the_table() {
        assert_eq!(ProxyTableOnStop::for_stop(false), ProxyTableOnStop::Keep);
        assert_eq!(ProxyTableOnStop::for_stop(true), ProxyTableOnStop::Remove);
    }

    /// An externally deleted table (e.g. an operator `nft delete table`)
    /// is not an error on shutdown, and (R5 P1-1) the owner probe sees it
    /// absent, so no `DeleteTable` is even issued.
    #[test]
    fn teardown_tolerates_an_externally_deleted_table() {
        let t = unique("ext");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let owned = applier(&b, &t);
        b.simulate_external_delete_table(NFPROTO_INET, &t);
        let n = b.batch_count();
        assert_eq!(
            teardown_owned_table(Some(owned), &own).unwrap(),
            TableTeardown::NotProgrammed
        );
        assert_eq!(b.batch_count(), n, "no delete issued for an absent table");
    }

    /// R6 P1-3: an `ENOENT` from the owner probe (not from the pinned
    /// delete) is a real teardown error — never `AlreadyAbsent` — and
    /// nothing is deleted.
    #[test]
    fn probe_enoent_fails_teardown() {
        let t = unique("probe_enoent");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let a = applier(&b, &t);
        b.inject_probe_error(NftError::kernel(
            ERRNO_ENOENT,
            "NFT_MSG_GETTABLE",
            "simulated probe ENOENT",
        ));
        let n = b.batch_count();
        let err = teardown_owned_table(Some(a), &own).unwrap_err();
        assert_eq!(
            err.kind(),
            NftErrorKind::Kernel {
                errno: ERRNO_ENOENT
            },
            "{err}"
        );
        assert_eq!(b.batch_count(), n, "nothing deleted");
        assert!(has_table(&b, &t), "owned table left in place");
    }

    /// R6 P1-3: the pinned `DeleteTable`'s own `ENOENT` (after the probe
    /// verified our marker) is the one `AlreadyAbsent`.
    #[test]
    fn pinned_delete_enoent_is_already_absent() {
        let t = unique("del_enoent");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let a = applier(&b, &t);
        b.inject_error(NftError::kernel(
            ERRNO_ENOENT,
            "DELTABLE",
            "simulated delete ENOENT",
        ));
        assert_eq!(
            teardown_owned_table(Some(a), &own).unwrap(),
            TableTeardown::AlreadyAbsent
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod socket_lb_cgroup_tests {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;

    use super::socket_lb_cgroup;

    #[allow(clippy::expect_used)]
    fn ino_of(fd: std::os::fd::BorrowedFd<'_>) -> u64 {
        File::from(fd.try_clone_to_owned().expect("dup"))
            .metadata()
            .expect("fstat")
            .ino()
    }

    /// R2 P1-6: socket LB receives the server's verified PINNED cgroup fd,
    /// so swapping the pathname after verification never redirects the
    /// `BPF_LINK_CREATE` target.
    #[test]
    fn socket_lb_uses_the_verified_pinned_fd_not_the_path() {
        let base = std::env::temp_dir().join(format!("rk-sls-swap-{}", std::process::id()));
        let path = base.join("owned");
        std::fs::create_dir_all(&path).expect("mkdir");
        let verified = File::open(&path).expect("open verified");
        let verified_ino = verified.metadata().expect("meta").ino();
        let pinned = rustkube_kubelet_rt::PinnedDir::new(OwnedFd::from(verified));

        std::fs::rename(&path, base.join("owned.old")).expect("swap away");
        std::fs::create_dir(&path).expect("swap in");
        let swapped_ino = std::fs::metadata(&path).expect("meta").ino();

        let (diag_path, fd) =
            socket_lb_cgroup(Some(path.as_path()), Some(&pinned)).expect("cgroup");
        assert_eq!(diag_path, path);
        assert_eq!(ino_of(fd.fd()), verified_ino, "verified directory");
        assert_ne!(ino_of(fd.fd()), swapped_ino, "never the swapped-in path");

        assert!(
            socket_lb_cgroup(Some(path.as_path()), None).is_none(),
            "no verified fd: nftables-only"
        );
        assert!(socket_lb_cgroup(None, Some(&pinned)).is_none());
        std::fs::remove_dir_all(&base).expect("cleanup");
    }
}

#[cfg(target_os = "linux")]
struct LbSpeaker {
    every: std::time::Duration,
    stop: ShutdownController,
    task: JoinHandle<()>,
    ready: tokio::sync::watch::Receiver<bool>,
}

/// Starts this node's layer-2 speaker as the node itself (it reads Services
/// and its own Lease, what any node may).
#[cfg(target_os = "linux")]
fn start_lb_speaker<S: rk_store_api::KvStore + 'static>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
) -> Result<LbSpeaker, ServerError>
where
    S::Watch: 'static,
{
    let identity = rk_client_api::Identity::node(&config.node_name)
        .map_err(|e| err_server(format!("lb speaker identity: {e}")))?;
    let speaker = crate::lb::SpeakerConfig {
        node_name: config.node_name.clone(),
        pools: config.lb.pool_set()?,
        interface: config.lb.interface.clone(),
        failover_timeout: config.lb.failover_timeout,
    };
    let stop = ShutdownController::new();
    let (tx, ready) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(crate::lb::run_speaker(
        loopback.clone(),
        rk_client_api::RequestContext::new(identity),
        speaker,
        tx,
        stop.signal(),
    ));
    Ok(LbSpeaker {
        every: rk_lb::mode::lease_renew_interval(config.lb.failover_timeout),
        stop,
        task,
        ready,
    })
}
