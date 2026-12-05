//! Shared lifecycle of the in-process cluster add-ons: the Phase-1
//! `rk-controller-manager` core controllers and the `rk-proxy` nftables
//! Service proxy.
//!
//! Healthy startup, degraded-boot repair, and [`crate::server::ServerHandle`]
//! shutdown all go through [`Addons::start`] / [`Addons::stop`], so a
//! repaired degraded boot can never flip `/readyz` to `200` without the
//! controllers and the Service proxy running, and every exit path (clean
//! shutdown or a failed startup gate after the proxy programmed its table)
//! removes the owned `inet` table again.
//!
//! Teardown contract ([`teardown_owned_table`]): only the table this server
//! owns (`ProxyControllerConfig::table_name`) is deleted; foreign tables are
//! never touched, and an already-absent table (`ENOENT`) counts as success.

use rk_controller_manager::ManagerHandle;
use rk_informer::ShutdownSignal;
use rk_proxy::rk_proxy_nft::{ERRNO_ENOENT, NftBackend, NftError, NftErrorKind, ProxyNftApplier};

use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::server::SingleNodeLoopback;

#[cfg(target_os = "linux")]
use crate::config::RuntimeMode;
#[cfg(target_os = "linux")]
use crate::error::{err_cancelled, err_server};
#[cfg(target_os = "linux")]
use rk_informer::{SharedInformerFactory, ShutdownController};
#[cfg(target_os = "linux")]
use rk_proxy::rk_proxy_model::ProxyConfig;
#[cfg(target_os = "linux")]
use rk_proxy::rk_proxy_nft::NetlinkNftBackend;
#[cfg(target_os = "linux")]
use rk_proxy::{ProxyController, ProxyControllerConfig, ProxyError, ProxyHandle};
#[cfg(target_os = "linux")]
use tokio::task::JoinHandle;

/// Running add-ons; [`Addons::none`] when nothing is enabled or started.
#[derive(Default)]
pub(crate) struct Addons {
    controller_mgr: Option<Box<ManagerHandle>>,
    #[cfg(target_os = "linux")]
    proxy: Option<Box<ProxyRuntime>>,
}

/// A started `rk-proxy` with everything needed to stop it and remove its
/// owned table even when its run loop did not hand the applier back.
#[cfg(target_os = "linux")]
struct ProxyRuntime {
    handle: ProxyHandle,
    stop: ShutdownController,
    task: JoinHandle<Result<ProxyNftApplier<NetlinkNftBackend>, ProxyError>>,
    table: String,
    proxy: ProxyConfig,
}

impl Addons {
    /// No add-ons running.
    pub(crate) fn none() -> Self {
        Self::default()
    }

    /// Starts the enabled add-ons: the core controller manager, then (in
    /// production `RuntimeMode::Rt` on Linux) `rk-proxy`, waiting (bounded by
    /// `deadline`, cancellable via `cancel`) for its initial nftables sync.
    ///
    /// On error everything this call started is stopped again (including
    /// removal of the proxy's owned table) before returning.
    ///
    /// # Errors
    /// [`ServerError`] if a component fails to start, the proxy exits or
    /// times out before its initial sync, or `cancel` fires.
    pub(crate) async fn start(
        config: &ServerConfig,
        loopback: &SingleNodeLoopback,
        root_ca_pem: &str,
        cancel: &mut ShutdownSignal,
        deadline: tokio::time::Instant,
    ) -> Result<Self, ServerError> {
        let mut addons = Self::none();
        if config.enable_controllers {
            addons.controller_mgr = Some(Box::new(crate::server::start_core_controllers(
                loopback,
                root_ca_pem,
            )?));
        }
        #[cfg(target_os = "linux")]
        if config.enable_proxy && matches!(config.runtime, RuntimeMode::Rt { .. }) {
            if let Err(e) = addons.start_proxy(config, loopback, cancel, deadline).await {
                // Best effort: the startup error is the one worth reporting.
                let _teardown = Box::pin(addons.stop()).await;
                return Err(e);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _unused = (cancel, deadline);
        Ok(addons)
    }

    #[cfg(target_os = "linux")]
    async fn start_proxy(
        &mut self,
        config: &ServerConfig,
        loopback: &SingleNodeLoopback,
        cancel: &mut ShutdownSignal,
        deadline: tokio::time::Instant,
    ) -> Result<(), ServerError> {
        let proxy_cfg = ProxyControllerConfig::for_node(&config.node_name);
        let table = proxy_cfg.table_name.clone();
        let model = proxy_cfg.proxy.clone();
        let proxy = ProxyController::open_netlink(proxy_cfg, None)
            .map_err(|e| err_server(format!("start rk-proxy netlink backend: {e}")))?;
        let handle = proxy.handle();
        let stop = ShutdownController::new();
        let sig = stop.signal();
        let client = loopback.clone();
        let task = tokio::spawn(async move {
            let factory = SharedInformerFactory::new(client);
            proxy.run(&factory, sig).await
        });
        let synced_handle = handle.clone();
        self.proxy = Some(Box::new(ProxyRuntime {
            handle,
            stop,
            task,
            table,
            proxy: model,
        }));
        tokio::select! {
            () = cancel.cancelled() => Err(err_cancelled("startup cancelled during rk-proxy sync")),
            () = tokio::time::sleep_until(deadline) => Err(err_server("timed out waiting for rk-proxy initial nftables sync")),
            ok = synced_handle.wait_synced() => if ok {
                Ok(())
            } else {
                Err(err_server("rk-proxy exited before initial nftables sync"))
            },
        }
    }

    /// Stops the controller manager, then stops `rk-proxy` and deletes its
    /// owned nftables table (with the applier its run loop returned, or a
    /// freshly opened one when it returned none).
    ///
    /// # Errors
    /// [`ServerError`] if the owned table could not be removed.
    pub(crate) async fn stop(mut self) -> Result<(), ServerError> {
        if let Some(mgr) = self.controller_mgr.take() {
            let _report = Box::pin(mgr.shutdown()).await;
        }
        #[cfg(target_os = "linux")]
        if let Some(p) = self.proxy.take() {
            let ProxyRuntime {
                handle,
                stop,
                task,
                table,
                proxy,
            } = *p;
            stop.shutdown();
            handle.shutdown();
            let applier = match task.await {
                Ok(Ok(applier)) => Some(applier),
                Ok(Err(_)) | Err(_) => None,
            };
            let res = tokio::task::spawn_blocking(move || {
                teardown_owned_table(applier, || {
                    ProxyNftApplier::open_netlink_with_config(&table, &proxy)
                })
            })
            .await;
            return match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(err_server(format!(
                    "remove rk-proxy nftables table on shutdown: {e}"
                ))),
                Err(e) => Err(err_server(format!("rk-proxy teardown task failed: {e}"))),
            };
        }
        Ok(())
    }
}

/// Deletes the proxy's owned `inet` table through `retained` (the applier
/// returned by the proxy run loop) or, when there is none or its delete
/// failed, through a single `fresh` applier. A table that is already gone
/// (`ENOENT`) is success, so this is idempotent and safe on every exit path.
///
/// # Errors
/// The [`NftError`] of the last attempt when the table could not be removed.
pub(crate) fn teardown_owned_table<B: NftBackend>(
    retained: Option<ProxyNftApplier<B>>,
    fresh: impl FnOnce() -> Result<ProxyNftApplier<B>, NftError>,
) -> Result<(), NftError> {
    if let Some(mut applier) = retained {
        if delete_tolerating_absent(&mut applier).is_ok() {
            return Ok(());
        }
    }
    delete_tolerating_absent(&mut fresh()?)
}

fn delete_tolerating_absent<B: NftBackend>(a: &mut ProxyNftApplier<B>) -> Result<(), NftError> {
    match a.teardown() {
        Ok(_stats) => Ok(()),
        Err(e)
            if e.kind()
                == NftErrorKind::Kernel {
                    errno: ERRNO_ENOENT,
                } =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_proxy::rk_proxy_model::ProxyConfig;
    use rk_proxy::rk_proxy_nft::{FakeNftBackend, ProxyNftApplier, RUSTKUBE_TABLE};

    use super::teardown_owned_table;

    const NFPROTO_INET: u8 = 1;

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
    /// already gone) is still success.
    #[test]
    fn teardown_removes_only_the_owned_table_and_is_idempotent() {
        let b = Arc::new(FakeNftBackend::new());
        let owned = applier(&b, RUSTKUBE_TABLE);
        let _foreign = applier(&b, "foreign_tbl");
        assert!(has_table(&b, RUSTKUBE_TABLE) && has_table(&b, "foreign_tbl"));
        teardown_owned_table(Some(owned), || -> Result<_, _> {
            panic!("retained applier must be used")
        })
        .unwrap();
        assert!(!has_table(&b, RUSTKUBE_TABLE));
        assert!(has_table(&b, "foreign_tbl"));
        let cfg = ProxyConfig::for_node("n1");
        teardown_owned_table(None, || {
            ProxyNftApplier::with_proxy_config(Arc::clone(&b), RUSTKUBE_TABLE, &cfg)
        })
        .unwrap();
        assert!(has_table(&b, "foreign_tbl"));
    }

    /// P1-8: when the proxy run loop lost its applier (error exit after the
    /// initial sync), a fresh applier still removes the programmed table.
    #[test]
    fn teardown_without_retained_applier_uses_a_fresh_one() {
        let b = Arc::new(FakeNftBackend::new());
        drop(applier(&b, RUSTKUBE_TABLE));
        assert!(has_table(&b, RUSTKUBE_TABLE));
        let cfg = ProxyConfig::for_node("n1");
        teardown_owned_table(None, || {
            ProxyNftApplier::with_proxy_config(Arc::clone(&b), RUSTKUBE_TABLE, &cfg)
        })
        .unwrap();
        assert!(!has_table(&b, RUSTKUBE_TABLE));
    }

    /// An externally deleted table (e.g. an operator `nft delete table`)
    /// is not an error on shutdown.
    #[test]
    fn teardown_tolerates_an_externally_deleted_table() {
        let b = Arc::new(FakeNftBackend::new());
        let owned = applier(&b, RUSTKUBE_TABLE);
        b.simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
        teardown_owned_table(Some(owned), || -> Result<_, _> {
            panic!("ENOENT on the retained applier is success")
        })
        .unwrap();
    }
}
