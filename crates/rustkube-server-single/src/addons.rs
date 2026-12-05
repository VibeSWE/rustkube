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
//! Teardown contract ([`teardown_owned_table`]): exclusive ownership of the
//! `(netns, table)` pair ([`TableOwnership`]) is taken **before** the proxy
//! can create its table and held until teardown; `DeleteTable` is issued
//! only through the applier the proxy run loop itself programmed the table
//! with, and only under that ownership. A fresh applier is never constructed
//! to delete a table this instance did not establish; foreign tables are
//! never touched, and an already-absent table (`ENOENT`) counts as success.

use rk_controller_manager::ManagerHandle;
use rk_informer::ShutdownSignal;
use rk_proxy::rk_proxy_nft::{
    ERRNO_ENOENT, NftBackend, NftError, NftErrorKind, ProxyNftApplier, TableOwnership,
};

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
    /// Exclusive `(netns, table)` ownership, held from before the table can
    /// exist until teardown finished.
    ownership: TableOwnership,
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
        // Before any netlink write: a second live instance in this netns
        // (or any process holding the lock) makes startup fail here, never
        // share or later delete a table it did not create.
        let ownership = TableOwnership::acquire(&proxy_cfg.table_name)
            .map_err(|e| err_server(format!("rk-proxy table ownership: {e}")))?;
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
            ownership,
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
    /// owned nftables table through the applier its run loop returned, under
    /// the held [`TableOwnership`] ([`teardown_owned_table`]).
    ///
    /// # Errors
    /// [`ServerError`] if the owned table could not be removed, or the run
    /// loop lost its applier (the table is then left in place, never deleted
    /// through a fresh applier).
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
                ownership,
            } = *p;
            stop.shutdown();
            handle.shutdown();
            let applier = match task.await {
                Ok(Ok(applier)) => Some(applier),
                Ok(Err(_)) | Err(_) => None,
            };
            let res = tokio::task::spawn_blocking(move || {
                let out = teardown_owned_table(applier, &ownership);
                drop(ownership);
                out
            })
            .await;
            return match res {
                Ok(Ok(TableTeardown::NoApplier)) => Err(err_server(
                    "rk-proxy run loop exited without its applier: owned nftables table left \
                     in place (never deleted through a fresh applier)",
                )),
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(err_server(format!(
                    "remove rk-proxy nftables table on shutdown: {e}"
                ))),
                Err(e) => Err(err_server(format!("rk-proxy teardown task failed: {e}"))),
            };
        }
        Ok(())
    }
}

/// What [`teardown_owned_table`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TableTeardown {
    /// `DeleteTable` committed.
    Deleted,
    /// The retained applier never programmed the table: nothing issued.
    NotProgrammed,
    /// Already gone (`ENOENT`, e.g. an operator `nft delete table`).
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
/// The [`NftError`] of the delete (an absent table is success).
pub(crate) fn teardown_owned_table<B: NftBackend>(
    retained: Option<ProxyNftApplier<B>>,
    ownership: &TableOwnership,
) -> Result<TableTeardown, NftError> {
    let Some(mut applier) = retained else {
        return Ok(TableTeardown::NoApplier);
    };
    match applier.teardown_owned(ownership) {
        Ok(Some(_stats)) => Ok(TableTeardown::Deleted),
        Ok(None) => Ok(TableTeardown::NotProgrammed),
        Err(e)
            if e.kind()
                == NftErrorKind::Kernel {
                    errno: ERRNO_ENOENT,
                } =>
        {
            Ok(TableTeardown::AlreadyAbsent)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_proxy::rk_proxy_model::ProxyConfig;
    use rk_proxy::rk_proxy_nft::{FakeNftBackend, ProxyNftApplier, TableOwnership};

    use super::{TableTeardown, teardown_owned_table};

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

    /// An externally deleted table (e.g. an operator `nft delete table`)
    /// is not an error on shutdown.
    #[test]
    fn teardown_tolerates_an_externally_deleted_table() {
        let t = unique("ext");
        let b = Arc::new(FakeNftBackend::new());
        let own = TableOwnership::acquire(&t).unwrap();
        let owned = applier(&b, &t);
        b.simulate_external_delete_table(NFPROTO_INET, &t);
        assert_eq!(
            teardown_owned_table(Some(owned), &own).unwrap(),
            TableTeardown::AlreadyAbsent
        );
    }
}
