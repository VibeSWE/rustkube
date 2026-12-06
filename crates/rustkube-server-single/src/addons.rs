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
//! never touched. R6 P1-3: only an `ENOENT` from the generation-pinned
//! `DeleteTable` itself (issued after the live owner probe verified our
//! marker) counts as an already-absent table; an `ENOENT` from the
//! generation read or the owner probe is a real teardown error.
//! The run loop hands that applier back on every exit, error or not
//! ([`rk_proxy::ProxyRunOutcome`]), and [`finish_proxy_run`] deletes the
//! table **before** the run error is propagated.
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

use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::server::SingleNodeLoopback;
use crate::storage_protection::{StorageProtectionHandle, start_storage_protection_controllers};
use crate::volume_controllers::{VolumeControllersHandle, start_volume_controllers};

#[cfg(target_os = "linux")]
use crate::config::RuntimeMode;
#[cfg(target_os = "linux")]
use crate::error::{err_cancelled, err_server};
#[cfg(target_os = "linux")]
use rk_informer::{SharedInformerFactory, ShutdownController};
#[cfg(target_os = "linux")]
use rk_proxy::rk_proxy_nft::NetlinkNftBackend;
#[cfg(target_os = "linux")]
use rk_proxy::{
    ProxyController, ProxyControllerConfig, ProxyErrorKind, ProxyHandle, ProxyRunOutcome,
};
#[cfg(target_os = "linux")]
use tokio::task::JoinHandle;

/// Running add-ons; [`Addons::none`] when nothing is enabled or started.
#[derive(Default)]
pub(crate) struct Addons {
    controller_mgr: Option<Box<ManagerHandle>>,
    storage_protection: Option<Box<StorageProtectionHandle>>,
    volume_controllers: Option<Box<VolumeControllersHandle>>,
    #[cfg(target_os = "linux")]
    proxy: Option<Box<ProxyRuntime>>,
}

/// A started `rk-proxy` with everything needed to stop it and remove its
/// owned table even when its run loop did not hand the applier back.
#[cfg(target_os = "linux")]
struct ProxyRuntime {
    handle: ProxyHandle,
    stop: ShutdownController,
    task: JoinHandle<ProxyRunOutcome<NetlinkNftBackend>>,
    /// Exclusive `(netns, table)` ownership, held from before the table can
    /// exist until teardown finished.
    ownership: TableOwnership,
}

impl Addons {
    /// No add-ons running.
    pub(crate) fn none() -> Self {
        Self::default()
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
                config,
                loopback,
                root_ca_pem,
            )?));
            match start_storage_protection_controllers(loopback) {
                Ok(h) => addons.storage_protection = Some(Box::new(h)),
                Err(e) => {
                    let _teardown = Box::pin(addons.stop()).await;
                    return Err(e);
                }
            }
            match start_volume_controllers(loopback) {
                Ok(h) => addons.volume_controllers = Some(Box::new(h)),
                Err(e) => {
                    let _teardown = Box::pin(addons.stop()).await;
                    return Err(e);
                }
            }
        }
        #[cfg(target_os = "linux")]
        // A real node runtime (`rustkube-rt`, or an opt-in CRI runtime).
        if config.enable_proxy && config.runtime != RuntimeMode::Fake {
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
        // R6 P1-2: under the ownership lock and before the first sync can
        // create the table, adopt (or durably persist) the node's marker.
        let proxy = crate::proxy_owner::adopt_persisted_owner_marker(proxy, &config.data_dir)?;
        let handle = proxy.handle();
        let stop = ShutdownController::new();
        let sig = stop.signal();
        let client = loopback.clone();
        let task = tokio::spawn(async move {
            let factory = SharedInformerFactory::new(client);
            Box::pin(proxy.run_retaining(&factory, sig)).await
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
    /// the held [`TableOwnership`] ([`finish_proxy_run`]) — also when the run
    /// loop itself failed, whose error is reported only after the delete.
    ///
    /// # Errors
    /// [`ServerError`] if the run loop failed, the owned table could not be
    /// removed, or the run loop lost its applier (the table is then left in
    /// place, never deleted through a fresh applier).
    pub(crate) async fn stop(mut self) -> Result<(), ServerError> {
        if let Some(vc) = self.volume_controllers.take() {
            Box::pin(vc.shutdown()).await;
        }
        if let Some(sp) = self.storage_protection.take() {
            Box::pin(sp.shutdown()).await;
        }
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
            let outcome = task.await.unwrap_or_else(|e| ProxyRunOutcome {
                applier: None,
                result: Err(rk_proxy::ProxyError::new(
                    ProxyErrorKind::Dataplane,
                    format!("rk-proxy run task failed: {e}"),
                )),
            });
            return tokio::task::spawn_blocking(move || {
                let out = finish_proxy_run(outcome, &ownership);
                drop(ownership);
                out
            })
            .await
            .unwrap_or_else(|e| Err(err_server(format!("rk-proxy teardown task failed: {e}"))));
        }
        Ok(())
    }
}

/// R3 P1-6: ends a stopped `rk-proxy` run. Deletes the owned table through
/// the applier the run loop handed back ([`teardown_owned_table`])
/// **first**, whatever the run loop returned, and only then propagates the
/// run error (a cancellation this shutdown requested is not one).
///
/// # Errors
/// [`ServerError`] naming the run error and/or the teardown failure; a
/// missing applier (table left in place) is always an error.
#[cfg(target_os = "linux")]
pub(crate) fn finish_proxy_run<B: NftBackend>(
    outcome: ProxyRunOutcome<B>,
    ownership: &TableOwnership,
) -> Result<(), ServerError> {
    let ProxyRunOutcome { applier, result } = outcome;
    let teardown = teardown_owned_table(applier, ownership);
    let run_err = result
        .err()
        .filter(|e| e.kind() != ProxyErrorKind::Cancelled)
        .map(|e| format!("; rk-proxy run loop failed: {e}"));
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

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

    use super::{TableTeardown, finish_proxy_run, teardown_owned_table};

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
                    labels: Some(BTreeMap::from([(
                        LABEL_SERVICE_NAME.to_owned(),
                        name.clone(),
                    )])),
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
        let res = finish_proxy_run(outcome, &own);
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
        let res = finish_proxy_run(outcome, &own);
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
        finish_proxy_run(outcome, &own).unwrap();
        assert!(!has_table(&b, &t));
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
