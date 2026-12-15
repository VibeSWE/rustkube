//! `rustkube agent` Service-proxy table lifecycle across restarts:
//!
//! * RC16FC-07: a clean stop (what `rustkube agent` does on `SIGTERM`,
//!   restart or upgrade; its pods keep running) keeps the owned table and
//!   its Service DNAT, and the restart re-adopts and reconciles it with no
//!   batch in which a Service loses its backends (no flush window);
//! * a crash (`SIGKILL` / power loss: no final reconcile) leaves the table
//!   carrying the node's owner marker persisted under `--data-dir`
//!   (`0600`), which a restart on the same data dir re-adopts instead of
//!   refusing it as foreign;
//! * a same-named table carrying any other (or no) marker is still refused
//!   and never touched, also by the failed proxy's stop.
//!
//! * RC16FC-07-A2-1: a restart without the proxy retires the kept
//!   table (nothing would reconcile its DNAT any more) before the kubelet
//!   starts — only a table carrying the node's marker; a foreign one stays,
//!   and a concurrently running proxy refuses the start.
//!
//! Otherwise removal is `rustkube uninstall`'s (its `rustkube_*` sweep).

use std::os::unix::fs::PermissionsExt as _;

use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort};
use rk_proxy::rk_proxy_model::LABEL_SERVICE_NAME;
use rk_proxy::rk_proxy_nft::{
    NF_INET_LOCAL_OUT, NF_INET_PRE_ROUTING, NftBackend as _, NftOp, OWNER_MARKER_PREFIX,
};
use rustkube_server_single::proxy_owner::OWNER_MARKER_FILE;

use super::*;

/// The proxy's `inet` table in `nft` (`None`: absent).
fn proxy_table(nft: &FakeNftBackend) -> Option<FakeTableState> {
    nft.state_snapshot()
        .tables
        .remove(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
}

/// Asserts the proxy's table exists, is programmed, and carries `marker`.
fn assert_owned_table(nft: &FakeNftBackend, marker: &[u8], what: &str) {
    let t = proxy_table(nft).unwrap_or_else(|| panic!("{what}: no inet {RUSTKUBE_TABLE}"));
    assert_eq!(t.userdata.as_deref(), Some(marker), "{what}: owner marker");
    assert!(!t.chains.is_empty(), "{what}: programmed");
}

/// The node's persisted owner marker (a private `0600` regular file).
fn persisted_marker(cfg: &AgentConfig) -> Vec<u8> {
    let path = cfg.data_dir.join(OWNER_MARKER_FILE);
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let marker = std::fs::read(&path).unwrap();
    assert!(marker.starts_with(OWNER_MARKER_PREFIX.as_bytes()));
    marker
}

/// A join-mode control plane and the config of agent `node` (its proxy
/// is set by each test).
async fn setup(name: &str, node: &str, cidr: &str) -> (ServerHandle, AgentConfig) {
    let dir = test_dir(name);
    let config = join_config(&dir, vec![TOKEN.to_owned()]);
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let url = server.server_url().to_owned();
    (server, agent_config(&url, &ca, node, &dir, cidr, 0.7))
}

/// Starts the agent and waits for its proxy's initial sync (no failure).
async fn start_synced(cfg: &AgentConfig) -> AgentHandle {
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let synced = tokio::time::timeout(WAIT, agent.proxy().unwrap().wait_synced())
        .await
        .unwrap();
    assert!(synced, "proxy must sync: {:?}", agent.proxy_failure());
    assert_eq!(agent.proxy_failure(), None, "no proxy crash loop");
    agent
}

/// A selector-less ClusterIP Service `name` with one ready endpoint
/// `backend` (a hand-written EndpointSlice); returns its VIP.
async fn service_with_backend(
    admin: &RemoteClient,
    name: &str,
    backend: SocketAddrV4,
) -> SocketAddrV4 {
    let svc = admin
        .create_typed(
            &ctx(),
            &Kube::new(Service {
                metadata: meta(name, NS),
                spec: ServiceSpec {
                    ports: vec![ServicePort {
                        name: "http".to_owned(),
                        protocol: "TCP".to_owned(),
                        port: 80,
                        target_port: IntOrString::from(i32::from(backend.port())),
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
                ..Service::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mut slice_meta = meta(&format!("{name}-manual"), NS);
    slice_meta.labels = Some(BTreeMap::from([(
        LABEL_SERVICE_NAME.to_owned(),
        name.to_owned(),
    )]));
    admin
        .create_typed(
            &ctx(),
            &Kube::new(EndpointSlice {
                metadata: slice_meta,
                address_type: "IPv4".to_owned(),
                ports: Some(vec![EndpointPort {
                    name: Some("http".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: Some(i32::from(backend.port())),
                    app_protocol: None,
                }]),
                endpoints: Some(vec![Endpoint {
                    addresses: Some(vec![backend.ip().to_string()]),
                    conditions: EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    },
                    ..Endpoint::default()
                }]),
                ..EndpointSlice::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    SocketAddrV4::new(svc.0.spec.cluster_ip.parse().unwrap(), 80)
}

/// RC16FC-07-A2-4: [`resolve_vip`] limited to the sets the `nat` base chains
/// on `hooknum` reach (following jumps, gotos and verdict maps), so a
/// populated map behind a disconnected hook resolves to nothing.
fn resolve_from_hook(
    state: &FakeNftState,
    vip: SocketAddrV4,
    hooknum: u32,
) -> BTreeSet<SocketAddrV4> {
    let key = (NFPROTO_INET, RUSTKUBE_TABLE.to_owned());
    let Some(t) = state.tables.get(&key) else {
        return BTreeSet::new();
    };
    let (mut chains, mut sets) = (BTreeSet::new(), BTreeSet::new());
    let mut todo: Vec<&str> = t
        .chains
        .iter()
        .filter(|(_, c)| {
            c.hook
                .as_ref()
                .is_some_and(|h| h.hooknum == hooknum && h.chain_type == "nat")
        })
        .map(|(n, _)| n.as_str())
        .collect();
    while let Some(name) = todo.pop() {
        if !chains.insert(name) {
            continue;
        }
        for expr in t
            .chains
            .get(name)
            .iter()
            .flat_map(|c| c.rules.iter().flatten())
        {
            match expr {
                NftExpr::ImmediateVerdict {
                    chain: Some(next), ..
                } => todo.push(next),
                NftExpr::Lookup { set, .. } if sets.insert(set.as_str()) => {
                    for v in t.sets.get(set).iter().flat_map(|s| s.elements.values()) {
                        if let SetElemData::Verdict {
                            chain: Some(next), ..
                        } = v
                        {
                            todo.push(next);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut live = t.clone();
    live.sets.retain(|n, _| sets.contains(n.as_str()));
    let state = FakeNftState {
        genid: state.genid,
        tables: BTreeMap::from([(key, live)]),
    };
    resolve_vip(&state, vip)
}

/// RC16FC-07, restart after `SIGTERM` (default stop: the pods keep
/// running): the stop keeps `inet rustkube_proxy` with the Service's DNAT,
/// and the restarted agent re-adopts it under the same persisted marker.
/// Replaying every committed batch shows the VIP resolving to its backend
/// after each one of the restart's reconcile, which never deletes or
/// re-creates the table: no flush window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_stop_keeps_service_forwarding_and_restart_readopts_without_a_flush() {
    let (server, mut cfg) = Box::pin(setup("proxy-sigterm", "node-t", "10.244.7.0/24")).await;
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let nft = Arc::new(FakeNftBackend::new());
    cfg.proxy = AgentProxy::Fake(Arc::clone(&nft));
    let backend = SocketAddrV4::new(Ipv4Addr::new(10, 244, 7, 10), 8080);
    let vip = Box::pin(service_with_backend(&admin, "kept", backend)).await;
    let want = BTreeSet::from([backend]);
    // Pod traffic (prerouting) AND host traffic (output), each on its own.
    let forwards = |st: &FakeNftState| {
        [NF_INET_PRE_ROUTING, NF_INET_LOCAL_OUT]
            .iter()
            .all(|&hook| resolve_from_hook(st, vip, hook) == want)
    };

    let agent = Box::pin(start_synced(&cfg)).await;
    let marker = persisted_marker(&cfg);
    eventually("the Service is programmed", WAIT, || async {
        forwards(&nft.state_snapshot()).then_some(())
    })
    .await;
    assert!(agent.shutdown().await.is_none(), "clean proxy stop");
    assert_owned_table(&nft, &marker, "after a clean stop");
    assert!(
        forwards(&nft.state_snapshot()),
        "SIGTERM keeps the Service forwarding"
    );

    let mark = nft.batch_count();
    let agent = Box::pin(start_synced(&cfg)).await;
    assert_eq!(persisted_marker(&cfg), marker, "stable per-node marker");
    assert_owned_table(&nft, &marker, "restart");
    assert!(forwards(&nft.state_snapshot()), "still forwarding");
    let history = nft.history();
    assert!(
        history.len() > mark,
        "the restart reconciled the adopted table"
    );
    let replay = FakeNftBackend::new();
    for (i, rec) in history.iter().enumerate() {
        replay.apply_transaction(&rec.transaction).unwrap();
        if i < mark {
            continue;
        }
        assert!(
            !rec.transaction.ops.iter().any(|op| matches!(
                op,
                NftOp::DeleteTable { .. } | NftOp::CreateTableExclusive { .. }
            )),
            "batch {i}: the restart must adopt the table, never re-create it"
        );
        assert!(
            forwards(&replay.state_snapshot()),
            "batch {i}: flush window, {vip} lost its backend"
        );
    }
    assert_eq!(replay.state_snapshot().tables, nft.state_snapshot().tables);
    // Control: populated maps behind ONE disconnected hook do not count.
    for hook in [NF_INET_PRE_ROUTING, NF_INET_LOCAL_OUT] {
        let mut cut = nft.state_snapshot();
        for t in cut.tables.values_mut() {
            for c in t.chains.values_mut() {
                if c.hook.as_ref().is_some_and(|h| h.hooknum == hook) {
                    c.rules.clear();
                }
            }
        }
        assert_eq!(
            resolve_vip(&cut, vip),
            want,
            "hook {hook}: the maps are still there"
        );
        assert!(
            !forwards(&cut),
            "hook {hook}: but that path reaches nothing"
        );
    }

    assert!(agent.shutdown().await.is_none());
    assert!(forwards(&nft.state_snapshot()), "kept again");
    server.shutdown().await.unwrap();
}

/// RC16FC-07-A2-1: after a clean stop kept the table, the endpoint moves
/// A -> B and the agent restarts with `--disable-proxy`: nothing would
/// reconcile the kept DNAT to A, so the table is retired before the
/// kubelet starts. A foreign same-named table is preserved, and a live
/// owner of the table lock makes the start fail with the table untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabling_the_proxy_retires_the_kept_table() {
    let (server, mut cfg) = Box::pin(setup("proxy-retire", "node-r", "10.244.10.0/24")).await;
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let nft = Arc::new(FakeNftBackend::new());
    cfg.proxy = AgentProxy::Fake(Arc::clone(&nft));
    let a = SocketAddrV4::new(Ipv4Addr::new(10, 244, 10, 10), 8080);
    let vip = Box::pin(service_with_backend(&admin, "retired", a)).await;

    let agent = Box::pin(start_synced(&cfg)).await;
    let marker = persisted_marker(&cfg);
    eventually("the Service is programmed", WAIT, || async {
        (resolve_from_hook(&nft.state_snapshot(), vip, NF_INET_PRE_ROUTING) == BTreeSet::from([a]))
            .then_some(())
    })
    .await;
    assert!(agent.shutdown().await.is_none());
    assert_owned_table(&nft, &marker, "kept by the clean stop");

    // Endpoint churn while no proxy runs: A is retired, B serves.
    let mut slice: Kube<EndpointSlice> = get(&admin, Some(NS), "retired-manual").await.unwrap();
    if let Some(eps) = slice.0.endpoints.as_mut() {
        eps[0].addresses = Some(vec!["10.244.10.11".to_owned()]);
    }
    admin
        .update_typed(&ctx(), &slice, &UpdateOptions::default())
        .await
        .unwrap();

    // A live owner of the table lock: the start fails, nothing touched.
    cfg.proxy = AgentProxy::OffRetireStaleFake(Arc::clone(&nft));
    let before = nft.state_snapshot();
    let held = nft.acquire_table_ownership(RUSTKUBE_TABLE).unwrap();
    let err = Box::pin(start_agent(cfg.clone()))
        .await
        .map(drop)
        .expect_err("refused");
    assert!(err.to_string().contains("retire proxy table"), "{err}");
    assert_eq!(nft.state_snapshot(), before, "untouched");
    drop(held);

    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    assert!(proxy_table(&nft).is_none(), "the kept table is retired");
    assert!(
        [NF_INET_PRE_ROUTING, NF_INET_LOCAL_OUT]
            .iter()
            .all(|&h| resolve_from_hook(&nft.state_snapshot(), vip, h).is_empty()),
        "no DNAT to A"
    );
    assert!(agent.shutdown().await.is_none());

    // A foreign same-named table is never retired.
    let foreign = Arc::new(FakeNftBackend::new());
    let other = format!("{OWNER_MARKER_PREFIX}another-cluster").into_bytes();
    foreign.seed_foreign_table(NFPROTO_INET, RUSTKUBE_TABLE, Some(other));
    let before = foreign.state_snapshot();
    cfg.proxy = AgentProxy::OffRetireStaleFake(Arc::clone(&foreign));
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    assert_eq!(foreign.state_snapshot(), before, "foreign table untouched");
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// Restart after `SIGKILL`: the crashed agent's table survives with the
/// persisted marker; the restarted agent (same `--data-dir`) adopts and
/// reprograms it instead of crash-looping on `ForeignTable` — also after a
/// crash of the restarted agent itself — and its clean stop keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashed_agents_leftover_table_is_readopted_on_restart() {
    let (server, mut cfg) = Box::pin(setup("proxy-sigkill", "node-k", "10.244.8.0/24")).await;
    let nft = Arc::new(FakeNftBackend::new());
    cfg.proxy = AgentProxy::Fake(Arc::clone(&nft));

    let agent = Box::pin(start_synced(&cfg)).await;
    let marker = persisted_marker(&cfg);
    Box::pin(agent.abort()).await;
    assert_owned_table(&nft, &marker, "after a crash");
    for round in 0..2 {
        let agent = Box::pin(start_synced(&cfg)).await;
        assert_eq!(persisted_marker(&cfg), marker);
        assert_owned_table(&nft, &marker, &format!("re-adopted (round {round})"));
        Box::pin(agent.abort()).await;
        assert_owned_table(&nft, &marker, &format!("crashed again (round {round})"));
    }
    let agent = Box::pin(start_synced(&cfg)).await;
    assert!(agent.shutdown().await.is_none(), "clean proxy stop");
    assert_owned_table(&nft, &marker, "the adopted table is kept");
    server.shutdown().await.unwrap();
}

/// A same-named table with a foreign marker (another cluster or process)
/// or with no marker at all is refused — the proxy fails with
/// `ForeignTable` — and stays untouched, also by the failed proxy's
/// stop; the node's own persisted marker never becomes the foreign
/// one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreign_proxy_table_is_still_refused_and_never_touched() {
    let (server, mut cfg) = Box::pin(setup("proxy-foreign", "node-f", "10.244.9.0/24")).await;
    let foreign = format!("{OWNER_MARKER_PREFIX}another-cluster").into_bytes();
    let mut own = None;
    for userdata in [Some(foreign.clone()), None] {
        let nft = Arc::new(FakeNftBackend::new());
        nft.seed_foreign_table(NFPROTO_INET, RUSTKUBE_TABLE, userdata);
        let before = nft.state_snapshot();
        cfg.proxy = AgentProxy::Fake(Arc::clone(&nft));
        let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
        let failed = tokio::time::timeout(WAIT, agent.proxy_failed())
            .await
            .unwrap();
        assert!(failed.contains("refuse foreign nftables table"), "{failed}");
        let stopped = agent.shutdown().await.unwrap();
        assert!(
            stopped.contains("refuse foreign nftables table"),
            "{stopped}"
        );
        assert_eq!(nft.state_snapshot(), before, "foreign table untouched");
        let marker = persisted_marker(&cfg);
        assert_ne!(marker, foreign, "never adopts a foreign marker");
        assert_eq!(*own.get_or_insert_with(|| marker.clone()), marker);
    }
    server.shutdown().await.unwrap();
}
