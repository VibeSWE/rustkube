//! `rustkube agent` Service-proxy table lifecycle across restarts (the
//! `--enable-proxy` crash loop on a leftover `table inet rustkube_proxy`):
//!
//! * a clean stop (what `rustkube agent` does on `SIGTERM`) deletes the
//!   owned table, and a restart programs a fresh one;
//! * a crash (`SIGKILL` / power loss: no teardown) leaves the table
//!   carrying the node's owner marker persisted under `--data-dir`
//!   (`0600`), which a restart on the same data dir re-adopts instead of
//!   refusing it as foreign;
//! * a same-named table carrying any other (or no) marker is still refused
//!   and never touched, also by the failed proxy's teardown.

use std::os::unix::fs::PermissionsExt as _;

use rk_proxy::rk_proxy_nft::OWNER_MARKER_PREFIX;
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

/// Restart after `SIGTERM`: the clean stop removes `inet rustkube_proxy`,
/// and the restarted agent programs it again under the same persisted
/// marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_table_is_removed_on_clean_stop_and_reprogrammed_on_restart() {
    let (server, mut cfg) = Box::pin(setup("proxy-sigterm", "node-t", "10.244.7.0/24")).await;
    let nft = Arc::new(FakeNftBackend::new());
    cfg.proxy = AgentProxy::Fake(Arc::clone(&nft));

    let agent = Box::pin(start_synced(&cfg)).await;
    let marker = persisted_marker(&cfg);
    assert_owned_table(&nft, &marker, "first start");
    assert!(agent.shutdown().await.is_none(), "clean proxy stop");
    assert!(
        proxy_table(&nft).is_none(),
        "SIGTERM removes the owned table"
    );

    let agent = Box::pin(start_synced(&cfg)).await;
    assert_eq!(persisted_marker(&cfg), marker, "stable per-node marker");
    assert_owned_table(&nft, &marker, "restart");
    assert!(agent.shutdown().await.is_none());
    assert!(proxy_table(&nft).is_none());
    server.shutdown().await.unwrap();
}

/// Restart after `SIGKILL`: the crashed agent's table survives with the
/// persisted marker; the restarted agent (same `--data-dir`) adopts and
/// reprograms it instead of crash-looping on `ForeignTable` — also after a
/// crash of the restarted agent itself — and its clean stop removes it.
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
    assert!(proxy_table(&nft).is_none(), "the adopted table is removed");
    server.shutdown().await.unwrap();
}

/// A same-named table with a foreign marker (another cluster or process)
/// or with no marker at all is refused — the proxy fails with
/// `ForeignTable` — and stays untouched, also by the failed proxy's
/// teardown; the node's own persisted marker never becomes the foreign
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
