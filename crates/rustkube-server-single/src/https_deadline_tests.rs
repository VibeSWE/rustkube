//! R9-01: the shipped listener starts the request deadline at RECEIPT
//! (`filters/request_deadline.go:64-99`, `server/config.go:1048-1111`):
//! a slow body and a priority-and-fairness queue spend it, and the
//! client is answered `504` at the deadline.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{AuditSink, Shared};
use rk_apiserver::{ApiPipeline, Authenticator, Credentials};
use rk_client_api::Identity;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::tests::{
    FailListStore, FixedTokenAuthn, bob_one_seat_apf, open_ephemeral_store, serve_test_listener,
    spawn_test_conn_server,
};

/// Sends `head` (and `body`, after `late`), returns the status line, the
/// body and the time to the first response byte.
async fn exchange(
    addr: std::net::SocketAddr,
    head: &str,
    body: &'static [u8],
    late: Duration,
) -> (String, String, Duration) {
    let started = Instant::now();
    let raw = TcpStream::connect(addr).await.expect("connect");
    let (mut rd, mut wr) = raw.into_split();
    wr.write_all(head.as_bytes()).await.expect("write head");
    let writer = tokio::spawn(async move {
        tokio::time::sleep(late).await;
        // The server may have answered and closed already.
        let _late = wr.write_all(body).await;
        wr
    });
    let mut buf = Vec::new();
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), rd.read_exact(&mut first))
        .await
        .expect("a response")
        .expect("read");
    let took = started.elapsed();
    buf.push(first[0]);
    let _rest = tokio::time::timeout(Duration::from_secs(5), rd.read_to_end(&mut buf)).await;
    drop(writer.await);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (status, rest) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = status.lines().next().unwrap_or_default().to_owned();
    (status, rest.to_owned(), took)
}

fn request(method: &str, path: &str, token: &str, body_len: usize) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer {token}\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {body_len}\r\n\
         Connection: close\r\n\
         \r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_body_spends_the_deadline_started_at_receipt() {
    slow_body("").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignored_delete_query_does_not_reset_the_receipt_timeout() {
    slow_body("&propagationPolicy=").await;
}

async fn slow_body(suffix: &str) {
    let store = open_ephemeral_store();
    let pipeline = Arc::new(ApiPipeline::new(store.clone()));
    let apf = bob_one_seat_apf(false, Duration::from_millis(100));
    let (addr, shutdown_tx, stop_tx, task) =
        spawn_test_conn_server(pipeline, apf, Duration::from_secs(10)).await;
    let now = Duration::ZERO;
    let ns = br#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}"#;
    let (st, b, _) = exchange(
        addr,
        &request("POST", "/api/v1/namespaces", "admin", ns.len()),
        ns,
        now,
    )
    .await;
    assert!(st.contains(" 201 ") || st.contains(" 409 "), "{st} {b}");
    let cm = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"late"}}"#;
    let cms = "/api/v1/namespaces/default/configmaps";
    let (st, b, _) = exchange(addr, &request("POST", cms, "admin", cm.len()), cm, now).await;
    assert!(st.contains(" 201 "), "{st} {b}");

    // The body arrives 1.5 s after the request, past its 1 s deadline.
    let late = format!("{cms}/late?timeout=1s{suffix}");
    let (st, b, took) = exchange(
        addr,
        &request("DELETE", &late, "admin", 2),
        b"{}",
        Duration::from_millis(1500),
    )
    .await;
    assert!(st.starts_with("HTTP/1.1 504 "), "{st} {b}");
    let status: serde_json::Value = serde_json::from_str(&b).expect("Status JSON");
    assert_eq!(status["reason"], "Timeout", "{b}");
    assert_eq!(b.starts_with("{\n"), suffix.contains("pretty=true"), "{b}");
    assert_eq!(
        status["message"],
        "Timeout: request did not complete within requested timeout - context deadline exceeded"
    );
    assert!(
        took < Duration::from_millis(1400),
        "answered at the deadline: {took:?}"
    );
    let (st, b, _) = exchange(
        addr,
        &request("GET", &format!("{cms}/late"), "admin", 0),
        b"",
        now,
    )
    .await;
    assert!(st.starts_with("HTTP/1.1 200 "), "nothing deleted: {st} {b}");

    stop_tx.send_replace(Some(tokio::time::Instant::now()));
    let _ignored = shutdown_tx.send(());
    let _joined = task.await;
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .expect("shutdown store");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_request_spends_the_deadline_started_at_receipt() {
    let store = open_ephemeral_store();
    let pipeline = Arc::new(ApiPipeline::new(store.clone()));
    // One seat, queuing for up to 5 s.
    let apf = bob_one_seat_apf(true, Duration::from_secs(5));
    let (stop_tx, stop) = tokio::sync::watch::channel(None);
    let audit = Arc::new(AuditSink::new(64, None).unwrap());
    let (addr, task) = serve_test_listener(listener(
        pipeline,
        super::ControlPlaneStore::mvcc_snapshot,
        Arc::new(FixedTokenAuthn),
        Some(apf),
        audit.clone(),
        stop,
    ))
    .await;
    let cms = "/api/v1/namespaces/ns/configmaps";
    // Bob's stalled body holds the only seat.
    let mut holder = TcpStream::connect(addr).await.expect("connect");
    holder
        .write_all(format!("{}{{\"partial\":", request("POST", cms, "bob-token", 100)).as_bytes())
        .await
        .expect("write partial request");
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (st, b, took) = exchange(
        addr,
        &request("GET", &format!("{cms}?timeout=1s"), "bob-token", 0),
        b"",
        Duration::ZERO,
    )
    .await;
    assert!(st.starts_with("HTTP/1.1 504 "), "{st} {b}");
    let status: serde_json::Value = serde_json::from_str(&b).expect("Status JSON");
    assert_eq!(
        status["message"],
        "Timeout: request did not complete within the allotted timeout"
    );
    assert!(
        took < Duration::from_millis(2000),
        "answered at the deadline: {took:?}"
    );

    let records = audit.snapshot();
    let queued = records
        .iter()
        .find(|r| r.status_code == 504)
        .expect("timeout audit");
    assert_eq!(queued.username, "bob", "caller lost while queued");
    drop(holder);
    stop_tx.send_replace(Some(tokio::time::Instant::now()));
    task.abort();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .expect("shutdown store");
}

fn listener<S: rk_store_api::KvStore>(
    pipeline: Arc<ApiPipeline<S>>,
    storage_snapshot: fn(&S) -> Arc<rk_mvcc_cacher::Snapshot>,
    authn: Arc<dyn Authenticator>,
    apf: Option<Arc<super::ApfController>>,
    audit: Arc<AuditSink>,
    stop: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) -> Arc<Shared<S>> {
    pipeline.bind_self();
    Arc::new(Shared {
        pipeline,
        storage_snapshot,
        storage_ring_bytes: |_| 0,
        scrape: super::ScrapeConfig::default(),
        authn,
        authz: Arc::new(rk_apiserver::AlwaysAllow),
        audit,
        rbac_authoritative: Arc::new(AtomicBool::new(true)),
        rbac_syncer_healthy: Arc::new(AtomicBool::new(true)),
        ha_store: None,
        single_store: None,
        snapshot_slots: Arc::new(tokio::sync::Semaphore::new(
            super::snapshot::MAX_CONCURRENT_SNAPSHOTS,
        )),
        rbac_fresh: None,
        startup_status: None,
        admission_syncer_healthy: Arc::new(AtomicBool::new(true)),
        kind: super::ListenerKind::Api,
        node_proxy: None,
        apf,
        body_read_timeout: Duration::from_secs(10),
        anonymous_conditions: None,
        stop,
    })
}

// The interim response synchronizes the time jump with entry into body collection.
// Give the independent body reader and the parent 60 s each.
#[tokio::test]
async fn local_write_cap_includes_body_collection() {
    let store = open_ephemeral_store();
    let pipeline = Arc::new(ApiPipeline::new(store.clone()));
    let (addr, shutdown, stop, task) = spawn_test_conn_server(
        pipeline,
        bob_one_seat_apf(false, Duration::from_millis(100)),
        Duration::from_secs(60),
    )
    .await;
    let path = "/api/v1/namespaces";
    let body = br#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"too-late"}}"#;
    let head = request("POST", path, "admin", body.len())
        .replace("Host:", "Expect: 100-continue\r\nHost:");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut interim = [0; 25];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut interim))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(35)).await;
    tokio::time::resume();
    let _late = stream.write_all(body).await;
    let mut buf = [0; 12];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (get, _, _) = exchange(
        addr,
        &request("GET", "/api/v1/namespaces/too-late", "admin", 0),
        b"",
        Duration::ZERO,
    )
    .await;
    assert_eq!(
        std::str::from_utf8(&buf).unwrap(),
        "HTTP/1.1 504",
        "late object GET {get}"
    );
    assert!(get.contains(" 404 "), "{get}");
    stop.send_replace(Some(tokio::time::Instant::now()));
    let _ignored = shutdown.send(());
    let _joined = task.await;
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

struct DueStamp {
    pipeline: Arc<ApiPipeline<FailListStore>>,
    used: rk_apiserver::LegacySecretUse,
    settled: Arc<tokio::sync::Notify>,
}

impl Authenticator for DueStamp {
    fn authenticate<'a>(&'a self, _: &'a Credentials<'a>) -> rk_apiserver::auth::AuthFuture<'a> {
        use rk_apiserver::auth::BoundObjectSource;
        Box::pin(async move {
            tokio::time::timeout(
                rk_apiserver::LEGACY_STAMP_TIMEOUT,
                self.pipeline.record_legacy_token_use(&self.used),
            )
            .await
            .expect("bounded stamp")
            .expect("stamp");
            self.settled.notify_one();
            Ok(Identity::new("bob"))
        })
    }
}

async fn read_during_stamp(method: &str) {
    use rk_api_core::{Namespace, Secret};
    use rk_api_meta::ObjectMeta;
    let store = open_ephemeral_store();
    let delay_commit = Arc::new(AtomicBool::new(false));
    let pipeline = Arc::new(ApiPipeline::new(FailListStore {
        inner: store.clone(),
        fail_lists: Arc::default(),
        delay_commit: delay_commit.clone(),
    }));
    let admin = Identity::new("admin").with_group("system:masters");
    let opts = rk_apiserver::WriteOpts::new(&admin, false);
    Box::pin(pipeline.create(
        "",
        Namespace {
            metadata: ObjectMeta {
                name: "demo".into(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        },
        &opts,
    ))
    .await
    .unwrap();
    let secret = Box::pin(pipeline.create(
        "demo",
        Secret {
            metadata: ObjectMeta {
                name: "used".into(),
                namespace: "demo".into(),
                ..ObjectMeta::default()
            },
            ..Secret::default()
        },
        &opts,
    ))
    .await
    .unwrap();
    let settled = Arc::new(tokio::sync::Notify::new());
    let authn = Arc::new(DueStamp {
        pipeline: pipeline.clone(),
        used: rk_apiserver::LegacySecretUse {
            namespace: "demo".into(),
            name: "used".into(),
            uid: secret.metadata.uid,
            ..Default::default()
        },
        settled: settled.clone(),
    });
    let (_stop, rx) = tokio::sync::watch::channel(None);
    let (addr, task) = serve_test_listener(listener(
        pipeline.clone(),
        |store: &FailListStore| super::ControlPlaneStore::mvcc_snapshot(&store.inner),
        authn,
        None,
        Arc::new(AuditSink::new(64, None).unwrap()),
        rx,
    ))
    .await;
    delay_commit.store(true, Ordering::SeqCst);
    let (st, b, took) = exchange(
        addr,
        &request(
            method,
            "/api/v1/namespaces/demo?timeout=100ms",
            "bob-token",
            0,
        ),
        b"",
        Duration::ZERO,
    )
    .await;
    assert!(st.contains(" 504 "), "{st} {b}");
    assert!(!delay_commit.load(Ordering::SeqCst), "stamp submitted");
    tokio::time::timeout(Duration::from_secs(1), settled.notified())
        .await
        .expect("stamp finished");
    let stamped = pipeline
        .lookup::<Secret>("demo", "used")
        .await
        .unwrap()
        .unwrap();
    assert!(
        stamped
            .metadata
            .labels
            .unwrap()
            .contains_key(rk_authn::LEGACY_TOKEN_LAST_USED_LABEL)
    );
    assert!(
        took < Duration::from_millis(250),
        "{method} waited for stamp delivery: {took:?}"
    );
    task.abort();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_answers_before_due_stamp_settles() {
    read_during_stamp("GET").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_answers_before_due_stamp_settles() {
    read_during_stamp("HEAD").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_timeout_bytes_precede_body_and_authz() {
    malformed_timeout("").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pretty_deadline_errors_at_receipt_and_on_expiry() {
    malformed_timeout("&pretty=true").await;
    slow_body("&pretty=true").await;
}

async fn malformed_timeout(suffix: &str) {
    let store = open_ephemeral_store();
    let pipeline = Arc::new(ApiPipeline::new(store.clone()));
    let (addr, shutdown, stop, task) = spawn_test_conn_server(
        pipeline,
        bob_one_seat_apf(false, Duration::from_millis(100)),
        Duration::from_secs(10),
    )
    .await;
    let path = format!("/api/v1/namespaces?dryRun=Wrong&timeout=%FF&timeout=1s{suffix}");
    let body = br#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"late"}}"#;
    let (st, b, took) = exchange(
        addr,
        &request("POST", &path, "admin", body.len()),
        body,
        Duration::from_millis(800),
    )
    .await;
    assert!(
        st.contains(" 400 ") && b.contains("invalid timeout specified in the request URL"),
        "{st} {b}, first byte at {took:?}"
    );
    assert_eq!(b.starts_with("{\n"), !suffix.is_empty(), "{b}");
    assert!(
        took < Duration::from_millis(650),
        "waited for body: {took:?}"
    );
    stop.send_replace(Some(tokio::time::Instant::now()));
    let _ignored = shutdown.send(());
    let _joined = task.await;
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}
