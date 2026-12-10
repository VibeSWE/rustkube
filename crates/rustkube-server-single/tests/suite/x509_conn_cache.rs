//! Authn is a trust boundary (integration rulebook policy 2.2): the shipped
//! server memoizes a successful X.509 client-certificate authentication per
//! TLS connection, so these negative/positive checks drive real keep-alive
//! connections against the in-process `SingleNodeServer` HTTPS stack:
//! a certificate TLS accepts but authn rejects is `401` on EVERY request
//! of one connection (a failure is never memoized as a success, nor
//! downgraded to anonymous), a valid bearer token still authenticates each
//! request beside it, and a valid certificate keeps its exact identity
//! across requests of one connection.
//!
//! F-039 (policy 21, release server): a memoized success is bounded by the
//! verified certificate's validity, so a certificate that expires while its
//! keep-alive connection is open is `401` on the next request of THAT
//! connection (expiry is the invalidation the shipped server honours: it
//! never reloads its client CA bundle at runtime), and the memo belongs to
//! one connection and one exact chain: another certificate on another
//! connection gets its own identity, never the first connection's.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpStream;

use super::{raw_https_get, raw_https_post_json};

const SSR: &str = "/apis/authentication.k8s.io/v1/selfsubjectreviews";
const SSR_BODY: &str = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#;

/// One mTLS HTTP/1.1 keep-alive connection presenting `cert_pem`/`key_pem`.
struct Conn {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    port: u16,
}

impl Conn {
    async fn open(addr: SocketAddr, ca_pem: &str, cert_pem: &str, key_pem: &str) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        let certs: Vec<CertificateDer<'static>> = rk_authn::decode_pem_all(cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let key = rk_authn::decode_pem_single_secret(key_pem, "PRIVATE KEY").unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                certs,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("TLS must accept the certificate (authn is deferred)");
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ignored = conn.await;
        });
        Self {
            sender,
            port: addr.port(),
        }
    }

    /// POSTs a `SelfSubjectReview` on this connection (optionally with a
    /// bearer token) and returns the status and JSON body.
    async fn self_subject_review(&mut self, bearer: Option<&str>) -> (u16, Value) {
        self.sender
            .ready()
            .await
            .expect("keep-alive connection reused");
        let mut b = Request::builder()
            .method("POST")
            .uri(SSR)
            .header("host", format!("127.0.0.1:{}", self.port))
            .header("accept", "application/json")
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            b = b.header("authorization", format!("Bearer {token}"));
        }
        let resp = self
            .sender
            .send_request(
                b.body(Full::new(Bytes::from_static(SSR_BODY.as_bytes())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x509_conn_memo_never_memoizes_rejected_certs_and_keeps_valid_identity() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle.kubeconfig_path()).unwrap(),
    )
    .unwrap();

    // A real ServiceAccount token for the bearer fallback.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "TokenRequest: {body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Issued by the cluster's own client CA, so TLS (deferred verification)
    // completes, but serverAuth-only: x509 authn must reject it.
    let cluster_ca = handle.pki().signing_ca().unwrap();
    let server_only = cluster_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "kubernetes-admin",
                vec!["localhost".to_owned()],
                Vec::new(),
            ),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let mut bad = Conn::open(addr, &ca_pem, &server_only.cert_pem, &server_only.key_pem).await;
    for i in 0..3 {
        let (code, body) = bad.self_subject_review(None).await;
        assert_eq!(
            code, 401,
            "request {i} on the rejected-cert connection: {body}"
        );
        let (code, body) = bad.self_subject_review(Some(&token)).await;
        assert_eq!(
            code, 201,
            "bearer beside a rejected cert, request {i}: {body}"
        );
        assert_eq!(
            body["status"]["userInfo"]["username"], "system:serviceaccount:default:default",
            "{body}"
        );
    }

    // A valid client certificate keeps one exact identity across requests
    // of one connection (and on a second connection).
    let alice = cluster_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("x509-memo-alice", vec!["memo-devs".to_owned()]),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let mut first: Option<Value> = None;
    for _conn in 0..2 {
        let mut good = Conn::open(addr, &ca_pem, &alice.cert_pem, &alice.key_pem).await;
        for i in 0..3 {
            let (code, body) = good.self_subject_review(None).await;
            assert_eq!(code, 201, "valid cert request {i}: {body}");
            let user = body["status"]["userInfo"].clone();
            assert_eq!(user["username"], "x509-memo-alice", "{body}");
            assert!(
                user["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|g| g == "memo-devs"),
                "{body}"
            );
            match &first {
                None => first = Some(user),
                Some(f) => assert_eq!(&user, f, "identity changed across requests"),
            }
        }
    }
    handle.shutdown().await.unwrap();
}

/// Starts the shipped server; returns it with its CA PEM.
async fn started(dir: &TempDir) -> (rustkube_server_single::ServerHandle, String) {
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    (handle, ca_pem)
}

fn username(body: &Value) -> &str {
    body["status"]["userInfo"]["username"]
        .as_str()
        .unwrap_or_default()
}

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// F-039 case 1: a certificate that expires MID-CONNECTION. The first
/// request verifies and memoizes it; once the clock passes its `notAfter`
/// the next request on the SAME keep-alive connection must be re-verified
/// and rejected (`401`), never served from the memo.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x509_conn_memo_rejects_a_cert_that_expired_mid_connection() {
    let dir = TempDir::new().unwrap();
    let (handle, ca_pem) = started(&dir).await;
    let addr = handle.local_addr();
    // Self-checking window (F-186: loaded runners): the requests that warm
    // the memo must be SENT and ANSWERED before `notAfter`. A slow start that
    // overran a short TTL retries once with a longer one; never a fixed
    // sleep that assumes fast startup.
    let ca = handle.pki().signing_ca().unwrap();
    let mut warmed = None;
    for ttl in [6_u64, 30] {
        let cert = ca
            .sign_leaf(
                &rk_authn::LeafCertSpec::client("x509-memo-expiring", vec!["memo-devs".to_owned()])
                    .with_validity_secs(ttl),
                &rk_authn::SystemClock,
            )
            .unwrap();
        let mut conn = Conn::open(addr, &ca_pem, &cert.cert_pem, &cert.key_pem).await;
        let mut in_window = true;
        for i in 0..2 {
            let sent = unix_now();
            let (code, body) = conn.self_subject_review(None).await;
            let answered = unix_now();
            if sent > cert.not_after_unix || answered > cert.not_after_unix {
                in_window = false;
                break;
            }
            // Preconditions: the valid certificate authenticates (and is
            // memoized) on this connection, on more than one request.
            assert_eq!(code, 201, "precondition: valid cert request {i}: {body}");
            assert_eq!(username(&body), "x509-memo-expiring", "{body}");
        }
        if in_window {
            warmed = Some((cert, conn));
            break;
        }
    }
    let Some((short, mut conn)) = warmed else {
        panic!("precondition: request 1 after expiry (slow start overran a 6 s and a 30 s TTL)");
    };

    // Wait until the verified path is past its `notAfter` (whole seconds).
    let wait = short.not_after_unix + 1 - unix_now();
    if let Ok(secs) = u64::try_from(wait) {
        tokio::time::sleep(
            std::time::Duration::from_secs(secs) + std::time::Duration::from_millis(300),
        )
        .await;
    }
    assert!(unix_now() > short.not_after_unix, "precondition: expired");

    // Same connection (the keep-alive sender is reused), expired cert.
    for i in 0..2 {
        let (code, body) = conn.self_subject_review(None).await;
        assert_eq!(
            code, 401,
            "request {i} after notAfter on the memoized connection was served: {body}"
        );
    }
    handle.shutdown().await.unwrap();
}

/// F-039 case 2: the memo is keyed to one connection and its exact chain.
/// A different certificate on a NEW connection, opened after the first
/// connection memoized its identity, authenticates as itself; the first
/// connection keeps its own identity afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x509_conn_memo_is_never_shared_across_connections_or_chains() {
    let dir = TempDir::new().unwrap();
    let (handle, ca_pem) = started(&dir).await;
    let addr = handle.local_addr();
    let ca = handle.pki().signing_ca().unwrap();
    let sign = |cn: &str, group: &str| {
        ca.sign_leaf(
            &rk_authn::LeafCertSpec::client(cn, vec![group.to_owned()]),
            &rk_authn::SystemClock,
        )
        .unwrap()
    };
    let alice = sign("x509-memo-alice", "alice-devs");
    let bob = sign("x509-memo-bob", "bob-ops");

    let mut a = Conn::open(addr, &ca_pem, &alice.cert_pem, &alice.key_pem).await;
    let (code, body) = a.self_subject_review(None).await;
    assert_eq!(code, 201, "precondition: alice authenticates: {body}");
    assert_eq!(username(&body), "x509-memo-alice", "precondition: {body}");

    let mut b = Conn::open(addr, &ca_pem, &bob.cert_pem, &bob.key_pem).await;
    for i in 0..2 {
        let (code, body) = b.self_subject_review(None).await;
        assert_eq!(code, 201, "bob request {i}: {body}");
        assert_eq!(
            username(&body),
            "x509-memo-bob",
            "bob's connection was served another connection's identity: {body}"
        );
        let groups = body["status"]["userInfo"]["groups"].as_array().cloned();
        let groups = groups.unwrap_or_default();
        assert!(groups.iter().any(|g| g == "bob-ops"), "{body}");
        assert!(!groups.iter().any(|g| g == "alice-devs"), "{body}");
    }
    let (code, body) = a.self_subject_review(None).await;
    assert_eq!(code, 201, "{body}");
    assert_eq!(
        username(&body),
        "x509-memo-alice",
        "alice's connection changed identity after bob's: {body}"
    );
    handle.shutdown().await.unwrap();
}

/// Reads one unlabeled counter from the server's `/metrics` (absent = `0`).
async fn scrape_counter(addr: SocketAddr, ca_pem: &str, creds: (&str, &str), name: &str) -> u64 {
    let (code, body) = raw_https_get(addr, "/metrics", ca_pem, Some(creds)).await;
    assert_eq!(code, 200, "precondition: /metrics scrape: {body}");
    body.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .map_or(0, |v| v.trim().parse().unwrap())
}

/// F-057: the per-connection X.509 memo is actually USED by the shipped
/// HTTPS listener. N requests on one keep-alive connection run one full
/// chain verification and serve the rest from the memo, as counted by
/// `rustkube_x509_conn_cache_{hits,misses}_total` on `/metrics`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn x509_conn_memo_hits_are_counted_on_one_keep_alive_connection() {
    const HITS: &str = "rustkube_x509_conn_cache_hits_total";
    const MISSES: &str = "rustkube_x509_conn_cache_misses_total";
    const N: u64 = 6;
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let alice = handle
        .pki()
        .signing_ca()
        .unwrap()
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("x509-memo-counted", vec!["memo-devs".to_owned()]),
            &rk_authn::SystemClock,
        )
        .unwrap();

    // Preconditions: both families are served (each scrape is itself a
    // client-certificate request on a fresh connection, i.e. a miss).
    let hits_before = scrape_counter(addr, &ca_pem, admin, HITS).await;
    let misses_before = scrape_counter(addr, &ca_pem, admin, MISSES).await;
    assert!(
        misses_before >= 1,
        "precondition: the scrape itself is counted as a miss"
    );

    let mut conn = Conn::open(addr, &ca_pem, &alice.cert_pem, &alice.key_pem).await;
    for i in 0..N {
        let (code, body) = conn.self_subject_review(None).await;
        assert_eq!(code, 201, "precondition: valid cert request {i}: {body}");
        assert_eq!(
            body["status"]["userInfo"]["username"], "x509-memo-counted",
            "{body}"
        );
    }

    let hits = scrape_counter(addr, &ca_pem, admin, HITS).await - hits_before;
    let misses = scrape_counter(addr, &ca_pem, admin, MISSES).await - misses_before;
    // Other in-process clients may add their own hits/misses, never fewer.
    assert!(
        hits >= N - 1,
        "memo hits on one keep-alive connection: got {hits}, want >= {} (misses {misses})",
        N - 1
    );
    assert!(
        misses >= 1,
        "the first request verifies the chain: {misses}"
    );
    handle.shutdown().await.unwrap();
}
