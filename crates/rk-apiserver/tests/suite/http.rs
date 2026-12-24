//! HTTP/1.1 + HTTP/2 (plain and TLS / mTLS) end-to-end tests over
//! `127.0.0.1:0` with a hyper client.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rk_apiserver::{ApiPipeline, ApiServer, ChainAuthenticator, ServerHandle, TlsConfig};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::KvStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;

const T: Duration = Duration::from_secs(10);

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

async fn start(api: ApiPipeline<MvccCacher>) -> ServerHandle {
    ApiServer::new(Arc::new(api))
        .with_bookmark_interval(Duration::from_millis(200))
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap()
}

enum Sender {
    H1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl Sender {
    async fn open<I>(io: I, h2: bool) -> Self
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(io);
        if h2 {
            let (s, c) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .unwrap();
            tokio::spawn(c);
            Self::H2(s)
        } else {
            let (s, c) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(c);
            Self::H1(s)
        }
    }

    async fn send(&mut self, req: Request<Full<Bytes>>) -> http::Response<Incoming> {
        match self {
            Self::H1(s) => s.send_request(req).await.unwrap(),
            Self::H2(s) => s.send_request(req).await.unwrap(),
        }
    }
}

struct Client {
    addr: SocketAddr,
    h2: bool,
}

impl Client {
    async fn req(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> (u16, HeaderMap, Bytes) {
        let resp = self.open(method, path, headers, body).await;
        let code = resp.status().as_u16();
        let h = resp.headers().clone();
        let b = timeout(T, resp.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        (code, h, b)
    }

    async fn open(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> http::Response<Incoming> {
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let mut s = Sender::open(tcp, self.h2).await;
        let uri = format!("http://{}{path}", self.addr);
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", self.addr.to_string());
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        timeout(T, s.send(b.body(Full::new(Bytes::from(body))).unwrap()))
            .await
            .unwrap()
    }

    async fn json(&self, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let raw = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(body).unwrap()
        };
        let ct = if method == "PATCH" {
            "application/merge-patch+json"
        } else {
            "application/json"
        };
        let (c, _, b) = self
            .req(
                method,
                path,
                &[("content-type", ct), ("accept", "application/json")],
                raw,
            )
            .await;
        (c, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }
}

/// Reads NDJSON watch lines until `n` events arrived.
async fn read_events(body: &mut Incoming, buf: &mut Vec<u8>, n: usize) -> Vec<Value> {
    let mut out = Vec::new();
    loop {
        while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            out.push(serde_json::from_slice(&line).unwrap());
            if out.len() == n {
                return out;
            }
        }
        let frame = timeout(T, body.frame()).await.unwrap().unwrap().unwrap();
        if let Ok(d) = frame.into_data() {
            buf.extend_from_slice(&d);
        }
    }
}

/// Declares a body above `MAX_BODY_BYTES` and expects an early `413`
/// without the server reading it.
async fn oversized(addr: SocketAddr) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST {CMS} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        rk_apiserver::server::MAX_BODY_BYTES + 1
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 512];
    let n = timeout(T, tcp.read(&mut buf)).await.unwrap().unwrap();
    let line = String::from_utf8_lossy(&buf[..n]).to_string();
    line.split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "labels": {"app": "x"}}, "data": {"k": "v"}})
}

const CMS: &str = "/api/v1/namespaces/ns/configmaps";

async fn crud_and_watch(c: &Client) {
    let (code, o) = c.json("POST", CMS, &cm("a")).await;
    assert_eq!(code, 201, "{o}");
    let rv = o["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let (code, o) = c.json("GET", &format!("{CMS}/a"), &Value::Null).await;
    assert_eq!(code, 200);
    assert_eq!(o["data"]["k"], "v");
    let (code, l) = c.json("GET", CMS, &Value::Null).await;
    assert_eq!(code, 200);
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    let (code, o) = c
        .json("PATCH", &format!("{CMS}/a"), &json!({"data": {"k": "w"}}))
        .await;
    assert_eq!(code, 200, "{o}");
    let (code, s) = c.json("GET", &format!("{CMS}/missing"), &Value::Null).await;
    assert_eq!(code, 404);
    assert_eq!(s["kind"], "Status");
    assert_eq!(s["reason"], "NotFound");

    // Streaming watch from `rv`: MODIFIED, then a live ADDED, then a progress bookmark.
    let mut resp = c
        .open(
            "GET",
            &format!(
                "{CMS}?watch=true&resourceVersion={rv}&allowWatchBookmarks=true&timeoutSeconds=30"
            ),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let mut buf = Vec::new();
    let ev = read_events(resp.body_mut(), &mut buf, 1).await;
    assert_eq!(ev[0]["type"], "MODIFIED");
    assert_eq!(c.json("POST", CMS, &cm("b")).await.0, 201);
    let ev = read_events(resp.body_mut(), &mut buf, 1).await;
    assert_eq!(ev[0]["type"], "ADDED");
    assert_eq!(ev[0]["object"]["metadata"]["name"], "b");
    let ev = read_events(resp.body_mut(), &mut buf, 1).await;
    assert_eq!(ev[0]["type"], "BOOKMARK", "{ev:?}");

    // WatchList with timeoutSeconds=1 terminates on its own.
    let mut resp = c
        .open(
            "GET",
            &format!("{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&timeoutSeconds=1"),
            &[],
            Vec::new(),
        )
        .await;
    let mut buf = Vec::new();
    let ev = read_events(resp.body_mut(), &mut buf, 3).await;
    assert_eq!(ev[2]["type"], "BOOKMARK");
    assert_eq!(
        ev[2]["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"],
        "true"
    );
    let rest = timeout(T, resp.into_body().collect())
        .await
        .unwrap()
        .unwrap();
    drop(rest);
}

#[test]
fn http1_and_http2_crud_watch_and_negotiation() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        for h2 in [false, true] {
            let c = Client { addr: srv.local_addr(), h2 };
            // Isolate each protocol in its own namespace-free run: delete leftovers.
            crud_and_watch(&c).await;
            let (code, _) = c.json("DELETE", CMS, &Value::Null).await;
            assert_eq!(code, 200);

            // Protobuf negotiation + protobuf watch framing.
            let (code, h, b) = c.req("GET", "/api/v1/namespaces", &[("accept", "application/vnd.kubernetes.protobuf")], Vec::new()).await;
            assert_eq!(code, 200);
            assert!(h["content-type"].to_str().unwrap().starts_with("application/vnd.kubernetes.protobuf"));
            assert_eq!(b.get(..4), Some(&b"k8s\0"[..]));
            let mut resp = c
                .open(
                    "GET",
                    &format!("{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&timeoutSeconds=1"),
                    &[("accept", "application/vnd.kubernetes.protobuf;stream=watch")],
                    Vec::new(),
                )
                .await;
            assert!(resp.headers()["content-type"].to_str().unwrap().contains("protobuf"));
            let f = timeout(T, resp.body_mut().frame()).await.unwrap().unwrap().unwrap();
            let d = f.into_data().unwrap();
            let len = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize;
            assert!(len > 0 && d.len() >= 4);

            // Table.
            let (code, _, b) = c
                .req("GET", "/api/v1/namespaces", &[("accept", "application/json;as=Table;v=v1;g=meta.k8s.io")], Vec::new())
                .await;
            assert_eq!(code, 200);
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["kind"], "Table");
            // 406 / 415 / 413.
            assert_eq!(c.req("GET", CMS, &[("accept", "image/png")], Vec::new()).await.0, 406);
            assert_eq!(c.req("POST", CMS, &[("content-type", "text/csv")], b"x".to_vec()).await.0, 415);
            if !h2 {
                assert_eq!(oversized(c.addr).await, 413);
            }
            // Warning header.
            let (code, h, _) = c
                .req(
                    "POST",
                    &format!("{CMS}?fieldValidation=Warn"),
                    &[("content-type", "application/json")],
                    br#"{"metadata":{"name":"warned"},"bogus":true}"#.to_vec(),
                )
                .await;
            assert_eq!(code, 201);
            let w = h.get_all("warning").iter().map(|v| v.to_str().unwrap().to_owned()).collect::<Vec<_>>();
            assert!(w.iter().any(|v| v.starts_with("299 - \"") && v.contains("bogus")), "{w:?}");
            assert_eq!(c.json("DELETE", &format!("{CMS}/warned"), &Value::Null).await.0, 200);

            // Non-resource endpoints.
            let (code, _, b) = c.req("GET", "/version", &[], Vec::new()).await;
            assert_eq!(code, 200);
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["gitVersion"], "v1.38.0");
            for (p, body) in [("/healthz", "ok"), ("/livez", "ok"), ("/readyz", "ok"), ("/livez/ping", "ok")] {
                let (code, h, b) = c.req("GET", p, &[], Vec::new()).await;
                assert_eq!((code, &b[..]), (200, body.as_bytes()), "{p}");
                assert!(h["content-type"].to_str().unwrap().starts_with("text/plain"));
            }
            let (code, _, b) = c.req("GET", "/readyz?verbose", &[], Vec::new()).await;
            assert_eq!(code, 200);
            assert!(std::str::from_utf8(&b).unwrap().ends_with("readyz check passed\n"));
            assert_eq!(c.req("GET", "/livez/nope", &[], Vec::new()).await.0, 404);
            let (code, _, b) = c.req("GET", "/apis", &[], Vec::new()).await;
            assert_eq!(code, 200);
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["kind"], "APIGroupList");
            let (code, _, b) = c.req("GET", "/api/v1", &[], Vec::new()).await;
            assert_eq!(code, 200);
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["kind"], "APIResourceList");
        }
        srv.shutdown().await;
    });
}

#[test]
fn graceful_shutdown_fails_readiness() {
    rt().block_on(async {
        let api = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let srv = ApiServer::new(Arc::clone(&api))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        assert_eq!(
            Client { addr, h2: false }
                .req("GET", "/readyz", &[], Vec::new())
                .await
                .0,
            200
        );
        srv.shutdown().await;
        assert!(!api.is_ready());
        assert!(TcpStream::connect(addr).await.is_err());
    });
}

fn tls_material() -> (
    TlsConfig,
    Arc<rustls::ClientConfig>,
    Arc<rustls::ClientConfig>,
    ChainAuthenticator,
) {
    let clock = rk_authn::SystemClock;
    let ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &clock).unwrap();
    let server = ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "localhost",
                vec!["localhost".to_owned()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &clock,
        )
        .unwrap();
    let client = ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("alice", vec!["devs".to_owned()]),
            &clock,
        )
        .unwrap();
    let ca_der = CertificateDer::from(ca.cert_der().to_vec());
    let tls = TlsConfig {
        cert_chain: vec![CertificateDer::from(server.cert_der.clone())],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server.key_pkcs8_der.to_vec())),
        client_ca: vec![ca_der.clone()],
    };
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let base = || {
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
    };
    let mut with_cert = base()
        .with_client_auth_cert(
            vec![CertificateDer::from(client.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    with_cert.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut anon = base().with_no_client_auth();
    anon.alpn_protocols = vec![b"http/1.1".to_vec()];
    let bundle = rk_authn::CaBundle::from_single_der(ca.cert_der()).unwrap();
    let authn = ChainAuthenticator::new(
        rk_authn::AuthenticatorChain::new()
            .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle))),
        Arc::new(ApiPipeline::new(MvccCacher::new())),
    );
    (tls, Arc::new(with_cert), Arc::new(anon), authn)
}

struct OnlyAlice;

impl rk_apiserver::Authorizer for OnlyAlice {
    fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
        if a.identity.username == "alice" && a.identity.groups.iter().any(|g| g == "devs") {
            rk_apiserver::Decision::Allow
        } else {
            rk_apiserver::Decision::Deny(String::new())
        }
    }
}

#[test]
fn tls_mtls_identity_and_alpn() {
    rt().block_on(async {
        let (tls, with_cert, anon, authn) = tls_material();
        let api = Arc::new(ApiPipeline::new(MvccCacher::new()).with_authorizer(OnlyAlice));
        let srv = ApiServer::new(api)
            .with_authenticator(authn)
            .with_tls(tls)
            .unwrap()
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let name = ServerName::try_from("localhost").unwrap();

        // mTLS client over h2 (ALPN): x509 identity alice/devs is authorized.
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls_io = tokio_rustls::TlsConnector::from(with_cert)
            .connect(name.clone(), tcp)
            .await
            .unwrap();
        assert_eq!(tls_io.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let mut s = Sender::open(tls_io, true).await;
        let req = Request::builder()
            .method("POST")
            .uri(format!("https://localhost:{}{CMS}", addr.port()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&cm("a")).unwrap(),
            )))
            .unwrap();
        let resp = s.send(req).await;
        assert_eq!(resp.status().as_u16(), 201);

        // No client certificate (HTTP/1.1): anonymous → forbidden / unauthorized.
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls_io = tokio_rustls::TlsConnector::from(anon)
            .connect(name, tcp)
            .await
            .unwrap();
        let mut s = Sender::open(tls_io, false).await;
        let req = Request::builder()
            .method("GET")
            .uri(format!("{CMS}/a"))
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let code = s.send(req).await.status().as_u16();
        assert!(code == 401 || code == 403, "{code}");
        srv.shutdown().await;
    });
}

/// Records, per authenticated request, which connection memo served it
/// (address) and how many full X.509 verifications that memo has run.
struct MemoProbe {
    inner: ChainAuthenticator,
    seen: Arc<std::sync::Mutex<Vec<(usize, u64)>>>,
}

impl rk_apiserver::Authenticator for MemoProbe {
    fn authenticate<'a>(
        &'a self,
        creds: &'a rk_apiserver::Credentials<'a>,
    ) -> rk_apiserver::auth::AuthFuture<'a> {
        Box::pin(async move {
            let r = self.inner.authenticate(creds).await;
            if let Some(c) = creds.x509_cache {
                self.seen
                    .lock()
                    .unwrap()
                    .push((core::ptr::from_ref(c).addr(), c.full_verifications()));
            }
            r
        })
    }
}

/// The serving loop hands every request of one TLS connection (including
/// concurrent HTTP/2 streams) the same per-connection X.509 memo, so the
/// client chain is verified once per connection; a new connection gets a
/// fresh memo and verifies again.
#[test]
fn mtls_connection_verifies_client_cert_once() {
    rt().block_on(async {
        let (tls, with_cert, _anon, authn) = tls_material();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let api = Arc::new(ApiPipeline::new(MvccCacher::new()).with_authorizer(OnlyAlice));
        let srv = ApiServer::new(api)
            .with_authenticator(MemoProbe {
                inner: authn,
                seen: Arc::clone(&seen),
            })
            .with_tls(tls)
            .unwrap()
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let name = ServerName::try_from("localhost").unwrap();
        let get = || {
            Request::builder()
                .method("GET")
                .uri(format!("https://localhost:{}{CMS}", addr.port()))
                .body(Full::new(Bytes::new()))
                .unwrap()
        };
        // Both connections stay open, so their memos are distinct objects.
        let mut open = Vec::new();
        for _conn in 0..2 {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls_io = tokio_rustls::TlsConnector::from(Arc::clone(&with_cert))
                .connect(name.clone(), tcp)
                .await
                .unwrap();
            let Sender::H2(s) = Sender::open(tls_io, true).await else {
                panic!("h2 expected");
            };
            let mut streams = Vec::new();
            for _ in 0..4 {
                let mut s = s.clone();
                let req = get();
                streams.push(tokio::spawn(async move {
                    s.send_request(req).await.unwrap().status().as_u16()
                }));
            }
            for h in streams {
                assert_eq!(timeout(T, h).await.unwrap().unwrap(), 200);
            }
            let mut s = Sender::H2(s);
            for _ in 0..2 {
                assert_eq!(s.send(get()).await.status().as_u16(), 200);
            }
            open.push(s);
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 12, "{seen:?}");
        let (first, second) = seen.split_at(6);
        assert_ne!(first[0].0, second[0].0, "memo shared across connections");
        for conn in [first, second] {
            assert!(conn.iter().all(|(a, _)| *a == conn[0].0), "{seen:?}");
            // Concurrent first streams may race the cold memo; every later
            // request on the connection is served from it.
            let (concurrent, sequential) = conn.split_at(4);
            let warm = concurrent.iter().map(|(_, n)| *n).max().unwrap();
            assert!((1..=4).contains(&warm), "{seen:?}");
            for (_, n) in sequential {
                assert_eq!(*n, warm, "warm connection re-verified: {seen:?}");
            }
        }
        drop(open);
        srv.shutdown().await;
    });
}

/// Anonymous callers may impersonate `alice` / `devs` only; `alice` in
/// `devs` may do anything.
struct ImpersonateAlice;

impl rk_apiserver::Authorizer for ImpersonateAlice {
    fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
        let anon = a.identity.username == "system:anonymous";
        let ok = match a.verb {
            "impersonate" => {
                anon && matches!(
                    (a.resource, a.name),
                    ("users", "alice") | ("groups", "devs")
                )
            }
            _ => a.identity.username == "alice" && a.identity.groups.iter().any(|g| g == "devs"),
        };
        if ok {
            rk_apiserver::Decision::Allow
        } else {
            rk_apiserver::Decision::Deny(String::new())
        }
    }
}

#[test]
fn http_impersonation_headers_are_authorized() {
    rt().block_on(async {
        let srv =
            start(ApiPipeline::new(MvccCacher::new()).with_authorizer(ImpersonateAlice)).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let body = serde_json::to_vec(&cm("a")).unwrap();
        let ct = ("content-type", "application/json");
        // Without impersonation: anonymous is forbidden.
        let (code, _, _) = c.req("POST", CMS, &[ct], body.clone()).await;
        assert_eq!(code, 403);
        // Impersonating alice in devs: allowed and attributed to alice.
        let hdrs = [
            ct,
            ("impersonate-user", "alice"),
            ("impersonate-group", "devs"),
        ];
        let (code, _, b) = c.req("POST", CMS, &hdrs, body.clone()).await;
        assert_eq!(code, 201, "{}", String::from_utf8_lossy(&b));
        // A group the caller may not impersonate: 403 before any write.
        let hdrs = [
            ct,
            ("impersonate-user", "alice"),
            ("impersonate-group", "system:masters"),
        ];
        let (code, _, b) = c
            .req("POST", CMS, &hdrs, serde_json::to_vec(&cm("b")).unwrap())
            .await;
        assert_eq!(code, 403, "{}", String::from_utf8_lossy(&b));
        let msg = serde_json::from_slice::<Value>(&b).unwrap()["message"].clone();
        assert!(
            msg.as_str()
                .unwrap()
                .contains("cannot impersonate resource \"groups\""),
            "{msg}"
        );
        // A user nobody may impersonate.
        let hdrs = [ct, ("impersonate-user", "bob")];
        let (code, _, _) = c.req("POST", CMS, &hdrs, body.clone()).await;
        assert_eq!(code, 403);
        // Groups without a user are a `400 Bad Request` (upstream
        // `impersonation.go`).
        let hdrs = [ct, ("impersonate-group", "devs")];
        let (code, _, _) = c.req("POST", CMS, &hdrs, body).await;
        assert_eq!(code, 400);
        srv.shutdown().await;
    });
}

/// RB4 regression (KEP-5284 ConstrainedImpersonation): HTTP ingress enforces
/// `impersonate-on:user-info:<verb>` + `impersonate:user-info` on
/// `authentication.k8s.io/users` without legacy `impersonate` grants.
#[test]
fn rb4_http_constrained_impersonation_user_info() {
    struct ConstrainedPolicy;
    impl rk_apiserver::Authorizer for ConstrainedPolicy {
        fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
            let allow = match (a.identity.username.as_str(), a.verb) {
                ("system:anonymous", "impersonate-on:user-info:list") | ("carol", "list") => {
                    a.resource_request
                        && a.api_group.is_empty()
                        && a.resource == "pods"
                        && a.namespace == "cimp"
                }
                ("system:anonymous", "impersonate:user-info") => {
                    a.resource_request
                        && a.api_group == "authentication.k8s.io"
                        && a.resource == "users"
                        && a.name == "carol"
                }
                _ => false,
            };
            if allow {
                rk_apiserver::Decision::Allow
            } else {
                rk_apiserver::Decision::Deny(String::new())
            }
        }
    }
    rt().block_on(async {
        let srv =
            start(ApiPipeline::new(MvccCacher::new()).with_authorizer(ConstrainedPolicy)).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        // CI1: constrained impersonation succeeds for carol listing pods in cimp.
        let (code, _, b) = c
            .req(
                "GET",
                "/api/v1/namespaces/cimp/pods",
                &[("impersonate-user", "carol")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&b));

        // CI2: configmaps lacks impersonate-on:user-info:list -> 403 with exact verb.
        let (code, _, b) = c
            .req(
                "GET",
                "/api/v1/namespaces/cimp/configmaps",
                &[("impersonate-user", "carol")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 403, "{}", String::from_utf8_lossy(&b));
        let msg = serde_json::from_slice::<Value>(&b).unwrap()["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            msg.contains("cannot impersonate-on:user-info:list resource \"configmaps\""),
            "{msg}"
        );

        // P1-4: repeated Impersonate-User / Impersonate-Uid uses first value.
        let (code, _, b) = c
            .req(
                "GET",
                "/api/v1/namespaces/cimp/pods",
                &[("impersonate-user", "carol"), ("impersonate-user", "dave")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "repeated Impersonate-User must use first value: {}", String::from_utf8_lossy(&b));

        // CI3: dave lacks impersonate:user-info -> 403 on authentication.k8s.io/users.
        let (code, _, b) = c
            .req(
                "GET",
                "/api/v1/namespaces/cimp/pods",
                &[("impersonate-user", "dave")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 403, "{}", String::from_utf8_lossy(&b));
        let msg = serde_json::from_slice::<Value>(&b).unwrap()["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            msg.contains("users.authentication.k8s.io \"dave\" is forbidden")
                && msg.contains(
                    "cannot impersonate:user-info resource \"users\" in API group \"authentication.k8s.io\""
                ),
            "{msg}"
        );
        srv.shutdown().await;
    });
}

/// R3 P1.1: a non-UTF-8 / malformed `Impersonate-*` value is a `400` at
/// ingress — never silently skipped (which would run the request under the
/// original caller's identity).
#[test]
fn malformed_impersonation_header_is_rejected_at_ingress() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let addr = srv.local_addr();
        let body = serde_json::to_vec(&cm("smuggled")).unwrap();
        let mut head = format!(
            "POST {CMS} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\nimpersonate-user: ",
            body.len()
        )
        .into_bytes();
        head.extend_from_slice(b"\xffalice\r\n\r\n");
        head.extend_from_slice(&body);
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(&head).await.unwrap();
        let mut resp = Vec::new();
        timeout(T, tcp.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp).to_string();
        let code: u16 = text
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        assert_eq!(code, 400, "{text}");
        assert!(text.contains("invalid impersonate-user header value"), "{text}");
        // Nothing was written under the original (allow-all) identity.
        let c = Client {
            addr,
            h2: false,
        };
        let (code, _) = c
            .json("GET", &format!("{CMS}/smuggled"), &Value::Null)
            .await;
        assert_eq!(code, 404);
        srv.shutdown().await;
    });
}

/// Anonymous callers may impersonate `Renée` only; `Renée` may do anything.
struct ImpersonateRenee;

impl rk_apiserver::Authorizer for ImpersonateRenee {
    fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
        let ok = match a.verb {
            "impersonate" => a.identity.username == "system:anonymous" && a.name == "Ren\u{e9}e",
            _ => a.identity.username == "Ren\u{e9}e",
        };
        if ok {
            rk_apiserver::Decision::Allow
        } else {
            rk_apiserver::Decision::Deny(String::new())
        }
    }
}

/// Sends a raw HTTP/1.1 POST with one raw `impersonate-user` value.
async fn post_impersonating(addr: SocketAddr, user: &[u8], name: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = serde_json::to_vec(&cm(name)).unwrap();
    let mut head = format!(
        "POST {CMS} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\nimpersonate-user: ",
        body.len()
    )
    .into_bytes();
    head.extend_from_slice(user);
    head.extend_from_slice(b"\r\n\r\n");
    head.extend_from_slice(&body);
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&head).await.unwrap();
    let mut resp = Vec::new();
    timeout(T, tcp.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&resp).to_string();
    let code = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, text)
}

/// R4: `Impersonate-*` values are validated as UTF-8 (not visible ASCII):
/// `Renée` is impersonated, genuinely invalid bytes are still a `400`.
#[test]
fn utf8_impersonation_header_values_are_accepted() {
    rt().block_on(async {
        let srv =
            start(ApiPipeline::new(MvccCacher::new()).with_authorizer(ImpersonateRenee)).await;
        let addr = srv.local_addr();
        let (code, text) = post_impersonating(addr, "Ren\u{e9}e".as_bytes(), "renee").await;
        assert_eq!(code, 201, "{text}");
        let (code, text) = post_impersonating(addr, b"\xff\xfe", "bad").await;
        assert_eq!(code, 400, "{text}");
        assert!(
            text.contains("invalid impersonate-user header value"),
            "{text}"
        );
        let (code, text) = post_impersonating(addr, b"Ren\xc3", "trunc").await;
        assert_eq!(code, 400, "{text}");
        srv.shutdown().await;
    });
}

/// P1-2 / P2-2 hardening on `rk_apiserver::ApiServer`:
/// - Non-UTF-8 and duplicate `Authorization` headers fail closed with `401`
///   even when the configured `AuthenticatorChain` enables anonymous fallback.
/// - Non-UTF-8 `Impersonate-*` headers do not mask a `401` authentication failure.
#[test]
fn authorization_header_malformed_and_duplicate_fail_closed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn send_raw(addr: SocketAddr, req: &[u8]) -> (u16, String) {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(req).await.unwrap();
        let mut resp = Vec::new();
        timeout(T, tcp.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp).to_string();
        let code = text
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, text)
    }

    rt().block_on(async {
        let api = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let authn = ChainAuthenticator::new(
            rk_authn::AuthenticatorChain::new().with_allow_anonymous(true),
            Arc::clone(&api) as Arc<dyn rk_apiserver::BoundObjectSource>,
        );
        let srv = ApiServer::new(api)
            .with_authenticator(authn)
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();

        // Uncredentialed GET /version -> 200 (anonymous allowed).
        let (ok_code, ok_text) = send_raw(
            addr,
            format!("GET /version HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert_eq!(ok_code, 200, "{ok_text}");

        // Non-UTF-8 Authorization header -> 401 (never dropped to None / anonymous).
        let mut non_utf8_auth =
            format!("GET /version HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer ").into_bytes();
        non_utf8_auth.extend_from_slice(b"\xff\xfe\r\nconnection: close\r\n\r\n");
        let (code, text) = send_raw(addr, &non_utf8_auth).await;
        assert_eq!(
            code, 401,
            "non-UTF-8 Authorization must return 401: {text}"
        );

        // Duplicate Authorization headers -> 401 (never picks first header silently).
        let dup_auth = format!(
            "GET /version HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer first\r\nauthorization: Bearer second\r\nconnection: close\r\n\r\n"
        );
        let (code, text) = send_raw(addr, dup_auth.as_bytes()).await;
        assert_eq!(
            code, 401,
            "duplicate Authorization headers must return 401: {text}"
        );

        // Non-UTF-8 Impersonate-* + bad bearer -> 401 (never masks 401 with 400).
        let mut imp_and_bad_auth = format!(
            "GET /version HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer bad\r\nimpersonate-user: "
        )
        .into_bytes();
        imp_and_bad_auth.extend_from_slice(b"\xff\xfe\r\nconnection: close\r\n\r\n");
        let (code, text) = send_raw(addr, &imp_and_bad_auth).await;
        assert_eq!(
            code, 401,
            "non-UTF-8 Impersonate-* must not mask 401: {text}"
        );

        srv.shutdown().await;
    });
}

/// Counts bound-object reads on the real pipeline.
struct CountingBoundSource {
    api: Arc<ApiPipeline<MvccCacher>>,
    reads: std::sync::atomic::AtomicUsize,
}

impl rk_apiserver::BoundObjectSource for CountingBoundSource {
    fn prefetch<'a>(
        &'a self,
        claims: &'a rk_authn::KubernetesClaims,
    ) -> rk_apiserver::auth::BoundFuture<'a> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        rk_apiserver::BoundObjectSource::prefetch(&*self.api, claims)
    }
}

/// SECURITY (real HTTP path): a forged ServiceAccount JWT whose claims name
/// a real ServiceAccount, or an empty namespace, is the generic upstream
/// `DefaultUnauthorized` `401` with ZERO bound-object store reads. Before
/// verify-first ordering the empty-namespace token was answered `404
/// NotFound` "the server could not find the requested resource" (the
/// ServiceAccount lookup's scope check) after reading storage unauthenticated.
#[test]
fn forged_service_account_jwt_is_generic_401_without_store_reads() {
    use std::sync::atomic::Ordering;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::common::{SA_ISSUER, call, forged_jwt, json_of, sa_jwt_claims};

    async fn get_version(addr: SocketAddr, token: &str) -> (u16, String) {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /version HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        timeout(T, tcp.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp).to_string();
        let code = text
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, text)
    }

    let api = Arc::new(ApiPipeline::new(MvccCacher::new()));
    let (c, sa) = json_of(call(
        &api,
        rk_wire::Method::Post,
        "/api/v1/namespaces/ns/serviceaccounts",
        &json!({"metadata": {"name": "sa"}}),
    ));
    assert_eq!(c, 201, "{sa}");
    let sa_uid = sa["metadata"]["uid"].as_str().unwrap().to_owned();
    let issuer = Arc::new(
        rk_authn::ServiceAccountTokenAuthenticator::new(
            SA_ISSUER,
            Arc::new(rk_authn::SigningKeyRing::new(
                rk_authn::SigningKey::generate().unwrap(),
            )),
        )
        .unwrap(),
    );
    let source = Arc::new(CountingBoundSource {
        api: Arc::clone(&api),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let authn = ChainAuthenticator::new(
        rk_authn::AuthenticatorChain::new().with_service_account(Arc::clone(&issuer)),
        Arc::clone(&source) as Arc<dyn rk_apiserver::BoundObjectSource>,
    );
    let valid = issuer
        .issue_token(
            &rk_authn::IssueTokenParams::new("ns", "sa", &sa_uid),
            &rk_authn::SystemClock,
        )
        .unwrap()
        .token;
    rt().block_on(async {
        let srv = ApiServer::new(Arc::clone(&api))
            .with_authenticator(authn)
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        for token in [
            forged_jwt(&sa_jwt_claims("", "sa", &sa_uid, None)),
            forged_jwt(&sa_jwt_claims("ns", "sa", &sa_uid, None)),
        ] {
            let (code, text) = get_version(addr, &token).await;
            assert_eq!(code, 401, "{text}");
            assert!(text.contains(r#""reason":"Unauthorized""#), "{text}");
            assert!(text.contains(r#""message":"Unauthorized""#), "{text}");
        }
        assert_eq!(source.reads.load(Ordering::SeqCst), 0);
        let (code, text) = get_version(addr, &valid).await;
        assert_eq!(code, 200, "{text}");
        assert_eq!(source.reads.load(Ordering::SeqCst), 1);
        srv.shutdown().await;
    });
}

/// Token authenticator for live HTTP APF tests (`admin-token` -> `system:masters`
/// exempt; `bob-token` -> regular authenticated user `bob`).
struct ApfTestAuthn;

impl rk_apiserver::Authenticator for ApfTestAuthn {
    fn authenticate<'a>(
        &'a self,
        creds: &'a rk_apiserver::Credentials<'a>,
    ) -> core::pin::Pin<
        Box<
            dyn core::future::Future<Output = rk_apiserver::ApiResult<rk_client_api::Identity>>
                + Send
                + 'a,
        >,
    > {
        let auth = creds.authorization.map(str::to_owned);
        Box::pin(async move {
            match auth.as_deref() {
                Some("Bearer admin-token") => Ok(rk_client_api::Identity::new("admin")
                    .with_group(rk_client_api::GROUP_SYSTEM_MASTERS)
                    .with_group(rk_client_api::GROUP_SYSTEM_AUTHENTICATED)),
                Some("Bearer bob-token") => Ok(rk_client_api::Identity::new("bob")
                    .with_group(rk_client_api::GROUP_SYSTEM_AUTHENTICATED)),
                _ => Ok(rk_client_api::Identity::anonymous()),
            }
        })
    }
}

/// R1 P1-7: Live HTTP APF enforcement on `rk-apiserver` — verifies exempt
/// (`system:masters`), regular limited user, watch-init seat release, and
/// saturated `429 Too Many Requests` with `Retry-After` + PF UID headers.
#[test]
fn apf_live_http_headers_exempt_limited_watch_and_429_retry_after() {
    use rk_apf::rk_api_flowcontrol::{
        FlowSchema, FlowSchemaSpec, LimitResponse, LimitedPriorityLevelConfiguration,
        NonResourcePolicyRule, PolicyRulesWithSubjects, PriorityLevelConfiguration,
        PriorityLevelConfigurationReference, PriorityLevelConfigurationSpec, ResourcePolicyRule,
        Subject, UserSubject,
    };
    use rk_api_meta::ObjectMeta;

    let bob_pl = PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: "bob-pl".to_owned(),
            uid: rk_apf::priority_level_uid("bob-pl"),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(1),
                limit_response: LimitResponse {
                    type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    };
    let zero_catch_all = PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: rk_apf::PL_CATCH_ALL.to_owned(),
            uid: rk_apf::priority_level_uid(rk_apf::PL_CATCH_ALL),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(0),
                limit_response: LimitResponse {
                    type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    };
    let bob_fs = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "bob-fs".to_owned(),
            uid: rk_apf::flow_schema_uid("bob-fs"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "bob-pl".to_owned(),
            },
            matching_precedence: 50,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: Some(vec![Subject {
                    kind: "User".to_owned(),
                    user: Some(Box::new(UserSubject {
                        name: "bob".to_owned(),
                    })),
                    group: None,
                    service_account: None,
                }]),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["*".to_owned()]),
                    api_groups: Some(vec!["*".to_owned()]),
                    resources: Some(vec!["*".to_owned()]),
                    cluster_scope: true,
                    namespaces: Some(vec!["*".to_owned()]),
                }],
                non_resource_rules: vec![NonResourcePolicyRule {
                    verbs: Some(vec!["*".to_owned()]),
                    non_resource_urls: Some(vec!["*".to_owned()]),
                }],
            }],
        },
        ..FlowSchema::default()
    };

    let apf = Arc::new(rk_apf::ApfController::new(
        rk_apf::ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_millis(100),
            default_retry_after_secs: 2,
            apiserver_metrics: None,
        },
        &[rk_apf::mandatory_exempt_flow_schema(), bob_fs],
        &[
            rk_apf::mandatory_exempt_priority_level(),
            bob_pl,
            zero_catch_all,
        ],
    ));

    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(ApiPipeline::new(MvccCacher::new())))
            .with_authenticator(ApfTestAuthn)
            .with_apf(Arc::clone(&apf))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };

        // 1. Exempt `system:masters` request carries exact exempt PF UID headers.
        let (code, hdrs, _) = c
            .req(
                "GET",
                CMS,
                &[
                    ("authorization", "Bearer admin-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("x-kubernetes-pf-flowschema-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::flow_schema_uid(rk_apf::FS_EXEMPT).as_str())
        );
        assert_eq!(
            hdrs.get("x-kubernetes-pf-prioritylevel-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::priority_level_uid(rk_apf::PL_EXEMPT).as_str())
        );

        // 2. Regular authenticated user `bob` carries exact `bob-fs` / `bob-pl` UIDs.
        let (code, hdrs, _) = c
            .req(
                "GET",
                CMS,
                &[
                    ("authorization", "Bearer bob-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("x-kubernetes-pf-flowschema-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::flow_schema_uid("bob-fs").as_str())
        );
        assert_eq!(
            hdrs.get("x-kubernetes-pf-prioritylevel-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::priority_level_uid("bob-pl").as_str())
        );

        // 3. Watch response carries PF UID headers AND releases watch-init seat
        //    so a concurrent request by `bob` still succeeds on the 1-seat level.
        let watch_resp = c
            .open(
                "GET",
                &format!("{CMS}?watch=true&timeoutSeconds=5"),
                &[
                    ("authorization", "Bearer bob-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(watch_resp.status().as_u16(), 200);
        assert_eq!(
            watch_resp
                .headers()
                .get("x-kubernetes-pf-flowschema-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::flow_schema_uid("bob-fs").as_str())
        );
        assert_eq!(
            watch_resp
                .headers()
                .get("x-kubernetes-pf-prioritylevel-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::priority_level_uid("bob-pl").as_str())
        );
        // The watch pump releases the watch-init seat once the initial events
        // are sent (upstream also holds it until the watch is initialized),
        // asynchronously to the response headers the client already holds:
        // a request fired the instant those headers arrive can still see the
        // 1-seat level busy (429; ~1 in 10 Colab runs since 2026-12-06). Assert
        // the seat is released promptly, not before the headers: the retry
        // window (<= 2 s) is well inside the watch's 5 s lifetime, so a seat
        // held for the whole watch still fails.
        let bob = [
            ("authorization", "Bearer bob-token"),
            ("accept", "application/json"),
        ];
        let (mut code, _, _) = c.req("GET", CMS, &bob, Vec::new()).await;
        for _ in 0..100 {
            if code != 429 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            (code, _, _) = c.req("GET", CMS, &bob, Vec::new()).await;
        }
        assert_eq!(code, 200, "open watch must not hold APF seat after init");
        drop(watch_resp);

        // 4. Saturate `bob-pl`'s single seat -> live HTTP request gets 429 with
        //    Retry-After, both PF UID headers, and K8s Status JSON payload.
        let bob_req = rk_apf::RequestInfo::resource("bob", "list", "", "configmaps")
            .with_namespace("default");
        let held = apf
            .acquire(&bob_req, rk_apf::WorkEstimate::single())
            .await
            .expect("occupy bob-pl single seat");

        let (code, hdrs, body) = c
            .req(
                "GET",
                CMS,
                &[
                    ("authorization", "Bearer bob-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 429);
        assert_eq!(
            hdrs.get("retry-after").and_then(|v| v.to_str().ok()),
            Some("2")
        );
        assert_eq!(
            hdrs.get("x-kubernetes-pf-flowschema-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::flow_schema_uid("bob-fs").as_str())
        );
        assert_eq!(
            hdrs.get("x-kubernetes-pf-prioritylevel-uid")
                .and_then(|v| v.to_str().ok()),
            Some(rk_apf::priority_level_uid("bob-pl").as_str())
        );
        let status: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["kind"], "Status");
        assert_eq!(status["reason"], "TooManyRequests");
        assert_eq!(status["code"], 429);
        assert_eq!(status["details"]["retryAfterSeconds"], 2);

        // Exempt `system:masters` still succeeds while `bob-pl` is saturated.
        let (code, _, _) = c
            .req(
                "GET",
                CMS,
                &[
                    ("authorization", "Bearer admin-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);

        // Releasing the seat restores `bob`'s access immediately.
        drop(held);
        let (code, _, _) = c
            .req(
                "GET",
                CMS,
                &[
                    ("authorization", "Bearer bob-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);

        srv.shutdown().await;
    });
}

/// APF controller for bob with distinct FlowSchemas / PriorityLevels for
/// `configmaps` `watch` (`pl-watch`), `list` (`pl-list`) and `/healthz`
/// (`pl-health`), so the PF UID headers reveal the classified verb.
fn apf_verb_classifier() -> Arc<rk_apf::ApfController> {
    use rk_apf::rk_api_flowcontrol::{
        FlowSchema, FlowSchemaSpec, LimitResponse, LimitedPriorityLevelConfiguration,
        NonResourcePolicyRule, PolicyRulesWithSubjects, PriorityLevelConfiguration,
        PriorityLevelConfigurationReference, PriorityLevelConfigurationSpec, ResourcePolicyRule,
        Subject, UserSubject,
    };
    use rk_api_meta::ObjectMeta;

    let make_pl = |name: &str, shares: i32| PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: rk_apf::priority_level_uid(name),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(shares),
                limit_response: LimitResponse {
                    type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    };

    let bob_subject = || {
        Some(vec![Subject {
            kind: "User".to_owned(),
            user: Some(Box::new(UserSubject {
                name: "bob".to_owned(),
            })),
            group: None,
            service_account: None,
        }])
    };

    let fs_watch_cm = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "bob-watch-cm".to_owned(),
            uid: rk_apf::flow_schema_uid("bob-watch-cm"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "pl-watch".to_owned(),
            },
            matching_precedence: 20,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: bob_subject(),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["watch".to_owned()]),
                    api_groups: Some(vec![String::new()]),
                    resources: Some(vec!["configmaps".to_owned()]),
                    cluster_scope: false,
                    namespaces: Some(vec!["default".to_owned()]),
                }],
                non_resource_rules: Vec::new(),
            }],
        },
        ..FlowSchema::default()
    };
    let fs_list_cm = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "bob-list-cm".to_owned(),
            uid: rk_apf::flow_schema_uid("bob-list-cm"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "pl-list".to_owned(),
            },
            matching_precedence: 30,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: bob_subject(),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["list".to_owned()]),
                    api_groups: Some(vec![String::new()]),
                    resources: Some(vec!["configmaps".to_owned()]),
                    cluster_scope: false,
                    namespaces: Some(vec!["default".to_owned()]),
                }],
                non_resource_rules: Vec::new(),
            }],
        },
        ..FlowSchema::default()
    };
    let fs_healthz = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "bob-healthz".to_owned(),
            uid: rk_apf::flow_schema_uid("bob-healthz"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "pl-health".to_owned(),
            },
            matching_precedence: 40,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: bob_subject(),
                resource_rules: Vec::new(),
                non_resource_rules: vec![NonResourcePolicyRule {
                    verbs: Some(vec!["get".to_owned()]),
                    non_resource_urls: Some(vec!["/healthz".to_owned()]),
                }],
            }],
        },
        ..FlowSchema::default()
    };

    Arc::new(rk_apf::ApfController::new(
        rk_apf::ApfConfig {
            max_requests_inflight: 12,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &[
            rk_apf::mandatory_exempt_flow_schema(),
            fs_watch_cm,
            fs_list_cm,
            fs_healthz,
        ],
        &[
            rk_apf::mandatory_exempt_priority_level(),
            make_pl("pl-watch", 4),
            make_pl("pl-list", 4),
            make_pl("pl-health", 4),
            make_pl(rk_apf::PL_CATCH_ALL, 0),
        ],
    ))
}

/// R4 P1-1: APF classification uses the REST router's canonical
/// `rk_wire::parse_request` (percent-decoded path/query, legacy `/watch/`
/// prefix, named watches), so equivalent URLs ALWAYS hit the exact same
/// FlowSchema and PriorityLevelConfiguration UIDs.
#[test]
fn apf_r4_p1_1_classifies_from_canonical_wire_request_info() {
    let apf = apf_verb_classifier();

    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(ApiPipeline::new(MvccCacher::new())))
            .with_authenticator(ApfTestAuthn)
            .with_apf(apf)
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let bob_hdrs = [
            ("authorization", "Bearer bob-token"),
            ("accept", "application/json"),
        ];

        let pf_uids = |hdrs: &HeaderMap| -> (String, String) {
            (
                hdrs.get("x-kubernetes-pf-flowschema-uid")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned(),
                hdrs.get("x-kubernetes-pf-prioritylevel-uid")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned(),
            )
        };

        // 1. Normal vs percent-encoded LIST path.
        let (c1, h1, _) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps",
                &bob_hdrs,
                Vec::new(),
            )
            .await;
        let (c2, h2, _) = c
            .req(
                "GET",
                "/api/v1/namespaces/%64efault/%63onfigmaps",
                &bob_hdrs,
                Vec::new(),
            )
            .await;
        assert_eq!(c1, 200);
        assert_eq!(c2, 200);
        assert_eq!(
            pf_uids(&h1),
            (
                rk_apf::flow_schema_uid("bob-list-cm"),
                rk_apf::priority_level_uid("pl-list"),
            )
        );
        assert_eq!(pf_uids(&h1), pf_uids(&h2));

        // 2. Normal watch vs percent-encoded path+query watch vs legacy `/api/v1/watch/...`.
        let watch_paths = [
            "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=1",
            "/api/v1/namespaces/%64efault/%63onfigmaps?%77atch=true&timeoutSeconds=1",
            "/api/v1/watch/namespaces/default/configmaps?timeoutSeconds=1",
            "/api/v1/watch/namespaces/%64efault/%63onfigmaps?timeoutSeconds=1",
            "/api/v1/namespaces/default/configmaps?watch=true&fieldSelector=metadata.name%3Dcm1&timeoutSeconds=1",
            "/api/v1/watch/namespaces/default/configmaps/cm1?timeoutSeconds=1",
        ];
        let expected_watch = (
            rk_apf::flow_schema_uid("bob-watch-cm"),
            rk_apf::priority_level_uid("pl-watch"),
        );
        for path in watch_paths {
            let resp = c.open("GET", path, &bob_hdrs, Vec::new()).await;
            assert_eq!(resp.status().as_u16(), 200, "path={path}");
            assert_eq!(
                pf_uids(resp.headers()),
                expected_watch,
                "canonical APF classification mismatch for {path}"
            );
            drop(resp);
        }

        // 3. Normal vs percent-encoded non-resource `/healthz`.
        let (hc1, hh1, _) = c.req("GET", "/healthz", &bob_hdrs, Vec::new()).await;
        let (hc2, hh2, _) = c.req("GET", "/%68ealthz", &bob_hdrs, Vec::new()).await;
        assert_eq!(hc1, 200);
        assert_eq!(hc2, 200);
        assert_eq!(
            pf_uids(&hh1),
            (
                rk_apf::flow_schema_uid("bob-healthz"),
                rk_apf::priority_level_uid("pl-health"),
            )
        );
        assert_eq!(pf_uids(&hh1), pf_uids(&hh2));

        srv.shutdown().await;
    });
}

/// APF controller routing every `bob` resource request to the 1-seat queued
/// `bob-pl` (`request_wait_limit = 5s`) with a zero-seat `catch-all`.
fn apf_one_seat_bob() -> Arc<rk_apf::ApfController> {
    use rk_apf::rk_api_flowcontrol::{
        FlowSchema, FlowSchemaSpec, LimitResponse, LimitedPriorityLevelConfiguration,
        PolicyRulesWithSubjects, PriorityLevelConfiguration, PriorityLevelConfigurationReference,
        PriorityLevelConfigurationSpec, QueuingConfiguration, ResourcePolicyRule, Subject,
        UserSubject,
    };
    use rk_api_meta::ObjectMeta;

    let bob_pl = PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: "bob-pl".to_owned(),
            uid: rk_apf::priority_level_uid("bob-pl"),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(1),
                limit_response: LimitResponse {
                    type_: rk_apf::LIMIT_RESPONSE_QUEUE.to_owned(),
                    queuing: Some(Box::new(QueuingConfiguration {
                        queues: 4,
                        hand_size: 1,
                        queue_length_limit: 4,
                    })),
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    };
    let zero_catch_all = PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: rk_apf::PL_CATCH_ALL.to_owned(),
            uid: rk_apf::priority_level_uid(rk_apf::PL_CATCH_ALL),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(0),
                limit_response: LimitResponse {
                    type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    };
    let bob_fs = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "bob-fs".to_owned(),
            uid: rk_apf::flow_schema_uid("bob-fs"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "bob-pl".to_owned(),
            },
            matching_precedence: 50,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: Some(vec![Subject {
                    kind: "User".to_owned(),
                    user: Some(Box::new(UserSubject {
                        name: "bob".to_owned(),
                    })),
                    group: None,
                    service_account: None,
                }]),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["*".to_owned()]),
                    api_groups: Some(vec!["*".to_owned()]),
                    resources: Some(vec!["*".to_owned()]),
                    cluster_scope: true,
                    namespaces: Some(vec!["*".to_owned()]),
                }],
                non_resource_rules: Vec::new(),
            }],
        },
        ..FlowSchema::default()
    };

    Arc::new(rk_apf::ApfController::new(
        rk_apf::ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &[rk_apf::mandatory_exempt_flow_schema(), bob_fs],
        &[
            rk_apf::mandatory_exempt_priority_level(),
            bob_pl,
            zero_catch_all,
        ],
    ))
}

/// R4 P1-2: WatchList (`sendInitialEvents=true`) holds its APF permit inside
/// the stream pump until the `k8s.io/initial-events-end` bookmark is emitted
/// (or the stream disconnects), preventing concurrent initial snapshots from
/// exceeding a 1-seat priority level.
#[test]
fn apf_r4_p1_2_watchlist_holds_permit_until_initial_events_end() {
    let apf = apf_one_seat_bob();

    rt().block_on(async {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));

        // Populate 100 ConfigMaps (~2 KiB each -> >4 KiB H2 stream window +
        // 64-frame watch buffer) so an unread HTTP/2 WatchList deterministically
        // stalls mid-snapshot before emitting `k8s.io/initial-events-end`.
        let item_count = 100usize;
        let payload = "x".repeat(2048);
        let admin_id = rk_client_api::Identity::new("admin")
            .with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
        let write_opts = rk_apiserver::WriteOpts::new(&admin_id, false);
        for i in 0..item_count {
            let mut cm_obj = rk_api_core::ConfigMap::default();
            cm_obj.metadata.name = format!("cm-{i:03}");
            cm_obj.data = Some(std::collections::BTreeMap::from([(
                "blob".to_owned(),
                payload.clone(),
            )]));
            pipeline
                .create::<rk_api_core::ConfigMap>("ns", cm_obj, &write_opts)
                .await
                .unwrap();
        }

        let srv = ApiServer::new(pipeline)
            .with_authenticator(ApfTestAuthn)
            .with_apf(Arc::clone(&apf))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();

        let open_h2_small_window = |addr: SocketAddr, path: String| async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .adaptive_window(false)
                .initial_stream_window_size(4096)
                .handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(conn);
            let req = Request::builder()
                .method("GET")
                .uri(format!("http://{addr}{path}"))
                .header("host", addr.to_string())
                .header("authorization", "Bearer bob-token")
                .header("accept", "application/json")
                .body(Full::new(Bytes::new()))
                .unwrap();
            timeout(T, sender.send_request(req)).await.unwrap().unwrap()
        };

        let wl_path = format!(
            "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&timeoutSeconds=15"
        );
        let bob_hdrs = [
            ("authorization", "Bearer bob-token"),
            ("accept", "application/json"),
        ];

        // 1. Open WatchList #1 over HTTP/2 with a 4 KiB stream window and do NOT
        //    read its body yet -> stalls mid-snapshot before `initial-events-end`.
        let watch1 = open_h2_small_window(srv.local_addr(), wl_path.clone()).await;
        assert_eq!(watch1.status().as_u16(), 200);

        // 2. Launch WatchList #2 concurrently on the 1-seat `bob-pl`.
        let addr = srv.local_addr();
        let wl_path2 = wl_path.clone();
        let watch2_task = tokio::spawn(async move {
            let c2 = Client { addr, h2: true };
            c2.open(
                "GET",
                &wl_path2,
                &[
                    ("authorization", "Bearer bob-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await
        });

        // Wait until WatchList #2 is queued behind WatchList #1's held seat.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while apf
            .level_stats("bob-pl")
            .is_some_and(|s| s.queued_requests == 0)
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "WatchList #2 should queue behind stalled WatchList #1"
            );
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !watch2_task.is_finished(),
            "WatchList #2 must NOT acquire seat before WatchList #1 emits initial-events-end"
        );
        assert_eq!(apf.level_stats("bob-pl").unwrap().seats_in_use, 1);

        // 3. Drain WatchList #1 through its `k8s.io/initial-events-end` bookmark
        //    while keeping WatchList #1's stream OPEN.
        let mut body1 = watch1.into_body();
        let mut buf1 = Vec::new();
        let evs1 = read_events(&mut body1, &mut buf1, item_count + 1).await;
        assert_eq!(evs1.len(), item_count + 1);
        let last1 = evs1.last().unwrap();
        assert_eq!(last1["type"], "BOOKMARK");
        assert_eq!(
            last1["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"],
            "true"
        );

        // 4. WatchList #2 MUST now immediately acquire the released seat and
        //    deliver its own initial-events-end bookmark while WatchList #1 is still open!
        let watch2 = timeout(Duration::from_secs(3), watch2_task)
            .await
            .expect("WatchList #2 must proceed once WatchList #1 emits initial-events-end")
            .expect("watch2 join");
        assert_eq!(watch2.status().as_u16(), 200);
        let mut body2 = watch2.into_body();
        let mut buf2 = Vec::new();
        let evs2 = read_events(&mut body2, &mut buf2, item_count + 1).await;
        assert_eq!(evs2.last().unwrap()["type"], "BOOKMARK");
        assert_eq!(
            evs2.last().unwrap()["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"],
            "true"
        );

        drop(body1);
        drop(body2);

        // 5. Verify disconnecting a stalled WatchList also releases its seat promptly.
        let watch3 = open_h2_small_window(srv.local_addr(), wl_path.clone()).await;
        assert_eq!(watch3.status().as_u16(), 200);
        assert_eq!(apf.level_stats("bob-pl").unwrap().seats_in_use, 1);
        drop(watch3);

        let c1 = Client {
            addr: srv.local_addr(),
            h2: true,
        };
        let (code, _, _) = c1.req("GET", CMS, &bob_hdrs, Vec::new()).await;
        assert_eq!(code, 200, "dropping stalled WatchList must release seat");
        assert_eq!(apf.metrics().current_seats_in_use, 0);

        srv.shutdown().await;
    });
}

/// R4 P1-3: A stalled/incomplete request body times out with `408 Request Timeout`
/// (with `metav1.Status` JSON and PF headers) and immediately releases the APF
/// seat so subsequent requests on a 1-seat level succeed with `200`.
#[test]
fn apf_r4_p1_3_body_read_timeout_returns_408_and_releases_seat() {
    use rk_apf::rk_api_flowcontrol::{
        FlowSchema, FlowSchemaSpec, LimitResponse, LimitedPriorityLevelConfiguration,
        PolicyRulesWithSubjects, PriorityLevelConfiguration, PriorityLevelConfigurationReference,
        PriorityLevelConfigurationSpec, ResourcePolicyRule, Subject, UserSubject,
    };
    use rk_api_meta::ObjectMeta;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let bob_pl = PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: "bob-pl".to_owned(),
            uid: rk_apf::priority_level_uid("bob-pl"),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(1),
                limit_response: LimitResponse {
                    type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    };
    let zero_catch_all = PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: rk_apf::PL_CATCH_ALL.to_owned(),
            uid: rk_apf::priority_level_uid(rk_apf::PL_CATCH_ALL),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(0),
                limit_response: LimitResponse {
                    type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    };
    let bob_fs = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "bob-fs".to_owned(),
            uid: rk_apf::flow_schema_uid("bob-fs"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "bob-pl".to_owned(),
            },
            matching_precedence: 50,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: Some(vec![Subject {
                    kind: "User".to_owned(),
                    user: Some(Box::new(UserSubject {
                        name: "bob".to_owned(),
                    })),
                    group: None,
                    service_account: None,
                }]),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["*".to_owned()]),
                    api_groups: Some(vec!["*".to_owned()]),
                    resources: Some(vec!["*".to_owned()]),
                    cluster_scope: true,
                    namespaces: Some(vec!["*".to_owned()]),
                }],
                non_resource_rules: Vec::new(),
            }],
        },
        ..FlowSchema::default()
    };

    let apf = Arc::new(rk_apf::ApfController::new(
        rk_apf::ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_millis(100),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &[rk_apf::mandatory_exempt_flow_schema(), bob_fs],
        &[
            rk_apf::mandatory_exempt_priority_level(),
            bob_pl,
            zero_catch_all,
        ],
    ));

    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(ApiPipeline::new(MvccCacher::new())))
            .with_authenticator(ApfTestAuthn)
            .with_apf(Arc::clone(&apf))
            .with_body_read_timeout(Duration::from_millis(150))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();

        // Send headers declaring Content-Length: 100 with only 11 bytes of body, then stall!
        let mut raw = TcpStream::connect(srv.local_addr()).await.unwrap();
        let req_bytes = format!(
            "POST {CMS} HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer bob-token\r\n\
             Accept: application/json\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 100\r\n\
             \r\n\
             {{\"partial\":"
        );
        raw.write_all(req_bytes.as_bytes()).await.unwrap();
        raw.flush().await.unwrap();

        let mut resp_buf = Vec::new();
        timeout(Duration::from_secs(3), raw.read_to_end(&mut resp_buf))
            .await
            .expect("stalled request body must time out promptly")
            .expect("read 408 response");
        let resp_text = String::from_utf8(resp_buf).expect("UTF-8 HTTP response");
        let (head, body) = resp_text
            .split_once("\r\n\r\n")
            .expect("valid HTTP response framing");
        assert!(
            head.starts_with("HTTP/1.1 408 "),
            "expected 408 Request Timeout, got: {head}"
        );
        let head_lower = head.to_ascii_lowercase();
        assert!(
            head_lower.contains(&format!(
                "x-kubernetes-pf-flowschema-uid: {}",
                rk_apf::flow_schema_uid("bob-fs")
            )),
            "missing FlowSchema UID header in 408 response: {head}"
        );
        assert!(
            head_lower.contains(&format!(
                "x-kubernetes-pf-prioritylevel-uid: {}",
                rk_apf::priority_level_uid("bob-pl")
            )),
            "missing PriorityLevel UID header in 408 response: {head}"
        );
        let status: Value = serde_json::from_str(body).expect("Status JSON body");
        assert_eq!(status["kind"], "Status");
        assert_eq!(status["code"], 408);
        assert_eq!(status["reason"], "Timeout");

        // The seat MUST be released immediately so a subsequent request gets 200.
        assert_eq!(apf.metrics().current_seats_in_use, 0);
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let (code, _, _) = c
            .req(
                "GET",
                CMS,
                &[
                    ("authorization", "Bearer bob-token"),
                    ("accept", "application/json"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(apf.metrics().current_seats_in_use, 0);

        srv.shutdown().await;
    });
}

/// The `(FlowSchema UID, PriorityLevel UID)` APF response headers.
fn pf_uids(hdrs: &HeaderMap) -> (String, String) {
    let get = |name: &str| {
        hdrs.get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    (
        get("x-kubernetes-pf-flowschema-uid"),
        get("x-kubernetes-pf-prioritylevel-uid"),
    )
}

/// R5 P1-1: a collection request whose `watch` value has a malformed
/// percent-escape (`watch=%ZZ`) is routed by `rk_wire::parse_request` (and so
/// executed by REST) as a `LIST`; APF must classify it as `LIST` too, charging
/// the LIST FlowSchema / PriorityLevel rather than the WATCH ones.
#[test]
fn apf_r5_p1_1_malformed_watch_escape_classified_as_list() {
    let apf = apf_verb_classifier();
    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(ApiPipeline::new(MvccCacher::new())))
            .with_authenticator(ApfTestAuthn)
            .with_apf(apf)
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let bob_hdrs = [
            ("authorization", "Bearer bob-token"),
            ("accept", "application/json"),
        ];
        let list_uids = (
            rk_apf::flow_schema_uid("bob-list-cm"),
            rk_apf::priority_level_uid("pl-list"),
        );
        let watch_uids = (
            rk_apf::flow_schema_uid("bob-watch-cm"),
            rk_apf::priority_level_uid("pl-watch"),
        );

        for path in [
            "/api/v1/namespaces/default/configmaps?watch=%ZZ",
            "/api/v1/namespaces/default/configmaps?watch=%Z",
            "/api/v1/namespaces/default/configmaps?%77atch=tr%ZZue",
        ] {
            let (code, hdrs, body) = c.req("GET", path, &bob_hdrs, Vec::new()).await;
            assert_eq!(code, 200, "path={path}: {}", String::from_utf8_lossy(&body));
            let v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["kind"], "ConfigMapList", "REST executes LIST for {path}");
            assert_eq!(
                pf_uids(&hdrs),
                list_uids,
                "APF must charge the LIST FlowSchema/PL for {path}"
            );
        }

        // A later well-formed `watch=true` is still a WATCH for both REST and APF.
        let resp = c
            .open(
                "GET",
                "/api/v1/namespaces/default/configmaps?watch=%ZZ&watch=true&timeoutSeconds=1",
                &bob_hdrs,
                Vec::new(),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(pf_uids(resp.headers()), watch_uids);
        drop(resp);

        srv.shutdown().await;
    });
}

/// Opens an HTTP/2 `GET` as `bob` with a 4 KiB stream window, so an unread
/// response body stalls the server-side watch pump.
async fn open_h2_small_window(addr: SocketAddr, path: &str) -> http::Response<Incoming> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(false)
        .initial_stream_window_size(4096)
        .handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .method("GET")
        .uri(format!("http://{addr}{path}"))
        .header("host", addr.to_string())
        .header("authorization", "Bearer bob-token")
        .header("accept", "application/json")
        .body(Full::new(Bytes::new()))
        .unwrap();
    timeout(T, sender.send_request(req)).await.unwrap().unwrap()
}

/// R5 P1-2: a watch with a *hidden* initial snapshot (unset RV, no
/// `sendInitialEvents`) whose hidden initial-events-end bookmark is consumed
/// in the same poll that returns an already-queued live event must release
/// its APF seat BEFORE sending that live event: with a slow reader stalling
/// the live stream, a second request on the 1-seat level still succeeds
/// immediately.
#[test]
fn apf_r5_p1_2_hidden_snapshot_releases_seat_before_stalled_live_event() {
    let apf = apf_one_seat_bob();

    rt().block_on(async {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let payload = "x".repeat(2048);
        let admin_id =
            rk_client_api::Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
        let write_opts = rk_apiserver::WriteOpts::new(&admin_id, false);
        let cm_with_blob = |name: String| {
            let mut cm_obj = rk_api_core::ConfigMap::default();
            cm_obj.metadata.name = name;
            cm_obj.data = Some(std::collections::BTreeMap::from([(
                "blob".to_owned(),
                payload.clone(),
            )]));
            cm_obj
        };

        // ~200 KiB initial snapshot: far beyond the 4 KiB stream window plus
        // the 64-frame watch buffer, so the unread watch stalls mid-snapshot.
        let snapshot_count = 100usize;
        for i in 0..snapshot_count {
            pipeline
                .create::<rk_api_core::ConfigMap>(
                    "ns",
                    cm_with_blob(format!("snap-{i:03}")),
                    &write_opts,
                )
                .await
                .unwrap();
        }

        let srv = ApiServer::new(Arc::clone(&pipeline))
            .with_authenticator(ApfTestAuthn)
            .with_apf(Arc::clone(&apf))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();

        // 1. Hidden-snapshot watch (no initial-events-end bookmark on the wire).
        let watch =
            open_h2_small_window(addr, &format!("{CMS}?watch=true&timeoutSeconds=30")).await;
        assert_eq!(watch.status().as_u16(), 200);
        assert_eq!(apf.level_stats("bob-pl").unwrap().seats_in_use, 1);

        // 2. While the pump is stalled mid-snapshot, queue far more live events
        //    behind the hidden bookmark than the stream window + watch buffer
        //    can absorb, so every subsequent poll is immediately `Ready`.
        for i in 0..150 {
            pipeline
                .create::<rk_api_core::ConfigMap>(
                    "ns",
                    cm_with_blob(format!("live-{i:03}")),
                    &write_opts,
                )
                .await
                .unwrap();
        }
        assert_eq!(
            apf.level_stats("bob-pl").unwrap().seats_in_use,
            1,
            "seat is held while the initial snapshot is still being delivered"
        );

        // 3. Read exactly the initial snapshot, then stop reading: the pump
        //    consumes the hidden bookmark together with the first live event
        //    and the live stream stalls on the slow reader.
        let mut body = watch.into_body();
        let mut buf = Vec::new();
        let evs = read_events(&mut body, &mut buf, snapshot_count).await;
        assert!(evs.iter().all(|e| e["type"] == "ADDED"));
        assert!(evs.iter().all(|e| {
            e["object"]["metadata"]["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("snap-"))
        }));

        // 4. A second request on the 1-seat level succeeds without waiting for
        //    the stalled live event to be delivered.
        let c = Client { addr, h2: true };
        let bob_hdrs = [
            ("authorization", "Bearer bob-token"),
            ("accept", "application/json"),
        ];
        let (code, _, _) = timeout(
            Duration::from_secs(3),
            c.req("GET", CMS, &bob_hdrs, Vec::new()),
        )
        .await
        .expect("seat must be released before the stalled live event is sent");
        assert_eq!(code, 200);

        // The watch itself is still open and streaming live events.
        let live = read_events(&mut body, &mut buf, 1).await;
        assert_eq!(live[0]["type"], "ADDED");
        assert!(
            live[0]["object"]["metadata"]["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("live-"))
        );

        drop(body);
        srv.shutdown().await;
        assert_eq!(apf.metrics().current_seats_in_use, 0);
    });
}

#[test]
fn watch_invalid_resource_version_matches_upstream_diagnostic() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let (code, _, body) = c
            .req(
                "GET",
                &format!("{CMS}?watch=1&timeoutSeconds=3&resourceVersion=notanumber"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 400);
        let st: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(st["kind"], "Status");
        assert_eq!(st["code"], 400);
        let msg = st["message"].as_str().unwrap_or("");
        assert_eq!(
            msg,
            r#"resourceVersion: Invalid value: "notanumber": strconv.ParseUint: parsing "notanumber": invalid syntax"#,
        );

        let (code_ovf, _, body_ovf) = c
            .req(
                "GET",
                &format!("{CMS}?watch=1&timeoutSeconds=3&resourceVersion=99999999999999999999999999"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code_ovf, 400);
        let st_ovf: Value = serde_json::from_slice(&body_ovf).unwrap();
        assert_eq!(st_ovf["kind"], "Status");
        assert_eq!(st_ovf["code"], 400);
        assert_eq!(
            st_ovf["message"].as_str().unwrap_or(""),
            r#"resourceVersion: Invalid value: "99999999999999999999999999": strconv.ParseUint: parsing "99999999999999999999999999": value out of range"#,
        );
        srv.shutdown().await;
    });
}

#[test]
fn delete_collection_invalid_table_include_object_does_not_mutate_storage() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        for name in ["keep-a", "keep-b"] {
            let (code, body) = c.json("POST", CMS, &cm(name)).await;
            assert_eq!(code, 201, "{body}");
        }

        // Collection DELETE with `as=Table` + invalid `includeObject=Bogus` must
        // fail with 400 BadRequest BEFORE deleting any ConfigMap from storage.
        let (code, _, body) = c
            .req(
                "DELETE",
                &format!("{CMS}?includeObject=Bogus"),
                &[("accept", "application/json;as=Table;v=v1;g=meta.k8s.io")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 400, "body={}", String::from_utf8_lossy(&body));
        let st: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(st["kind"], "Status");
        assert_eq!(st["code"], 400);
        assert_eq!(st["reason"], "BadRequest");

        // Both ConfigMaps MUST still exist untouched in storage.
        let (list_code, list_body) = c.json("GET", CMS, &Value::Null).await;
        assert_eq!(list_code, 200, "{list_body}");
        let mut names: Vec<&str> = list_body["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|it| it["metadata"]["name"].as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["keep-a", "keep-b"]);

        srv.shutdown().await;
    });
}

#[test]
fn accept_encoding_negotiation_vary_and_scale_cache_control() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };

        // Seed a small ConfigMap and a large (>= 128 KiB) ConfigMap.
        let (code, body) = c.json("POST", CMS, &cm("small")).await;
        assert_eq!(code, 201, "{body}");
        let big_cm = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "big"},
            "data": {"blob": "x".repeat(160 * 1024)},
        });
        let (code, body) = c.json("POST", CMS, &big_cm).await;
        assert_eq!(code, 201, "{body}");

        // 1. `gzip, identity;q=0` forces gzip even on small responses, with `Vary: Accept-Encoding`.
        let (code, hdrs, body) = c
            .req(
                "GET",
                &format!("{CMS}/small"),
                &[
                    ("accept", "application/json"),
                    ("accept-encoding", "gzip, identity;q=0"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("content-encoding").and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert!(
            hdrs.get("vary")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
            "headers={hdrs:?}"
        );
        let mut dec = flate2::read::GzDecoder::new(body.as_ref());
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut dec, &mut plain).unwrap();
        let parsed: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(parsed["metadata"]["name"], "small");

        // 2. `*;q=0` and `identity;q=0` without gzip return 406 NotAcceptable + `Vary: Accept-Encoding`.
        for ae in ["*;q=0", "identity;q=0"] {
            let (code, hdrs, body) = c
                .req(
                    "GET",
                    &format!("{CMS}/small"),
                    &[("accept", "application/json"), ("accept-encoding", ae)],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 406, "{ae}");
            let st: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(st["reason"], "NotAcceptable", "{ae}: {st}");
            assert!(
                hdrs.get("vary")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
                "{ae}: {hdrs:?}"
            );
        }

        // 3. Large identity variant (`gzip;q=0`) still carries `Vary: Accept-Encoding` without `Content-Encoding`.
        let (code, hdrs, body) = c
            .req(
                "GET",
                &format!("{CMS}/big"),
                &[
                    ("accept", "application/json"),
                    ("accept-encoding", "gzip;q=0"),
                ],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert!(hdrs.get("content-encoding").is_none());
        assert!(
            hdrs.get("vary")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
            "headers={hdrs:?}"
        );
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["metadata"]["name"], "big");

        // 4. `/scale` GET, PUT, and PATCH carry `Cache-Control: no-cache, private`,
        //    while aggregated discovery keeps `public` and unhashed OpenAPI omits it.
        let deps = "/apis/apps/v1/namespaces/default/deployments";
        let dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "web"}},
                "template": {
                    "metadata": {"labels": {"app": "web"}},
                    "spec": {"containers": [{"name": "c", "image": "busybox"}]}
                }
            }
        });
        let (code, body) = c.json("POST", deps, &dep).await;
        assert_eq!(code, 201, "{body}");

        let scale_path = format!("{deps}/web/scale");
        let (code, hdrs, body) = c
            .req(
                "GET",
                &scale_path,
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-cache, private")
        );

        let mut scale: Value = serde_json::from_slice(&body).unwrap();
        scale["spec"]["replicas"] = json!(2);
        let (code, hdrs, _) = c
            .req(
                "PUT",
                &scale_path,
                &[
                    ("accept", "application/json"),
                    ("content-type", "application/json"),
                ],
                serde_json::to_vec(&scale).unwrap(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-cache, private")
        );

        let (code, hdrs, _) = c
            .req(
                "PATCH",
                &scale_path,
                &[
                    ("accept", "application/json"),
                    ("content-type", "application/merge-patch+json"),
                ],
                br#"{"spec":{"replicas":3}}"#.to_vec(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-cache, private")
        );

        // Explicit discovery & OpenAPI cache policies remain preserved.
        let (code, hdrs, _) = c
            .req(
                "GET",
                "/apis",
                &[(
                    "accept",
                    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
                )],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("public")
        );

        let (code, hdrs, _) = c
            .req(
                "GET",
                "/openapi/v2",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        assert!(hdrs.get("cache-control").is_none(), "headers={hdrs:?}");

        srv.shutdown().await;
    });
}

#[test]
fn unsatisfiable_accept_encoding_rejects_before_mutating() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };

        // Seed two ConfigMaps that must survive every 406 mutation attempt untouched.
        let cm_a = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "keep-a"},
            "data": {"k": "orig-a"},
        });
        let cm_b = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "keep-b"},
            "data": {"k": "orig-b"},
        });
        assert_eq!(c.json("POST", CMS, &cm_a).await.0, 201);
        assert_eq!(c.json("POST", CMS, &cm_b).await.0, 201);

        for ae in ["identity;q=0", "*;q=0"] {
            // 1. Collection DELETE must fail with 406 + Vary: Accept-Encoding and delete nothing.
            let (code, hdrs, body) = c
                .req(
                    "DELETE",
                    CMS,
                    &[("accept", "application/json"), ("accept-encoding", ae)],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 406, "collection DELETE ({ae})");
            let st: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                st["reason"], "NotAcceptable",
                "collection DELETE ({ae}): {st}"
            );
            assert!(
                hdrs.get("vary")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
                "collection DELETE ({ae}): {hdrs:?}"
            );

            // 2. Single-object DELETE must fail with 406 + Vary: Accept-Encoding and delete nothing.
            let (code, hdrs, body) = c
                .req(
                    "DELETE",
                    &format!("{CMS}/keep-a"),
                    &[("accept", "application/json"), ("accept-encoding", ae)],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 406, "single DELETE ({ae})");
            let st: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(st["reason"], "NotAcceptable", "single DELETE ({ae}): {st}");
            assert!(
                hdrs.get("vary")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
                "single DELETE ({ae}): {hdrs:?}"
            );

            // 3. POST must fail with 406 + Vary: Accept-Encoding and create nothing.
            let cm_new = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "must-not-exist"},
                "data": {"k": "bad"},
            });
            let (code, hdrs, body) = c
                .req(
                    "POST",
                    CMS,
                    &[
                        ("accept", "application/json"),
                        ("content-type", "application/json"),
                        ("accept-encoding", ae),
                    ],
                    serde_json::to_vec(&cm_new).unwrap(),
                )
                .await;
            assert_eq!(code, 406, "POST ({ae})");
            let st: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(st["reason"], "NotAcceptable", "POST ({ae}): {st}");
            assert!(
                hdrs.get("vary")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
                "POST ({ae}): {hdrs:?}"
            );

            // 4. PUT must fail with 406 + Vary: Accept-Encoding and leave keep-a unmodified.
            let cm_mut = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "keep-a"},
                "data": {"k": "mutated"},
            });
            let (code, hdrs, body) = c
                .req(
                    "PUT",
                    &format!("{CMS}/keep-a"),
                    &[
                        ("accept", "application/json"),
                        ("content-type", "application/json"),
                        ("accept-encoding", ae),
                    ],
                    serde_json::to_vec(&cm_mut).unwrap(),
                )
                .await;
            assert_eq!(code, 406, "PUT ({ae})");
            let st: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(st["reason"], "NotAcceptable", "PUT ({ae}): {st}");
            assert!(
                hdrs.get("vary")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
                "PUT ({ae}): {hdrs:?}"
            );

            // 5. PATCH must also fail with 406 + Vary: Accept-Encoding and leave keep-b unmodified.
            let (code, hdrs, body) = c
                .req(
                    "PATCH",
                    &format!("{CMS}/keep-b"),
                    &[
                        ("accept", "application/json"),
                        ("content-type", "application/merge-patch+json"),
                        ("accept-encoding", ae),
                    ],
                    br#"{"data":{"k":"patched"}}"#.to_vec(),
                )
                .await;
            assert_eq!(code, 406, "PATCH ({ae})");
            let st: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(st["reason"], "NotAcceptable", "PATCH ({ae}): {st}");
            assert!(
                hdrs.get("vary")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
                "PATCH ({ae}): {hdrs:?}"
            );
        }

        // Verify storage is completely intact: only keep-a and keep-b exist with original data.
        let (code, _, body) = c
            .req("GET", CMS, &[("accept", "application/json")], Vec::new())
            .await;
        assert_eq!(code, 200);
        let list: Value = serde_json::from_slice(&body).unwrap();
        let items = list["items"].as_array().unwrap();
        assert_eq!(items.len(), 2, "unexpected items after 406 writes: {list}");
        let mut by_name: Vec<(&str, &str)> = items
            .iter()
            .map(|it| {
                (
                    it["metadata"]["name"].as_str().unwrap(),
                    it["data"]["k"].as_str().unwrap(),
                )
            })
            .collect();
        by_name.sort_unstable();
        assert_eq!(by_name, [("keep-a", "orig-a"), ("keep-b", "orig-b")]);

        srv.shutdown().await;
    });
}

#[test]
fn w3_future_rv_watch_http_timeout_and_watchlist_error() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };

        // 1. Regular watch from a far-future RV returns HTTP 200 (not 504),
        // stays open for timeoutSeconds=1, and closes with an empty body.
        let started = std::time::Instant::now();
        let resp = c
            .open(
                "GET",
                &format!("{CMS}?watch=true&resourceVersion=999999999999999999&timeoutSeconds=1"),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body = timeout(Duration::from_secs(5), resp.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert!(body.is_empty(), "expected empty body, got {body:?}");
        assert!(
            started.elapsed() >= Duration::from_millis(800),
            "watch closed too early ({:?})",
            started.elapsed()
        );

        // 2. Regular watch from a near-future RV wakes and delivers once writes pass it.
        let (code, seed) = c.json("POST", CMS, &cm("seed")).await;
        assert_eq!(code, 201, "{seed}");
        let cur: u64 = seed["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let target = cur + 2;
        let mut resp = c
            .open(
                "GET",
                &format!("{CMS}?watch=true&resourceVersion={target}&timeoutSeconds=5"),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(c.json("POST", CMS, &cm("skip-1")).await.0, 201);
        assert_eq!(c.json("POST", CMS, &cm("skip-2")).await.0, 201);
        assert_eq!(c.json("POST", CMS, &cm("deliver-3")).await.0, 201);
        let mut buf = Vec::new();
        let ev = read_events(resp.body_mut(), &mut buf, 1).await;
        assert_eq!(ev[0]["type"], "ADDED");
        assert_eq!(ev[0]["object"]["metadata"]["name"], "deliver-3");
        drop(resp);

        // 3. WatchList (`sendInitialEvents=true`) from a far-future RV returns
        // HTTP 200, waits ~3s, then emits a watch ERROR event with code 504.
        let wl_started = std::time::Instant::now();
        let mut resp = c
            .open(
                "GET",
                &format!(
                    "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=999999999999999999&timeoutSeconds=6"
                ),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        let mut buf = Vec::new();
        let ev = read_events(resp.body_mut(), &mut buf, 1).await;
        assert!(
            wl_started.elapsed() >= Duration::from_secs(2),
            "WatchList failed too early ({:?})",
            wl_started.elapsed()
        );
        assert_eq!(ev[0]["type"], "ERROR", "{ev:?}");
        assert_eq!(ev[0]["object"]["code"], 504, "{ev:?}");
        assert_eq!(ev[0]["object"]["reason"], "Timeout", "{ev:?}");
        assert_eq!(
            ev[0]["object"]["details"]["causes"][0]["reason"],
            "ResourceVersionTooLarge",
            "{ev:?}"
        );

        // 4. P1-7: WatchList with unreachable future RV and short timeoutSeconds=1
        // must still deliver the 504 ResourceVersionTooLarge watch ERROR frame
        // instead of closing with an empty body before WaitFresh resolves.
        let short_started = std::time::Instant::now();
        let resp = c
            .open(
                "GET",
                &format!(
                    "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=999999999999999999&timeoutSeconds=1"
                ),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body = timeout(Duration::from_secs(6), resp.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert!(
            short_started.elapsed() >= Duration::from_secs(2),
            "WatchList with timeoutSeconds=1 closed too early ({:?})",
            short_started.elapsed()
        );
        let text = String::from_utf8_lossy(&body);
        let evs: Vec<Value> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(evs.len(), 1, "expected 504 ERROR frame, got {text:?}");
        assert_eq!(evs[0]["type"], "ERROR", "{evs:?}");
        assert_eq!(evs[0]["object"]["code"], 504, "{evs:?}");
        assert_eq!(
            evs[0]["object"]["details"]["causes"][0]["reason"],
            "ResourceVersionTooLarge",
            "{evs:?}"
        );

        srv.shutdown().await;
    });
}

/// R3 P1-1 (HTTP pump): a future-RV WatchList with `timeoutSeconds=i64::MAX`
/// must not overflow `Instant::now() + timeout` when WaitFresh resolves (either
/// delivering its `504 ResourceVersionTooLarge` frame or catching up and
/// streaming its initial-events-end bookmark).
#[test]
fn r3_p1_1_future_rv_watch_with_i64_max_timeout_returns_504_without_panic() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };

        // 1. Reachable future RV + largest non-wrapping positive timeoutSeconds
        // (9223372036 s ~= 292 years, upstream `get.go:274`) catches up and
        // activates the watch timeout without panicking.
        let (code, seed) = c.json("POST", CMS, &cm("max-timeout-seed")).await;
        assert_eq!(code, 201, "{seed}");
        let cur: u64 = seed["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let target = cur + 1;
        let max_positive_secs: i64 = i64::MAX / 1_000_000_000;
        let mut resp = c
            .open(
                "GET",
                &format!(
                    "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={target}&timeoutSeconds={max_positive_secs}"
                ),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(c.json("POST", CMS, &cm("max-timeout-bump")).await.0, 201);
        let mut buf = Vec::new();
        let evs = read_events(resp.body_mut(), &mut buf, 3).await;
        assert!(
            evs.iter().any(|e| {
                e["type"] == "BOOKMARK"
                    && e["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"] == "true"
            }),
            "expected initial-events-end bookmark without panic: {evs:?}"
        );
        drop(resp);

        // 2. Unreachable future RV + timeoutSeconds=i64::MAX delivers clean 504.
        let resp = c
            .open(
                "GET",
                &format!(
                    "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=999999999999999999&timeoutSeconds={}",
                    i64::MAX
                ),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body = timeout(Duration::from_secs(6), resp.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        let text = String::from_utf8_lossy(&body);
        let evs: Vec<Value> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            evs.len(),
            1,
            "expected 504 ERROR frame on timeoutSeconds=i64::MAX, got {text:?}"
        );
        assert_eq!(evs[0]["type"], "ERROR", "{evs:?}");
        assert_eq!(evs[0]["object"]["code"], 504, "{evs:?}");
        assert_eq!(
            evs[0]["object"]["details"]["causes"][0]["reason"],
            "ResourceVersionTooLarge",
            "{evs:?}"
        );

        srv.shutdown().await;
    });
}

#[test]
fn ls1_expired_continue_returns_inconsistent_token_and_resumes() {
    rt().block_on(async {
        let store = MvccCacher::new();
        let api = ApiPipeline::new(store.clone()).with_crds();
        let srv = start(api).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        // Create 8 ConfigMaps c00..c07 in default namespace.
        for i in 0..8 {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": format!("c{i:02}")},
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps",
                    &hdrs,
                    serde_json::to_vec(&cm).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        // Page 1: limit=3 -> [c00, c01, c02] + continue token.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?limit=3",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        let page1: Value = serde_json::from_slice(&body).unwrap();
        let rev1 = page1["metadata"]["resourceVersion"]
            .as_str()
            .expect("page1 rv")
            .to_owned();
        let tok1 = page1["metadata"]["continue"]
            .as_str()
            .expect("page1 continue token")
            .to_owned();

        // Evict the 64-entry pin lease via 70 paginated lists at distinct RVs while
        // keeping rev1 above the compaction floor.
        for i in 0..70 {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": format!("churn-{i:03}")},
            });
            let _ = c
                .req(
                    "POST",
                    "/api/v1/namespaces/kube-public/configmaps",
                    &hdrs,
                    serde_json::to_vec(&cm).unwrap(),
                )
                .await;
            let _ = c
                .req(
                    "GET",
                    "/api/v1/namespaces/kube-public/configmaps?limit=1",
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
        }

        // Upstream (`storage/cacher/delegator.go:157`, `storage/etcd3/store.go:885`):
        // a cache/lease miss falls back to a revision-pinned read at the token's RV
        // and returns 200 OK at rev1 as long as rev1 is above the compaction floor.
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={tok1}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let page_fallback: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(page_fallback["metadata"]["resourceVersion"], rev1);
        let fallback_names: Vec<&str> = page_fallback["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(fallback_names, ["c03", "c04", "c05"]);

        // Once genuinely compacted past rev1, continuing with tok1 returns 410 Expired
        // with CONTINUE_EXPIRED AND a resumable rv=-1 token in Status.metadata.continue.
        let head = store.current_revision();
        let _ = store.compact_sync(head);
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={tok1}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 410, "{}", String::from_utf8_lossy(&body));
        let st: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(st["reason"], "Expired");
        assert_eq!(
            st["message"].as_str().unwrap(),
            rk_apiserver::pipeline::CONTINUE_EXPIRED
        );
        let inc_tok = st["metadata"]["continue"]
            .as_str()
            .expect("410 Status must carry metadata.continue");
        assert_eq!(
            rk_apiserver::pipeline::decode_continue(inc_tok).unwrap(),
            (None, "c02\0".to_owned())
        );

        // Following the inconsistent token resumes from c02 at latest RV.
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={inc_tok}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let page2: Value = serde_json::from_slice(&body).unwrap();
        let names: Vec<&str> = page2["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["c03", "c04", "c05"]);
        assert!(page2["metadata"]["continue"].as_str().is_some());

        // Also test forged upstream leading-slash rv=-1 token.

        let forged = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            "{\"v\":\"meta.k8s.io/v1\",\"rv\":-1,\"start\":\"/c02\\u0000\"}",
        );
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={forged}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let page_forged: Value = serde_json::from_slice(&body).unwrap();
        let forged_names: Vec<&str> = page_forged["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(forged_names, ["c03", "c04", "c05"]);

        // Clean cursor without trailing NUL seeks inclusively (`cacher/store/store_btree.go:264`):
        // naming an existing object ("c02") must include "c02" itself, whereas "c02\0" skips it.
        let clean_forged = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            r#"{"v":"meta.k8s.io/v1","rv":-1,"start":"c02"}"#,
        );
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={clean_forged}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let page_clean: Value = serde_json::from_slice(&body).unwrap();
        let clean_names: Vec<&str> = page_clean["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(clean_names, ["c02", "c03", "c04"]);

        // Same inclusive-seek contract on cluster-scoped Namespaces ("default" included).
        for ns in ["default", "kube-node-lease", "kube-public", "kube-system"] {
            let obj = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}});
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces",
                    &hdrs,
                    serde_json::to_vec(&obj).unwrap(),
                )
                .await;
            assert!(
                code == 201 || code == 409,
                "{ns}: {} {}",
                code,
                String::from_utf8_lossy(&body)
            );
        }
        let clean_ns = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            r#"{"v":"meta.k8s.io/v1","rv":-1,"start":"default"}"#,
        );
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces?limit=2&continue={clean_ns}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let page_ns: Value = serde_json::from_slice(&body).unwrap();
        let ns_names: Vec<&str> = page_ns["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(ns_names, ["default", "kube-node-lease"]);

        srv.shutdown().await;
    });
}

#[test]
fn ls2_label_selector_gt_lt_list_and_watch() {
    rt().block_on(async {
        let store = MvccCacher::new();
        let api = ApiPipeline::new(store);
        let srv = start(api).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        for (name, val) in [("n1", "1"), ("n5", "5"), ("n10", "10"), ("nx", "abc")] {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": name, "labels": {"num": val}},
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps",
                    &hdrs,
                    serde_json::to_vec(&cm).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        for (query, want) in [
            ("num%3E3", vec!["n10", "n5"]),
            ("num%3C6", vec!["n1", "n5"]),
            ("num%3E3,num%3C6", vec!["n5"]),
            ("num%20%3E%203", vec!["n10", "n5"]),
            ("!num,num%3E1", vec![]),
        ] {
            let (code, _, body) = c
                .req(
                    "GET",
                    &format!("/api/v1/namespaces/default/configmaps?labelSelector={query}"),
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 200, "{query}: {}", String::from_utf8_lossy(&body));
            let list: Value = serde_json::from_slice(&body).unwrap();
            let mut names: Vec<&str> = list["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|it| it["metadata"]["name"].as_str().unwrap())
                .collect();
            names.sort_unstable();
            assert_eq!(names, want, "{query}");
        }

        for (bad, raw_val) in [("num%3Eabc", "abc"), ("num%3E1.5", "1.5"), ("num%3E", "")] {
            let (code, _, body) = c
                .req(
                    "GET",
                    &format!("/api/v1/namespaces/default/configmaps?labelSelector={bad}"),
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 400, "{bad}: {}", String::from_utf8_lossy(&body));
            let st: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                st["message"].as_str().unwrap(),
                format!(
                    "unable to parse requirement: values[0]: Invalid value: {raw_val:?}: for 'Gt', 'Lt' operators, the value must be an integer"
                ),
                "{bad}: {st}"
            );
        }

        // Upstream lexer (`selector.go:517`) only treats ASCII space/tab/CR/LF as
        // whitespace; NBSP (U+00A0 = %C2%A0) is part of the value and rejected 400.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?labelSelector=num%3E%C2%A03",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 400, "NBSP must be rejected: {}", String::from_utf8_lossy(&body));
        let st_nbsp: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            st_nbsp["message"]
                .as_str()
                .unwrap()
                .contains("for 'Gt', 'Lt' operators, the value must be an integer"),
            "NBSP message: {st_nbsp}"
        );

        // Watch path with Gt labelSelector delivers only matching events.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?watch=true&labelSelector=num%3E3&timeoutSeconds=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let mut watched: Vec<String> = String::from_utf8_lossy(&body)
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|ev| ev["type"] == "ADDED")
            .map(|ev| ev["object"]["metadata"]["name"].as_str().unwrap().to_owned())
            .collect();
        watched.sort();
        assert_eq!(watched, ["n10", "n5"]);

        srv.shutdown().await;
    });
}

#[test]
fn ls3_pod_field_selector_spec_host_and_pod_ips() {
    rt().block_on(async {
        let store = MvccCacher::new();
        let api = ApiPipeline::new(store);
        let srv = start(api).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        for (name, node) in [("p1", "node-x"), ("p2", "")] {
            let mut pod = json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": name},
                "spec": {"containers": [{"name": "c", "image": "busybox"}]},
            });
            if !node.is_empty() {
                pod["spec"]["nodeName"] = json!(node);
            }
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/default/pods",
                    &hdrs,
                    serde_json::to_vec(&pod).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        for (query, want) in [
            ("spec.host%3Dnode-x", vec!["p1"]),
            ("spec.host%3D", vec!["p2"]),
            ("status.podIPs%3D", vec!["p1", "p2"]),
            ("status.podIPs%3D1.2.3.4", vec![]),
            ("status.podIPs!%3D1.2.3.4", vec!["p1", "p2"]),
        ] {
            let (code, _, body) = c
                .req(
                    "GET",
                    &format!("/api/v1/namespaces/default/pods?fieldSelector={query}"),
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 200, "{query}: {}", String::from_utf8_lossy(&body));
            let list: Value = serde_json::from_slice(&body).unwrap();
            let mut names: Vec<&str> = list["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|it| it["metadata"]["name"].as_str().unwrap())
                .collect();
            names.sort_unstable();
            assert_eq!(names, want, "{query}");
        }

        // Watch path with legacy spec.host fieldSelector.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/pods?watch=true&fieldSelector=spec.host%3Dnode-x&timeoutSeconds=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let watched: Vec<String> = String::from_utf8_lossy(&body)
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|ev| ev["type"] == "ADDED")
            .map(|ev| ev["object"]["metadata"]["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(watched, ["p1"]);

        srv.shutdown().await;
    });
}

/// R2 P1-1: Following an expired Events or CRD continue recovery token (`rv = -1`)
/// must never require a lease and must paginate cleanly all the way to the end.
#[test]
fn r2_p1_1_expired_events_and_crd_recovery_tokens_complete_to_end() {
    rt().block_on(async {
        let store = MvccCacher::new();
        let api = ApiPipeline::new(store.clone()).with_crds();
        let srv = start(api).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];

        // 1. Core v1 Events (which probes `legacy_collection_prefix`).
        for i in 0..4 {
            let ev = json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {"name": format!("ev{i:02}"), "namespace": "default"},
                "involvedObject": {"kind": "ConfigMap", "name": "cm", "namespace": "default"},
                "reason": "Test",
                "message": "hello",
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/default/events",
                    &hdrs,
                    serde_json::to_vec(&ev).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        // Page 1: limit=1 -> ["ev00"] + continue token.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/events?limit=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let p1: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(p1["items"][0]["metadata"]["name"], "ev00");
        let expired_tok = p1["metadata"]["continue"]
            .as_str()
            .expect("events page1 continue")
            .to_owned();

        // Unpinning without compaction still succeeds at p1_rev (lease-miss fallback),
        // while compacting past p1_rev yields 410 Expired with rv=-1 recovery token.
        let p1_rev: u64 = p1["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        store.unpin(rk_store_api::Revision(p1_rev));
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/events?limit=1&continue={expired_tok}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "unpinned events token above floor must succeed: {}", String::from_utf8_lossy(&body));

        let bump = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "compact-bump-ev"}});
        let (code, _, _) = c
            .req(
                "POST",
                "/api/v1/namespaces/kube-public/configmaps",
                &hdrs,
                serde_json::to_vec(&bump).unwrap(),
            )
            .await;
        assert_eq!(code, 201);
        let _ = store.compact_sync(store.current_revision());

        // Requesting with compacted token returns 410 Expired with rv=-1 recovery token.
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/events?limit=1&continue={expired_tok}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 410, "{}", String::from_utf8_lossy(&body));
        let st: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(st["message"], rk_apiserver::pipeline::CONTINUE_EXPIRED);
        let mut next_tok = st["metadata"]["continue"]
            .as_str()
            .expect("events 410 recovery token")
            .to_owned();

        // Follow the recovery token and all subsequent tokens until the end of the list.
        let mut got_events = Vec::new();
        for step in 0..8 {
            let (code, _, body) = c
                .req(
                    "GET",
                    &format!("/api/v1/namespaces/default/events?limit=1&continue={next_tok}"),
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
            assert_eq!(
                code,
                200,
                "events step {step} must not loop 410: {}",
                String::from_utf8_lossy(&body)
            );
            let page: Value = serde_json::from_slice(&body).unwrap();
            for it in page["items"].as_array().unwrap() {
                got_events.push(it["metadata"]["name"].as_str().unwrap().to_owned());
            }
            match page["metadata"]["continue"].as_str() {
                Some(t) if !t.is_empty() => next_tok = t.to_owned(),
                _ => break,
            }
        }
        assert_eq!(got_events, ["ev01", "ev02", "ev03"]);

        // 2. CustomResourceDefinition (`cr_list`) recovery token follows to the end.
        let crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.io"},
            "spec": {
                "group": "example.io",
                "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object"}}
                }]
            }
        });
        let (code, _, body) = c
            .req(
                "POST",
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                &hdrs,
                serde_json::to_vec(&crd).unwrap(),
            )
            .await;
        assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        for i in 0..4 {
            let w = json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": format!("w{i:02}")},
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/apis/example.io/v1/namespaces/default/widgets",
                    &hdrs,
                    serde_json::to_vec(&w).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        let (code, _, body) = c
            .req(
                "GET",
                "/apis/example.io/v1/namespaces/default/widgets?limit=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let wp1: Value = serde_json::from_slice(&body).unwrap();
        let w_expired = wp1["metadata"]["continue"].as_str().unwrap().to_owned();
        let wp1_rev: u64 = wp1["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        store.unpin(rk_store_api::Revision(wp1_rev));
        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/apis/example.io/v1/namespaces/default/widgets?limit=1&continue={w_expired}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "unpinned crd token above floor must succeed: {}", String::from_utf8_lossy(&body));

        let bump2 = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "compact-bump-crd"}});
        let (code, _, _) = c
            .req(
                "POST",
                "/api/v1/namespaces/kube-public/configmaps",
                &hdrs,
                serde_json::to_vec(&bump2).unwrap(),
            )
            .await;
        assert_eq!(code, 201);
        let _ = store.compact_sync(store.current_revision());

        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/apis/example.io/v1/namespaces/default/widgets?limit=1&continue={w_expired}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 410, "{}", String::from_utf8_lossy(&body));
        let wst: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(wst["message"], rk_apiserver::pipeline::CONTINUE_EXPIRED);
        let mut w_tok = wst["metadata"]["continue"]
            .as_str()
            .expect("crd 410 recovery token")
            .to_owned();

        let mut got_widgets = Vec::new();
        for step in 0..8 {
            let (code, _, body) = c
                .req(
                    "GET",
                    &format!(
                        "/apis/example.io/v1/namespaces/default/widgets?limit=1&continue={w_tok}"
                    ),
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
            assert_eq!(
                code,
                200,
                "crd step {step} failed: {}",
                String::from_utf8_lossy(&body)
            );
            let page: Value = serde_json::from_slice(&body).unwrap();
            for it in page["items"].as_array().unwrap() {
                got_widgets.push(it["metadata"]["name"].as_str().unwrap().to_owned());
            }
            match page["metadata"]["continue"].as_str() {
                Some(t) if !t.is_empty() => w_tok = t.to_owned(),
                _ => break,
            }
        }
        assert_eq!(got_widgets, ["w01", "w02", "w03"]);

        srv.shutdown().await;
    });
}

/// R2 P1-2: `remainingItemCount` must come from the same snapshot read as the
/// page itself — revoking the lease immediately after the page read must not
/// trigger a second leased read or turn a succeeded page into a tokenless 410.
#[test]
fn r2_p1_2_continuation_computes_remaining_without_second_leased_read() {
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, KvEntry, ListBound, ListPage, ListPageOpts, Revision,
        StoreError, TxnOutcome, TxnRequest,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone)]
    struct RevokeAfterPage {
        inner: MvccCacher,
        revoke_next: Arc<AtomicBool>,
        list_calls: Arc<AtomicUsize>,
    }

    impl RevokeAfterPage {
        fn after_list(&self, rev: Revision, is_cont: bool) {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            if is_cont && self.revoke_next.swap(false, Ordering::SeqCst) {
                self.inner.unpin(rev);
            }
        }
    }

    impl KvStore for RevokeAfterPage {
        type Watch = <MvccCacher as KvStore>::Watch;
        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }
        fn watch_progress_revision(&self) -> Revision {
            self.inner.watch_progress_revision()
        }
        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }
        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.inner.read_index().await
        }
        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            self.inner.get(key, at).await
        }
        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            let page = self.inner.list_page(prefix, start_after, limit, at).await?;
            self.after_list(page.rev, start_after.is_some() && at.is_some());
            Ok(page)
        }
        async fn list_page_opts(
            &self,
            prefix: &[u8],
            opts: ListPageOpts<'_>,
        ) -> Result<ListPage, StoreError> {
            let page = self.inner.list_page_opts(prefix, opts).await?;
            self.after_list(
                page.rev,
                !matches!(opts.bound, ListBound::Prefix) && opts.at.is_some(),
            );
            Ok(page)
        }
        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }
        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }
        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
        }
        fn subscribe_prefixes(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe_prefixes(prefixes, from_rev)
        }
        fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list_prefixes(prefixes)
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    rt().block_on(async {
        let store = RevokeAfterPage {
            inner: MvccCacher::new(),
            revoke_next: Arc::new(AtomicBool::new(false)),
            list_calls: Arc::new(AtomicUsize::new(0)),
        };
        let srv = ApiServer::new(Arc::new(
            crate::common::fault_pipeline(store.clone()).with_crds(),
        ))
        .with_bookmark_interval(Duration::from_millis(200))
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];

        // Built-in ConfigMaps: 5 items, page size 2.
        for i in 0..5 {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": format!("m{i:02}")},
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps",
                    &hdrs,
                    serde_json::to_vec(&cm).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?limit=2",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        let p1: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(p1["metadata"]["remainingItemCount"], 3);
        let tok1 = p1["metadata"]["continue"].as_str().unwrap().to_owned();

        // Arm lease revocation immediately after page 2's first store read.
        store.list_calls.store(0, Ordering::SeqCst);
        store.revoke_next.store(true, Ordering::SeqCst);
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=2&continue={tok1}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(
            code,
            200,
            "must not discard succeeded page: {}",
            String::from_utf8_lossy(&body)
        );
        let p2: Value = serde_json::from_slice(&body).unwrap();
        let names: Vec<&str> = p2["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["m02", "m03"]);
        assert_eq!(p2["metadata"]["remainingItemCount"], 1);
        assert!(p2["metadata"]["continue"].as_str().is_some());
        assert_eq!(
            store.list_calls.load(Ordering::SeqCst),
            1,
            "expected a single store list read with no second count_after read"
        );

        // Same invariant for CustomResourceDefinition (`cr_list`).
        let crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "gadgets.example.io"},
            "spec": {
                "group": "example.io",
                "names": {"plural": "gadgets", "singular": "gadget", "kind": "Gadget"},
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object"}}
                }]
            }
        });
        let (code, _, body) = c
            .req(
                "POST",
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                &hdrs,
                serde_json::to_vec(&crd).unwrap(),
            )
            .await;
        assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        for i in 0..5 {
            let g = json!({
                "apiVersion": "example.io/v1",
                "kind": "Gadget",
                "metadata": {"name": format!("g{i:02}")},
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/apis/example.io/v1/namespaces/default/gadgets",
                    &hdrs,
                    serde_json::to_vec(&g).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        let (code, _, body) = c
            .req(
                "GET",
                "/apis/example.io/v1/namespaces/default/gadgets?limit=2",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        let gp1: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(gp1["metadata"]["remainingItemCount"], 3);
        let gtok1 = gp1["metadata"]["continue"].as_str().unwrap().to_owned();

        store.list_calls.store(0, Ordering::SeqCst);
        store.revoke_next.store(true, Ordering::SeqCst);
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/apis/example.io/v1/namespaces/default/gadgets?limit=2&continue={gtok1}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(
            code,
            200,
            "CRD must not discard succeeded page: {}",
            String::from_utf8_lossy(&body)
        );
        let gp2: Value = serde_json::from_slice(&body).unwrap();
        let gnames: Vec<&str> = gp2["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(gnames, ["g02", "g03"]);
        assert_eq!(gp2["metadata"]["remainingItemCount"], 1);
        assert!(gp2["metadata"]["continue"].as_str().is_some());
        assert_eq!(
            store.list_calls.load(Ordering::SeqCst),
            1,
            "expected a single CRD store list read with no second count_after read"
        );

        srv.shutdown().await;
    });
}

/// R4 P1-2: Evicting a pagination lease (70+ intervening paginated lists at
/// distinct RVs while the original RV is still above the compaction floor) must
/// fall back to a revision-pinned read at the original RV (200 OK), returning
/// 410 only when the revision is genuinely compacted
/// (`staging/src/k8s.io/apiserver/pkg/storage/cacher/delegator.go:157`,
/// `staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:885`).
#[test]
fn r4_p1_2_evicted_lease_continues_at_original_rv_until_compacted() {
    rt().block_on(async {
        let store = MvccCacher::new();
        let api = ApiPipeline::new(store.clone());
        let srv = start(api).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];

        for i in 0..10 {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": format!("c{i:02}")},
                "data": {"v": "initial"},
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps",
                    &hdrs,
                    serde_json::to_vec(&cm).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        // Page 1: limit=3 -> [c00, c01, c02] at rev1.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?limit=3",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        let page1: Value = serde_json::from_slice(&body).unwrap();
        let rev1 = page1["metadata"]["resourceVersion"]
            .as_str()
            .expect("page1 rv")
            .to_owned();
        let tok1 = page1["metadata"]["continue"]
            .as_str()
            .expect("page1 continue")
            .to_owned();
        assert_eq!(page1["metadata"]["remainingItemCount"], 7);

        // Mutate c03 and add c03a AFTER page 1 to verify snapshot consistency.
        let cm_new = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "c03a"},
            "data": {"v": "after-page1"},
        });
        let (code, _, body) = c
            .req(
                "POST",
                "/api/v1/namespaces/default/configmaps",
                &hdrs,
                serde_json::to_vec(&cm_new).unwrap(),
            )
            .await;
        assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));

        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps/c03",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        let mut c03_obj: Value = serde_json::from_slice(&body).unwrap();
        c03_obj["data"]["v"] = json!("mutated");
        let (code, _, body) = c
            .req(
                "PUT",
                "/api/v1/namespaces/default/configmaps/c03",
                &hdrs,
                serde_json::to_vec(&c03_obj).unwrap(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));

        // Issue 75 intervening paginated lists at distinct RVs to evict the
        // 64-entry pin lease for rev1 while keeping rev1 above compaction floor.
        for i in 0..75 {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": format!("churn-{i:03}")},
            });
            let (code, _, _) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/kube-public/configmaps",
                    &hdrs,
                    serde_json::to_vec(&cm).unwrap(),
                )
                .await;
            assert_eq!(code, 201);
            let (code, _, _) = c
                .req(
                    "GET",
                    "/api/v1/namespaces/kube-public/configmaps?limit=1",
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 200);
        }

        let rev1_u64: u64 = rev1.parse().unwrap();
        assert!(
            rev1_u64 >= store.compacted_revision().get(),
            "rev1 {rev1_u64} must still be above compaction floor {}",
            store.compacted_revision().get()
        );

        // Continuing with tok1 MUST succeed 200 at the original RV rev1 with
        // the consistent pre-mutation snapshot [c03 (initial), c04, c05].
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={tok1}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(
            code,
            200,
            "evicted lease above compaction floor must return 200: {}",
            String::from_utf8_lossy(&body)
        );
        let page2: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(page2["metadata"]["resourceVersion"], rev1);
        assert_eq!(page2["metadata"]["remainingItemCount"], 4);
        let items2 = page2["items"].as_array().unwrap();
        let names2: Vec<&str> = items2
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names2, ["c03", "c04", "c05"]);
        assert_eq!(items2[0]["data"]["v"], "initial");

        // Now genuinely compact past rev1: tok1 must return 410 Expired with
        // upstream message and resumable rv=-1 continue token.
        let head = store.current_revision();
        let _ = store.compact_sync(head);
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={tok1}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 410, "{}", String::from_utf8_lossy(&body));
        let st: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(st["reason"], "Expired");
        assert_eq!(
            st["message"].as_str().unwrap(),
            rk_apiserver::pipeline::CONTINUE_EXPIRED
        );
        let inc_tok = st["metadata"]["continue"]
            .as_str()
            .expect("compacted 410 must carry rv=-1 continue token");
        assert_eq!(
            rk_apiserver::pipeline::decode_continue(inc_tok).unwrap(),
            (None, "c02\0".to_owned())
        );

        // Following the rv=-1 token resumes at latest RV (sees c03 mutated + c03a).
        let (code, _, body) = c
            .req(
                "GET",
                &format!("/api/v1/namespaces/default/configmaps?limit=3&continue={inc_tok}"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let page_inc: Value = serde_json::from_slice(&body).unwrap();
        let inc_items = page_inc["items"].as_array().unwrap();
        let inc_names: Vec<&str> = inc_items
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(inc_names, ["c03", "c03a", "c04"]);
        assert_eq!(inc_items[0]["data"]["v"], "mutated");

        srv.shutdown().await;
    });
}

/// R5 P1 (rule 6): Filtered LIST continuations that suffer selector misses must
/// double their internal storage fetch chunk size (capped at 10,000, matching
/// upstream `staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:909-916`)
/// instead of fetching 1 row per remaining non-match.
///
/// Covers all three refill loops: primary LIST (`ApiPipeline::list`), merged
/// primary+legacy Events (`PrefixCursor::ensure_buf`), and CR `cr_list`.
#[test]
fn r5_filtered_continuation_refill_doubles_storage_chunk_size() {
    use rk_store_api::{
        BatchOp, BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, ListPage, ListPageOpts,
        Revision, StoreError, TxnOutcome, TxnRequest, WriteOp,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct ListCountingStore {
        inner: MvccCacher,
        list_calls: Arc<AtomicUsize>,
    }

    impl KvStore for ListCountingStore {
        type Watch = <MvccCacher as KvStore>::Watch;
        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }
        fn watch_progress_revision(&self) -> Revision {
            self.inner.watch_progress_revision()
        }
        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }
        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.inner.read_index().await
        }
        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            self.inner.get(key, at).await
        }
        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.list_page(prefix, start_after, limit, at).await
        }
        async fn list_page_opts(
            &self,
            prefix: &[u8],
            opts: ListPageOpts<'_>,
        ) -> Result<ListPage, StoreError> {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.list_page_opts(prefix, opts).await
        }
        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }
        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }
        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
        }
        fn subscribe_prefixes(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe_prefixes(prefixes, from_rev)
        }
        fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list_prefixes(prefixes)
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    let put_batches = |mvcc: &MvccCacher, mut ops: Vec<BatchOp>| {
        while !ops.is_empty() {
            let split = ops.len().min(256);
            let chunk: Vec<BatchOp> = ops.drain(..split).collect();
            mvcc.batch_txn_sync(BatchTxnRequest::new(chunk)).unwrap();
        }
    };

    rt().block_on(async {
        let store = ListCountingStore {
            inner: MvccCacher::new(),
            list_calls: Arc::new(AtomicUsize::new(0)),
        };
        let srv = ApiServer::new(Arc::new(crate::common::fault_pipeline(store.clone()).with_crds()))
            .with_bookmark_interval(Duration::from_millis(200))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];

        // -------------------------------------------------------------------
        // 1. Primary ConfigMap LIST: 1 anchor + 499 matches + 5,000 non-matches
        //    + 2 trailing matches, evicted lease, limit=500.
        // -------------------------------------------------------------------
        let make_cm_op = |ns: &str, name: &str, app: &str| {
            let cm = rk_api_core::ConfigMap {
                type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
                metadata: rk_api_meta::ObjectMeta {
                    name: name.to_owned(),
                    namespace: ns.to_owned(),
                    uid: format!("uid-{ns}-{name}"),
                    labels: Some(BTreeMap::from([("app".to_owned(), app.to_owned())])),
                    ..rk_api_meta::ObjectMeta::default()
                },
                ..rk_api_core::ConfigMap::default()
            };
            let mut raw = Vec::new();
            rk_wire::encode_protobuf(&cm, &mut raw).unwrap();
            let key = rk_apiserver::registry::CONFIGMAPS.key(ns, name);
            BatchOp {
                key: Bytes::from(key.into_bytes()),
                op: WriteOp::Put {
                    value: Bytes::from(raw),
                    rv_offset: None,
                    ttl_secs: None,
                },
                expect: ExpectRev::Any,
            }
        };

        let mut cm_ops = Vec::with_capacity(5502);
        cm_ops.push(make_cm_op("default", "a-0000", "x"));
        for i in 0..499 {
            cm_ops.push(make_cm_op("default", &format!("m-{i:04}"), "x"));
        }
        for i in 0..5_000 {
            cm_ops.push(make_cm_op("default", &format!("z-{i:04}"), "other"));
        }
        cm_ops.push(make_cm_op("default", "zz-00", "x"));
        cm_ops.push(make_cm_op("default", "zz-01", "x"));
        put_batches(&store.inner, cm_ops);

        // Page 1: limit=1 -> ["a-0000"] + continue token at rev1.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let p1: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(p1["items"][0]["metadata"]["name"], "a-0000");
        let rev1 = p1["metadata"]["resourceVersion"].as_str().unwrap().to_owned();
        let tok1 = p1["metadata"]["continue"].as_str().unwrap().to_owned();

        // Evict rev1's pin lease via 75 intervening writes + paginated lists in kube-public.
        for i in 0..75 {
            store
                .inner
                .batch_txn_sync(BatchTxnRequest::new(vec![make_cm_op(
                    "kube-public",
                    &format!("churn-{i:03}"),
                    "churn",
                )]))
                .unwrap();
            let (code, _, _) = c
                .req(
                    "GET",
                    "/api/v1/namespaces/kube-public/configmaps?limit=1",
                    &[("accept", "application/json")],
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 200);
        }

        // Page 2 with evicted lease: 499 matches + 5,000 non-matches + zz-00 (500th match).
        store.list_calls.store(0, Ordering::SeqCst);
        let overlay_before = store.inner.stats().overlay_reads;
        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=500&continue={tok1}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let calls = store.list_calls.load(Ordering::SeqCst);
        let overlays = store.inner.stats().overlay_reads - overlay_before;
        assert!(
            calls <= 6,
            "filtered continuation refill must be O(log n) (<= 6 reads), got {calls} calls ({overlays} overlays)"
        );
        assert!(
            overlays <= 6,
            "filtered continuation overlay reads must be <= 6, got {overlays}"
        );

        let p2: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(p2["metadata"]["resourceVersion"], rev1);
        assert!(p2["metadata"].get("remainingItemCount").is_none());
        let p2_items = p2["items"].as_array().unwrap();
        assert_eq!(p2_items.len(), 500);
        assert_eq!(p2_items[0]["metadata"]["name"], "m-0000");
        assert_eq!(p2_items[498]["metadata"]["name"], "m-0498");
        assert_eq!(p2_items[499]["metadata"]["name"], "zz-00");
        let tok2 = p2["metadata"]["continue"]
            .as_str()
            .expect("zz-01 remains after zz-00")
            .to_owned();

        // Page 3: ["zz-01"] and no continue token.
        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=500&continue={tok2}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let p3: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(p3["metadata"]["resourceVersion"], rev1);
        let p3_names: Vec<&str> = p3["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(p3_names, ["zz-01"]);
        assert!(p3["metadata"].get("continue").is_none());

        // Also verify exact 499 matches + 5,000 non-matches (no trailing match):
        // returns 499 items, no continue, <= 6 reads.
        for del in ["zz-00", "zz-01"] {
            let (code, _, _) = c
                .req(
                    "DELETE",
                    &format!("/api/v1/namespaces/default/configmaps/{del}"),
                    &hdrs,
                    Vec::new(),
                )
                .await;
            assert_eq!(code, 200);
        }
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200);
        let pa: Value = serde_json::from_slice(&body).unwrap();
        let rev_a: u64 = pa["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let tok_a = pa["metadata"]["continue"].as_str().unwrap().to_owned();
        store.inner.unpin(Revision(rev_a));

        store.list_calls.store(0, Ordering::SeqCst);
        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=500&continue={tok_a}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let calls_499 = store.list_calls.load(Ordering::SeqCst);
        assert!(
            calls_499 <= 6,
            "499 matches + 5000 non-matches must take <= 6 reads, got {calls_499}"
        );
        let pb: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(pb["items"].as_array().unwrap().len(), 499);
        assert!(pb["metadata"].get("continue").is_none());

        // -------------------------------------------------------------------
        // 2. Events merged primary + legacy (`PrefixCursor::ensure_buf`):
        //    1 legacy match + 98 primary matches + 1,000 non-matches in each
        //    prefix + 1 trailing primary match, limit=100.
        // -------------------------------------------------------------------
        let make_ev_primary = |name: &str, app: &str| {
            let ev = rk_api_core::Event {
                type_meta: rk_api_meta::TypeMeta::new("v1", "Event"),
                metadata: rk_api_meta::ObjectMeta {
                    name: name.to_owned(),
                    namespace: "ev-ns".to_owned(),
                    uid: format!("uid-evp-{name}"),
                    labels: Some(BTreeMap::from([("app".to_owned(), app.to_owned())])),
                    ..rk_api_meta::ObjectMeta::default()
                },
                involved_object: rk_api_core::ObjectReference {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    name: "cm".to_owned(),
                    namespace: "ev-ns".to_owned(),
                    ..rk_api_core::ObjectReference::default()
                },
                reason: "Test".to_owned(),
                message: "m".to_owned(),
                type_: "Normal".to_owned(),
                ..rk_api_core::Event::default()
            };
            let mut raw = Vec::new();
            rk_wire::encode_protobuf(&ev, &mut raw).unwrap();
            BatchOp {
                key: Bytes::from(format!("/registry/events/ev-ns/{name}").into_bytes()),
                op: WriteOp::Put {
                    value: Bytes::from(raw),
                    rv_offset: None,
                    ttl_secs: None,
                },
                expect: ExpectRev::Any,
            }
        };
        let make_ev_legacy = |name: &str, app: &str| {
            let ev = rk_api_events::Event {
                type_meta: rk_api_meta::TypeMeta::new("events.k8s.io/v1", "Event"),
                metadata: rk_api_meta::ObjectMeta {
                    name: name.to_owned(),
                    namespace: "ev-ns".to_owned(),
                    uid: format!("uid-evl-{name}"),
                    labels: Some(BTreeMap::from([("app".to_owned(), app.to_owned())])),
                    ..rk_api_meta::ObjectMeta::default()
                },
                event_time: rk_api_meta::MicroTime::from_unix(1_700_000_000, 0),
                reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
                reporting_instance: "inst-0".to_owned(),
                action: "Test".to_owned(),
                reason: "Legacy".to_owned(),
                regarding: rk_api_core::ObjectReference {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    name: "cm".to_owned(),
                    namespace: "ev-ns".to_owned(),
                    ..rk_api_core::ObjectReference::default()
                },
                note: "legacy".to_owned(),
                type_: "Normal".to_owned(),
                ..rk_api_events::Event::default()
            };
            let mut raw = Vec::new();
            rk_wire::encode_protobuf(&ev, &mut raw).unwrap();
            BatchOp {
                key: Bytes::from(
                    format!("/registry/events.k8s.io/events/ev-ns/{name}").into_bytes(),
                ),
                op: WriteOp::Put {
                    value: Bytes::from(raw),
                    rv_offset: None,
                    ttl_secs: None,
                },
                expect: ExpectRev::Any,
            }
        };

        let mut ev_ops = Vec::with_capacity(2102);
        ev_ops.push(make_ev_legacy("a-0000-leg", "x"));
        for i in 0..98 {
            ev_ops.push(make_ev_primary(&format!("m-{i:04}"), "x"));
        }
        for i in 0..1_000 {
            let nm = format!("z-{i:04}");
            ev_ops.push(make_ev_primary(&nm, "other"));
            ev_ops.push(make_ev_legacy(&nm, "other"));
        }
        ev_ops.push(make_ev_primary("zz-last", "x"));
        put_batches(&store.inner, ev_ops);

        store.list_calls.store(0, Ordering::SeqCst);
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/ev-ns/events?labelSelector=app%3Dx&limit=100",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let ev_calls = store.list_calls.load(Ordering::SeqCst);
        assert!(
            ev_calls <= 12,
            "merged Events filtered refill must be O(log n) (<= 12 reads across both prefixes), got {ev_calls}"
        );
        let ev_list: Value = serde_json::from_slice(&body).unwrap();
        let ev_items = ev_list["items"].as_array().unwrap();
        assert_eq!(ev_items.len(), 100);
        assert_eq!(ev_items[0]["metadata"]["name"], "a-0000-leg");
        assert_eq!(ev_items[99]["metadata"]["name"], "zz-last");
        assert!(ev_list["metadata"].get("continue").is_none());

        // -------------------------------------------------------------------
        // 3. CR `cr_list`: 1 anchor + 99 matches + 1,500 non-matches + 1
        //    trailing match, evicted lease, limit=100.
        // -------------------------------------------------------------------
        let crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.r5.example.io"},
            "spec": {
                "group": "r5.example.io",
                "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object"}}
                }]
            }
        });
        let (code, _, body) = c
            .req(
                "POST",
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                &hdrs,
                serde_json::to_vec(&crd).unwrap(),
            )
            .await;
        assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));

        let cr_prefix = rk_crd::storage_prefix("r5.example.io", "widgets");
        let make_cr_op = |name: &str, app: &str| {
            let obj = json!({
                "apiVersion": "r5.example.io/v1",
                "kind": "Widget",
                "metadata": {
                    "name": name,
                    "namespace": "default",
                    "uid": format!("uid-cr-{name}"),
                    "labels": {"app": app},
                }
            });
            BatchOp {
                key: Bytes::from(format!("{cr_prefix}default/{name}").into_bytes()),
                op: WriteOp::Put {
                    value: Bytes::from(serde_json::to_vec(&obj).unwrap()),
                    rv_offset: None,
                    ttl_secs: None,
                },
                expect: ExpectRev::Any,
            }
        };
        let mut cr_ops = Vec::with_capacity(1601);
        cr_ops.push(make_cr_op("a-0000", "x"));
        for i in 0..99 {
            cr_ops.push(make_cr_op(&format!("m-{i:04}"), "x"));
        }
        for i in 0..1_500 {
            cr_ops.push(make_cr_op(&format!("z-{i:04}"), "other"));
        }
        cr_ops.push(make_cr_op("zz-last", "x"));
        put_batches(&store.inner, cr_ops);

        let (code, _, body) = c
            .req(
                "GET",
                "/apis/r5.example.io/v1/namespaces/default/widgets?labelSelector=app%3Dx&limit=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let wp1: Value = serde_json::from_slice(&body).unwrap();
        let wrev1_str = wp1["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_owned();
        let wrev1: u64 = wrev1_str.parse().unwrap();
        let wtok1 = wp1["metadata"]["continue"].as_str().unwrap().to_owned();
        store.inner.unpin(Revision(wrev1));

        store.list_calls.store(0, Ordering::SeqCst);
        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/apis/r5.example.io/v1/namespaces/default/widgets?labelSelector=app%3Dx&limit=100&continue={wtok1}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let cr_calls = store.list_calls.load(Ordering::SeqCst);
        assert!(
            cr_calls <= 7,
            "CR filtered continuation refill must be O(log n) (<= 7 reads), got {cr_calls}"
        );
        let wp2: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(wp2["metadata"]["resourceVersion"], wrev1_str);
        let wp2_items = wp2["items"].as_array().unwrap();
        assert_eq!(wp2_items.len(), 100);
        assert_eq!(wp2_items[0]["metadata"]["name"], "m-0000");
        assert_eq!(wp2_items[98]["metadata"]["name"], "m-0098");
        assert_eq!(wp2_items[99]["metadata"]["name"], "zz-last");
        assert!(wp2["metadata"].get("continue").is_none());

        srv.shutdown().await;
    });
}

/// B4 fix-forward P1-1: when compaction hits during a filtered continuation's
/// internal refill read (first storage read buffered 1 match and 1 miss under
/// `limit=2`, then compaction advances past the page RV before the refill),
/// the 410 recovery token must resume from the last RETURNED item (incoming
/// `start_from`), NOT the advanced internal refill cursor, so following the
/// 410 token never misses the discarded buffered match. Covers both built-in
/// ConfigMaps and CRDs (`etcd3/store.go:880-906`, `errors.go:66-89`).
#[test]
fn b4_fixfwd_1_compaction_during_filtered_refill_resumes_from_last_returned() {
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, KvEntry, ListPage, ListPageOpts, Revision, StoreError,
        TxnOutcome, TxnRequest,
    };
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    #[derive(Clone)]
    struct CompactOnRefillStore {
        inner: MvccCacher,
        /// When non-zero, compact `inner` to this rev right before the Nth
        /// `list_page_opts` call (`trigger_on_call`).
        compact_to: Arc<AtomicU64>,
        trigger_on_call: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    impl KvStore for CompactOnRefillStore {
        type Watch = <MvccCacher as KvStore>::Watch;
        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }
        fn watch_progress_revision(&self) -> Revision {
            self.inner.watch_progress_revision()
        }
        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }
        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.inner.read_index().await
        }
        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            self.inner.get(key, at).await
        }
        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            self.inner.list_page(prefix, start_after, limit, at).await
        }
        async fn list_page_opts(
            &self,
            prefix: &[u8],
            opts: ListPageOpts<'_>,
        ) -> Result<ListPage, StoreError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let trigger = self.trigger_on_call.load(Ordering::SeqCst);
            if trigger > 0 && n == trigger {
                let target = self.compact_to.swap(0, Ordering::SeqCst);
                if target > 0 {
                    let _ignored = self.inner.compact(Revision(target)).await;
                }
            }
            self.inner.list_page_opts(prefix, opts).await
        }
        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }
        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }
        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
        }
        fn subscribe_prefixes(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe_prefixes(prefixes, from_rev)
        }
        fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list_prefixes(prefixes)
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    rt().block_on(async {
        let store = CompactOnRefillStore {
            inner: MvccCacher::new(),
            compact_to: Arc::new(AtomicU64::new(0)),
            trigger_on_call: Arc::new(AtomicUsize::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let srv = ApiServer::new(Arc::new(crate::common::fault_pipeline(store.clone()).with_crds()))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };
        let hdrs = [
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];

        // --- 1. Built-in ConfigMaps ---
        // Rows: a(x), b(x), c(other), d(x), e(x).
        for (name, app) in [
            ("a", "x"),
            ("b", "x"),
            ("c", "other"),
            ("d", "x"),
            ("e", "x"),
        ] {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": name, "namespace": "default", "labels": {"app": app}}
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps",
                    &hdrs,
                    serde_json::to_vec(&cm).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        // Page 1: limit=1 -> returns [a] at rev1 with continue after a.
        let (code, _, body) = c
            .req(
                "GET",
                "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let p1: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(p1["items"][0]["metadata"]["name"], "a");
        let tok1 = p1["metadata"]["continue"].as_str().unwrap().to_owned();

        // Advance store head past rev1 so we can compact past rev1 mid-continuation.
        let bump = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "bump", "namespace": "kube-public"}
        });
        let (code, _, _) = c
            .req(
                "POST",
                "/api/v1/namespaces/kube-public/configmaps",
                &hdrs,
                serde_json::to_vec(&bump).unwrap(),
            )
            .await;
        assert_eq!(code, 201);
        let head_rev = store.current_revision().get();

        // Arm compaction right before call #2 (the refill after read #1 returned [b(x), c(other)]).
        store.calls.store(0, Ordering::SeqCst);
        store.trigger_on_call.store(2, Ordering::SeqCst);
        store.compact_to.store(head_rev, Ordering::SeqCst);

        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=2&continue={tok1}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(
            code,
            410,
            "expected 410 on mid-refill compaction: {}",
            String::from_utf8_lossy(&body)
        );
        let err_body: Value = serde_json::from_slice(&body).unwrap();
        let tok_410 = err_body["metadata"]["continue"]
            .as_str()
            .expect("410 must carry rv=-1 recovery continue token")
            .to_owned();
        store.trigger_on_call.store(0, Ordering::SeqCst);

        // Following tok_410 must resume after `a` (last RETURNED item) and include `b`.
        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/api/v1/namespaces/default/configmaps?labelSelector=app%3Dx&limit=2&continue={tok_410}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let rec: Value = serde_json::from_slice(&body).unwrap();
        let names: Vec<&str> = rec["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["b", "d"],
            "built-in 410 recovery token must resume from last returned item (not refill cursor)"
        );

        // --- 2. CRDs ---
        let crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "widgets.ff1.example.io" },
            "spec": {
                "group": "ff1.example.io",
                "names": { "plural": "widgets", "singular": "widget", "kind": "Widget" },
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": { "openAPIV3Schema": { "type": "object", "x-kubernetes-preserve-unknown-fields": true } }
                }]
            }
        });
        let (code, _, body) = c
            .req(
                "POST",
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                &hdrs,
                serde_json::to_vec(&crd).unwrap(),
            )
            .await;
        assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));

        for (name, app) in [
            ("a", "x"),
            ("b", "x"),
            ("c", "other"),
            ("d", "x"),
            ("e", "x"),
        ] {
            let w = json!({
                "apiVersion": "ff1.example.io/v1",
                "kind": "Widget",
                "metadata": {"name": name, "namespace": "default", "labels": {"app": app}}
            });
            let (code, _, body) = c
                .req(
                    "POST",
                    "/apis/ff1.example.io/v1/namespaces/default/widgets",
                    &hdrs,
                    serde_json::to_vec(&w).unwrap(),
                )
                .await;
            assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
        }

        let (code, _, body) = c
            .req(
                "GET",
                "/apis/ff1.example.io/v1/namespaces/default/widgets?labelSelector=app%3Dx&limit=1",
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let wp1: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(wp1["items"][0]["metadata"]["name"], "a");
        let wtok1 = wp1["metadata"]["continue"].as_str().unwrap().to_owned();

        // Advance store head past CR rev1.
        let bump2 = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "bump2", "namespace": "kube-public"}
        });
        let (code, _, _) = c
            .req(
                "POST",
                "/api/v1/namespaces/kube-public/configmaps",
                &hdrs,
                serde_json::to_vec(&bump2).unwrap(),
            )
            .await;
        assert_eq!(code, 201);
        let head_rev2 = store.current_revision().get();

        store.calls.store(0, Ordering::SeqCst);
        store.trigger_on_call.store(2, Ordering::SeqCst);
        store.compact_to.store(head_rev2, Ordering::SeqCst);

        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/apis/ff1.example.io/v1/namespaces/default/widgets?labelSelector=app%3Dx&limit=2&continue={wtok1}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(
            code,
            410,
            "expected 410 on CR mid-refill compaction: {}",
            String::from_utf8_lossy(&body)
        );
        let werr: Value = serde_json::from_slice(&body).unwrap();
        let wtok_410 = werr["metadata"]["continue"]
            .as_str()
            .expect("CR 410 must carry rv=-1 recovery continue token")
            .to_owned();
        store.trigger_on_call.store(0, Ordering::SeqCst);

        let (code, _, body) = c
            .req(
                "GET",
                &format!(
                    "/apis/ff1.example.io/v1/namespaces/default/widgets?labelSelector=app%3Dx&limit=2&continue={wtok_410}"
                ),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let wrec: Value = serde_json::from_slice(&body).unwrap();
        let wnames: Vec<&str> = wrec["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            wnames,
            vec!["b", "d"],
            "CR 410 recovery token must resume from last returned item (not refill cursor)"
        );

        srv.shutdown().await;
    });
}

#[test]
fn head_classified_methods_suppress_body_on_h1_and_h2() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let addr = srv.local_addr();

        // Seed at least one healthcheck SLI sample.
        let h1 = Client { addr, h2: false };
        let (code, _, body) = h1.req("GET", "/healthz", &[], Vec::new()).await;
        assert_eq!(code, 200);
        assert_eq!(body.as_ref(), b"ok");
        let (code, _, sli_body) = h1.req("GET", "/metrics/slis", &[], Vec::new()).await;
        assert_eq!(code, 200);
        assert!(
            !sli_body.is_empty(),
            "expected non-empty /metrics/slis body"
        );

        for h2 in [false, true] {
            let c = Client { addr, h2 };
            for path in ["/healthz", "/metrics/slis"] {
                for method in ["HEAD", "head", "Head", "hEaD"] {
                    let (code, _, body) = c.req(method, path, &[], Vec::new()).await;
                    assert_eq!(code, 200, "h2={h2} {method} {path}");
                    assert!(
                        body.is_empty(),
                        "h2={h2} {method} {path} must emit 0 body bytes, got {} bytes",
                        body.len()
                    );
                }
            }
        }

        srv.shutdown().await;
    });
}

/// Streaming incremental decompression helper for server-side unary/watch tests.
fn decompress_watch_stream_bytes(encoding: &str, raw: &[u8]) -> Vec<u8> {
    use std::io::Read as _;
    match encoding {
        "zstd" => {
            let mut dec = zstd::stream::read::Decoder::new(raw).unwrap();
            let mut out = Vec::new();
            dec.read_to_end(&mut out).unwrap();
            out
        }
        "gzip" => {
            let mut dec = flate2::read::GzDecoder::new(raw);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).unwrap();
            out
        }
        "" => raw.to_vec(),
        other => panic!("unexpected encoding {other}"),
    }
}

/// Reads a single compressed watch stream incrementally chunk-by-chunk, verifying
/// that each flushed event becomes decodable immediately without waiting for EOF.
async fn read_compressed_json_event(
    encoding: &str,
    body: &mut Incoming,
    zstd_dec: &mut Option<zstd::stream::raw::Decoder<'static>>,
    gzip_dec: &mut Option<flate2::write::GzDecoder<Vec<u8>>>,
    plain_buf: &mut Vec<u8>,
    wire_bytes: &mut usize,
) -> Value {
    use std::io::Write as _;
    use zstd::stream::raw::{InBuffer, Operation as _, OutBuffer};

    loop {
        if let Some(pos) = plain_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = plain_buf.drain(..=pos).collect();
            return serde_json::from_slice(&line).unwrap();
        }
        let frame = timeout(T, body.frame()).await.unwrap().unwrap().unwrap();
        if let Ok(chunk) = frame.into_data() {
            *wire_bytes += chunk.len();
            match encoding {
                "zstd" => {
                    let dec = zstd_dec.as_mut().unwrap();
                    let mut pos = 0_usize;
                    let mut scratch = vec![0_u8; 16 * 1024];
                    while pos < chunk.len() {
                        let mut ib = InBuffer::around(&chunk[pos..]);
                        let mut ob = OutBuffer::around(&mut scratch);
                        let _ = dec.run(&mut ib, &mut ob).unwrap();
                        pos += ib.pos();
                        plain_buf.extend_from_slice(ob.as_slice());
                    }
                }
                "gzip" => {
                    let dec = gzip_dec.as_mut().unwrap();
                    dec.write_all(&chunk).unwrap();
                    dec.flush().unwrap();
                    let out = dec.get_mut();
                    plain_buf.extend_from_slice(out);
                    out.clear();
                }
                "" => plain_buf.extend_from_slice(&chunk),
                other => panic!("unexpected encoding {other}"),
            }
        }
    }
}

#[test]
fn unary_and_request_body_zstd_gzip_and_zip_bomb_rejection() {
    use std::io::Write as _;

    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: false,
        };

        // 1. POST with Content-Encoding: zstd and PUT with Content-Encoding: gzip.
        let cm_zstd = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "comp-zstd"},
            "data": {"payload": "zstd-data-".repeat(200)},
        });
        let raw_zstd_req = serde_json::to_vec(&cm_zstd).unwrap();
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let compressed_zstd_req = zstd::bulk::compress(&raw_zstd_req, 3).unwrap();
        assert!(compressed_zstd_req.len() < raw_zstd_req.len() / 5);

        let (code, hdrs, body) = c
            .req(
                "POST",
                CMS,
                &[
                    ("content-type", "application/json"),
                    ("content-encoding", "zstd"),
                    ("accept", "application/json"),
                    ("accept-encoding", "zstd, gzip"),
                ],
                compressed_zstd_req,
            )
            .await;
        assert_eq!(code, 201, "POST zstd failed");
        // Response is >= 1024 bytes and client advertised zstd, gzip -> zstd chosen.
        assert_eq!(
            hdrs.get("content-encoding").and_then(|v| v.to_str().ok()),
            Some("zstd")
        );
        let plain = decompress_watch_stream_bytes("zstd", &body);
        let created: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(created["metadata"]["name"], "comp-zstd");
        assert_eq!(created["data"]["payload"], "zstd-data-".repeat(200));

        // Update with Content-Encoding: gzip.
        let mut updated = created.clone();
        updated["data"]["payload"] = json!("gzip-updated-".repeat(200));
        let raw_gz_req = serde_json::to_vec(&updated).unwrap();
        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz_enc.write_all(&raw_gz_req).unwrap();
        let compressed_gz_req = gz_enc.finish().unwrap();

        let (code, hdrs, body) = c
            .req(
                "PUT",
                &format!("{CMS}/comp-zstd"),
                &[
                    ("content-type", "application/json"),
                    ("content-encoding", "gzip"),
                    ("accept", "application/json"),
                    ("accept-encoding", "zstd;q=0.5, gzip;q=0.9"),
                ],
                compressed_gz_req,
            )
            .await;
        assert_eq!(code, 200);
        // Body is ~2.7 KiB (< 128 KiB gzip threshold, >= 1 KiB zstd threshold) -> zstd wins.
        assert_eq!(
            hdrs.get("content-encoding").and_then(|v| v.to_str().ok()),
            Some("zstd")
        );
        let plain = decompress_watch_stream_bytes("zstd", &body);
        let after: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(after["data"]["payload"], "gzip-updated-".repeat(200));

        // 2. Unsupported Content-Encoding -> 415 UnsupportedMediaType.
        let (code, _, _) = c
            .req(
                "POST",
                CMS,
                &[
                    ("content-type", "application/json"),
                    ("content-encoding", "br"),
                    ("accept", "application/json"),
                ],
                b"anything".to_vec(),
            )
            .await;
        assert_eq!(code, 415);

        // 3. Corrupt compressed request bodies -> 400 BadRequest.
        for enc in ["zstd", "gzip"] {
            let (code, _, _) = c
                .req(
                    "POST",
                    CMS,
                    &[
                        ("content-type", "application/json"),
                        ("content-encoding", enc),
                        ("accept", "application/json"),
                    ],
                    b"not-a-valid-compressed-payload".to_vec(),
                )
                .await;
            assert_eq!(code, 400, "corrupt {enc} request must return 400");
        }

        // 4. Zip-bomb request bodies (> MAX_BODY_BYTES decompressed from tiny wire bytes) -> 413.
        let bomb_plain = vec![b'A'; rk_apiserver::server::MAX_BODY_BYTES + 64 * 1024];
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let zstd_bomb = zstd::bulk::compress(&bomb_plain, 3).unwrap();
        assert!(zstd_bomb.len() < 8 * 1024, "zstd bomb should be tiny");
        let (code, _, _) = c
            .req(
                "POST",
                CMS,
                &[
                    ("content-type", "application/json"),
                    ("content-encoding", "zstd"),
                    ("accept", "application/json"),
                ],
                zstd_bomb,
            )
            .await;
        assert_eq!(code, 413, "zstd request zip bomb must return 413");

        let mut gz_bomb_enc =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz_bomb_enc.write_all(&bomb_plain).unwrap();
        let gz_bomb = gz_bomb_enc.finish().unwrap();
        assert!(gz_bomb.len() < 16 * 1024, "gzip bomb should be tiny");
        let (code, _, _) = c
            .req(
                "POST",
                CMS,
                &[
                    ("content-type", "application/json"),
                    ("content-encoding", "gzip"),
                    ("accept", "application/json"),
                ],
                gz_bomb,
            )
            .await;
        assert_eq!(code, 413, "gzip request zip bomb must return 413");

        srv.shutdown().await;
    });
}

#[test]
fn streaming_watch_zstd_and_gzip_immediate_flush_and_bandwidth_reduction() {
    rt().block_on(async {
        let srv = start(ApiPipeline::new(MvccCacher::new())).await;
        let c = Client {
            addr: srv.local_addr(),
            h2: true,
        };
        let pods_path = "/api/v1/namespaces/default/pods";

        // 1. Immediate per-event flush & clean EOF trailer for both zstd and gzip watches.
        for (ae, expected_ce) in [("zstd, gzip", "zstd"), ("gzip", "gzip")] {
            let pod_name = format!("live-{expected_ce}");
            let mut resp = c
                .open(
                    "GET",
                    &format!(
                        "{pods_path}?watch=true&timeoutSeconds=2&fieldSelector=metadata.name%3D{pod_name}"
                    ),
                    &[("accept", "application/json"), ("accept-encoding", ae)],
                    Vec::new(),
                )
                .await;
            assert_eq!(resp.status().as_u16(), 200, "ae={ae}");
            assert_eq!(
                resp.headers()
                    .get("content-encoding")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_ce),
                "ae={ae}"
            );
            assert!(
                resp.headers()
                    .get("vary")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
                "ae={ae}"
            );

            let mut zstd_dec =
                (expected_ce == "zstd").then(|| zstd::stream::raw::Decoder::new().unwrap());
            let mut gzip_dec =
                (expected_ce == "gzip").then(|| flate2::write::GzDecoder::new(Vec::new()));
            let mut plain_buf = Vec::new();
            let mut wire_bytes = 0_usize;

            let pod = json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": pod_name,
                    "labels": {"app": "web", "tier": "frontend"}
                },
                "spec": {
                    "containers": [{
                        "name": "nginx",
                        "image": "registry.k8s.io/nginx:1.27.0",
                        "ports": [{"containerPort": 8080}]
                    }]
                }
            });
            let t0 = std::time::Instant::now();
            let (code, _) = c.json("POST", pods_path, &pod).await;
            assert_eq!(code, 201);

            // Event must arrive immediately (well before the 2s watch timeout!) while stream stays open.
            let ev = read_compressed_json_event(
                expected_ce,
                resp.body_mut(),
                &mut zstd_dec,
                &mut gzip_dec,
                &mut plain_buf,
                &mut wire_bytes,
            )
            .await;
            let elapsed = t0.elapsed();
            assert_eq!(ev["type"], "ADDED");
            assert_eq!(ev["object"]["metadata"]["name"], pod_name);
            assert!(
                elapsed < Duration::from_millis(500),
                "{expected_ce} watch event was buffered instead of flushed immediately: {elapsed:?}"
            );

            // Drain remainder until timeoutSeconds=2 closes cleanly, validating trailer/epilogue.
            let mut tail = Vec::new();
            while let Some(frame) = timeout(Duration::from_secs(5), resp.body_mut().frame())
                .await
                .unwrap()
            {
                if let Ok(chunk) = frame.unwrap().into_data() {
                    tail.extend_from_slice(&chunk);
                }
            }
            if let Some(mut g) = gzip_dec {
                use std::io::Write as _;
                g.write_all(&tail).unwrap();
                let _ = g.finish().unwrap();
            }
        }

        // 2. Measure wire byte reduction on a realistic repeated-Pod & EndpointSlice watch stream.
        let srv_bw = start(ApiPipeline::new(MvccCacher::new())).await;
        let c_bw = Client {
            addr: srv_bw.local_addr(),
            h2: true,
        };
        let eps_path = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices";

        let mut watch_id = c_bw
            .open(
                "GET",
                &format!("{pods_path}?watch=true&timeoutSeconds=15"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        let mut watch_zstd = c_bw
            .open(
                "GET",
                &format!("{pods_path}?watch=true&timeoutSeconds=15"),
                &[
                    ("accept", "application/json"),
                    ("accept-encoding", "zstd, gzip"),
                ],
                Vec::new(),
            )
            .await;
        let mut watch_gzip = c_bw
            .open(
                "GET",
                &format!("{pods_path}?watch=true&timeoutSeconds=15"),
                &[("accept", "application/json"), ("accept-encoding", "gzip")],
                Vec::new(),
            )
            .await;
        let mut eps_id = c_bw
            .open(
                "GET",
                &format!("{eps_path}?watch=true&timeoutSeconds=15"),
                &[("accept", "application/json")],
                Vec::new(),
            )
            .await;
        let mut eps_zstd = c_bw
            .open(
                "GET",
                &format!("{eps_path}?watch=true&timeoutSeconds=15"),
                &[("accept", "application/json"), ("accept-encoding", "zstd")],
                Vec::new(),
            )
            .await;
        assert_eq!(
            watch_zstd
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("zstd")
        );
        assert_eq!(
            watch_gzip
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            eps_zstd
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("zstd")
        );

        const N: usize = 30;
        for i in 0..N {
            let pod = json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": format!("worker-pool-{i:03}"),
                    "labels": {
                        "app.kubernetes.io/name": "checkout-service",
                        "app.kubernetes.io/component": "api",
                        "app.kubernetes.io/part-of": "storefront",
                        "topology.kubernetes.io/zone": "us-east-1a"
                    },
                    "annotations": {
                        "prometheus.io/scrape": "true",
                        "prometheus.io/port": "9090",
                        "prometheus.io/path": "/metrics"
                    }
                },
                "spec": {
                    "serviceAccountName": "checkout-service-account",
                    "containers": [{
                        "name": "app",
                        "image": "registry.internal.example/storefront/checkout:v1.37.3",
                        "ports": [{"name": "http", "containerPort": 8080}, {"name": "metrics", "containerPort": 9090}],
                        "env": [
                            {"name": "RUST_LOG", "value": "info,checkout=debug"},
                            {"name": "CLUSTER_REGION", "value": "us-east-1"}
                        ]
                    }]
                }
            });
            let (code, _) = c_bw.json("POST", pods_path, &pod).await;
            assert_eq!(code, 201);

            let eps = json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": format!("checkout-svc-{i:03}"),
                    "labels": {"kubernetes.io/service-name": "checkout-service"}
                },
                "addressType": "IPv4",
                "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
                "endpoints": [
                    {"addresses": [format!("10.244.1.{}", i + 10)], "conditions": {"ready": true}},
                    {"addresses": [format!("10.244.2.{}", i + 10)], "conditions": {"ready": true}}
                ]
            });
            let (code, _) = c_bw.json("POST", eps_path, &eps).await;
            assert_eq!(code, 201);
        }

        let mut id_wire = 0_usize;
        let mut id_buf = Vec::new();
        let mut none_z = None;
        let mut none_g = None;
        for i in 0..N {
            let ev = read_compressed_json_event(
                "",
                watch_id.body_mut(),
                &mut none_z,
                &mut none_g,
                &mut id_buf,
                &mut id_wire,
            )
            .await;
            assert_eq!(
                ev["object"]["metadata"]["name"],
                format!("worker-pool-{i:03}")
            );
        }

        let mut zstd_wire = 0_usize;
        let mut zstd_buf = Vec::new();
        let mut z_dec = Some(zstd::stream::raw::Decoder::new().unwrap());
        let mut no_g = None;
        for i in 0..N {
            let ev = read_compressed_json_event(
                "zstd",
                watch_zstd.body_mut(),
                &mut z_dec,
                &mut no_g,
                &mut zstd_buf,
                &mut zstd_wire,
            )
            .await;
            assert_eq!(
                ev["object"]["metadata"]["name"],
                format!("worker-pool-{i:03}")
            );
        }

        let mut gzip_wire = 0_usize;
        let mut gzip_buf = Vec::new();
        let mut no_z = None;
        let mut g_dec = Some(flate2::write::GzDecoder::new(Vec::new()));
        for i in 0..N {
            let ev = read_compressed_json_event(
                "gzip",
                watch_gzip.body_mut(),
                &mut no_z,
                &mut g_dec,
                &mut gzip_buf,
                &mut gzip_wire,
            )
            .await;
            assert_eq!(
                ev["object"]["metadata"]["name"],
                format!("worker-pool-{i:03}")
            );
        }

        let mut eps_id_wire = 0_usize;
        let mut eps_id_buf = Vec::new();
        for i in 0..N {
            let ev = read_compressed_json_event(
                "",
                eps_id.body_mut(),
                &mut none_z,
                &mut none_g,
                &mut eps_id_buf,
                &mut eps_id_wire,
            )
            .await;
            assert_eq!(
                ev["object"]["metadata"]["name"],
                format!("checkout-svc-{i:03}")
            );
        }

        let mut eps_zstd_wire = 0_usize;
        let mut eps_zstd_buf = Vec::new();
        let mut eps_z_dec = Some(zstd::stream::raw::Decoder::new().unwrap());
        for i in 0..N {
            let ev = read_compressed_json_event(
                "zstd",
                eps_zstd.body_mut(),
                &mut eps_z_dec,
                &mut no_g,
                &mut eps_zstd_buf,
                &mut eps_zstd_wire,
            )
            .await;
            assert_eq!(
                ev["object"]["metadata"]["name"],
                format!("checkout-svc-{i:03}")
            );
        }

        // Assert >= 50% wire byte reduction on BOTH Pod and EndpointSlice watch streams!
        assert!(
            zstd_wire * 2 <= id_wire,
            "expected >=50% zstd Pod watch wire reduction: zstd={zstd_wire} B vs identity={id_wire} B"
        );
        assert!(
            gzip_wire * 2 <= id_wire,
            "expected >=50% gzip Pod watch wire reduction: gzip={gzip_wire} B vs identity={id_wire} B"
        );
        assert!(
            eps_zstd_wire * 2 <= eps_id_wire,
            "expected >=50% zstd EndpointSlice watch wire reduction: zstd={eps_zstd_wire} B vs identity={eps_id_wire} B"
        );

        srv_bw.shutdown().await;
        srv.shutdown().await;
    });
}
