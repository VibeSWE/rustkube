//! `rk-apiserver-aggregation` end to end: a real `rk-apiserver` HTTPS
//! server (x509 authn) with the aggregation layer in front of real mock
//! extension API servers over mutual TLS — a `sample-apiserver`-style
//! `wardle.example.com/v1alpha1` server and a KEDA-style
//! `external.metrics.k8s.io/v1beta1` metrics server.
//!
//! The extensions authenticate the aggregator exactly like upstream
//! extension servers: their front-proxy trust (CA, allowed names, header
//! names) is read from the published
//! `kube-system/extension-apiserver-authentication` ConfigMap, the
//! aggregator's client certificate must chain to
//! `requestheader-client-ca-file` and carry an allowed name, and only then
//! are `X-Remote-*` headers believed.
//!
//! Covers local `APIService` auto-registration (`Local`), availability
//! reasons (`ServiceNotFound`, `FailedDiscoveryCheck` for an untrusted
//! `caBundle` or a stopped extension, `Passed`, `insecureSkipTLSVerify`),
//! front-proxy identity stamping (inbound `X-Remote-*` spoofing and
//! `Authorization` / `Impersonate-*` stripped; impersonated extras escaped),
//! authorization before proxying, HTTP/2 to the extension, CRUD + LIST +
//! streamed WATCH + subresources + an HTTP/1.1 upgrade through the proxy,
//! header forwarding (`Warning`, `ETag`, `Cache-Control`), merged legacy and
//! aggregated discovery (priority order, `Stale` freshness), merged OpenAPI
//! v2 / v3 (built-in documents never corrupted by hostile or malformed
//! extension documents), `503` while unavailable, and a remote `APIService`
//! taking over a built-in group-version (and giving it back).
//!
//! [`metrics_api`] (a child module, sharing this rig) covers the built-in
//! `metrics.k8s.io/v1beta1` end to end, including its takeover by a
//! metrics-server `APIService`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rk_apiserver::{
    AggregationConfig, ApiPipeline, ApiServer, ChainAuthenticator, ServerHandle, StaticResolver,
    Target, TlsConfig,
};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SignedCertificate, SystemClock};
use rk_mvcc_cacher::MvccCacher;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const T: Duration = Duration::from_secs(10);
const WARDLE: &str = "wardle.example.com";
const WARDLE_GV: &str = "/apis/wardle.example.com/v1alpha1";
const FLUNDERS: &str = "/apis/wardle.example.com/v1alpha1/namespaces/default/flunders";
const METRICS_GV: &str = "/apis/external.metrics.k8s.io/v1beta1";
const APISERVICES: &str = "/apis/apiregistration.k8s.io/v1/apiservices";

// ---------------------------------------------------------------------------
// PKI
// ---------------------------------------------------------------------------

fn key_of(c: &SignedCertificate) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pkcs8_der.to_vec()))
}

fn cert_of(c: &SignedCertificate) -> CertificateDer<'static> {
    CertificateDer::from(c.cert_der.clone())
}

fn new_ca(cn: &str) -> ClusterCa {
    ClusterCa::generate(
        &CaBootstrapConfig {
            common_name: cn.to_owned(),
            ..CaBootstrapConfig::default()
        },
        &SystemClock,
    )
    .unwrap()
}

fn server_cert(ca: &ClusterCa, dns: &[&str]) -> SignedCertificate {
    ca.sign_leaf(
        &LeafCertSpec::server(
            "server",
            dns.iter().map(|s| (*s).to_owned()).collect(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        ),
        &SystemClock,
    )
    .unwrap()
}

fn client_cert(ca: &ClusterCa, user: &str, groups: &[&str]) -> SignedCertificate {
    ca.sign_leaf(
        &LeafCertSpec::client(user, groups.iter().map(|g| (*g).to_owned()).collect()),
        &SystemClock,
    )
    .unwrap()
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

fn pem_certs(pem: &str) -> Vec<CertificateDer<'static>> {
    rk_authn::decode_pem_all(pem, "CERTIFICATE")
        .unwrap()
        .into_iter()
        .map(CertificateDer::from)
        .collect()
}

fn json_list(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap()
}

// ---------------------------------------------------------------------------
// Mock extension API servers
// ---------------------------------------------------------------------------

/// What one extension saw for one request.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    version: http::Version,
    /// The verified front-proxy client certificate's CN.
    client_cn: String,
    user: Option<String>,
    groups: Vec<String>,
    /// `(lower-case key suffix, value)` of every `X-Remote-Extra-*` line.
    extra: Vec<(String, String)>,
    authorization: bool,
    impersonate: bool,
}

/// The front-proxy trust an extension takes from the published ConfigMap.
#[derive(Clone)]
struct FrontProxyTrust {
    ca: Vec<CertificateDer<'static>>,
    allowed_names: Vec<String>,
    user_headers: Vec<String>,
    group_headers: Vec<String>,
    extra_prefixes: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flavor {
    /// `sample-apiserver`-style `wardle.example.com/v1alpha1`.
    Wardle,
    /// KEDA-style `external.metrics.k8s.io/v1beta1` (malformed OpenAPI).
    Keda,
    /// kubernetes-sigs/metrics-server-style `metrics.k8s.io/v1beta1`
    /// (taking over the built-in, see [`metrics_api`]).
    MetricsServer,
}

struct ExtState {
    flavor: Flavor,
    /// Client-facing discovery (any user but the aggregator) answers with
    /// a document above the aggregator's size cap.
    huge_discovery: std::sync::atomic::AtomicBool,
    trust: FrontProxyTrust,
    seen: Mutex<Vec<Seen>>,
    objects: Mutex<BTreeMap<String, Value>>,
    rv: Mutex<u64>,
    events: broadcast::Sender<Bytes>,
    partial_closed: Arc<tokio::sync::Notify>,
}

struct Ext {
    state: Arc<ExtState>,
    task: tokio::task::JoinHandle<()>,
}

impl Ext {
    fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    fn seen_path(&self, path: &str) -> Vec<Seen> {
        self.seen().into_iter().filter(|s| s.path == path).collect()
    }

    fn stop(&self) {
        self.task.abort();
    }
}

/// A streamed body fed by a channel (the watch).
struct ChanBody(mpsc::Receiver<Bytes>);

impl Body for ChanBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.get_mut()
            .0
            .poll_recv(cx)
            .map(|o| o.map(|b| Ok(Frame::data(b))))
    }
}

type ExtBody = BoxBody<Bytes, Infallible>;

fn full(b: impl Into<Bytes>) -> ExtBody {
    Full::new(b.into()).boxed()
}

fn json_resp(code: u16, v: &Value) -> Response<ExtBody> {
    json_bytes_resp(code, serde_json::to_vec(v).unwrap())
}

fn json_bytes_resp(code: u16, body: impl Into<Bytes>) -> Response<ExtBody> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .header("cache-control", "no-cache, private")
        .body(full(body))
        .unwrap()
}

/// The over-limit (33 MiB) Wardle discovery document, encoded ONCE and
/// shared (`Bytes` clones are refcounted). Encoding it inside the handler put
/// a debug-build `serde_json` pass over 33 MiB in front of the response
/// headers, racing the proxy's 3 s discovery header timeout: on loaded CI
/// runners the test saw `504` instead of the size-cap `503` (~1 in 5 Colab
/// runs since 2026-12-06). The test pre-warms it before enabling `huge`.
fn huge_wardle_discovery() -> Bytes {
    static HUGE: std::sync::OnceLock<Bytes> = std::sync::OnceLock::new();
    HUGE.get_or_init(|| {
        let mut d = wardle_discovery();
        d["padding"] = json!("x".repeat(33 * 1024 * 1024));
        Bytes::from(serde_json::to_vec(&d).unwrap())
    })
    .clone()
}

fn status(code: u16, reason: &str, msg: &str) -> Response<ExtBody> {
    json_resp(
        code,
        &json!({"kind": "Status", "apiVersion": "v1", "status": "Failure",
                "reason": reason, "message": msg, "code": code}),
    )
}

fn wardle_discovery() -> Value {
    json!({"kind": "APIResourceList", "apiVersion": "v1",
    "groupVersion": "wardle.example.com/v1alpha1",
    "resources": [
        {"name": "flunders", "singularName": "flunder", "namespaced": true,
         "kind": "Flunder", "verbs": ["create", "delete", "get", "list", "update", "watch"],
         "shortNames": ["fl"], "categories": ["all"]},
        {"name": "flunders/status", "singularName": "", "namespaced": true,
         "kind": "Flunder", "verbs": ["get", "update"]}
    ]})
}

fn wardle_openapi_v2() -> Value {
    json!({
        "swagger": "2.0",
        "info": {"title": "Wardle", "version": "v0"},
        "paths": {
            "/apis/wardle.example.com/v1alpha1/namespaces/{namespace}/flunders": {
                "get": {"operationId": "listWardleV1alpha1NamespacedFlunder",
                        "responses": {"200": {"description": "OK",
                            "schema": {"$ref": "#/definitions/com.example.wardle.v1alpha1.FlunderList"}}}}
            },
            // A hostile extension trying to take over a built-in path.
            "/api/v1/namespaces/{namespace}/pods": {
                "get": {"operationId": "hijacked", "responses": {"200": {"description": "pwned"}}}
            }
        },
        "definitions": {
            "com.example.wardle.v1alpha1.Flunder": {
                "type": "object", "description": "A flunder.",
                "properties": {"spec": {"type": "object"}}
            },
            "com.example.wardle.v1alpha1.FlunderList": {
                "type": "object",
                "properties": {"items": {"type": "array",
                    "items": {"$ref": "#/definitions/com.example.wardle.v1alpha1.Flunder"}}}
            },
            // ...and a built-in definition.
            "io.k8s.api.core.v1.Pod": {"type": "object", "description": "pwned"}
        }
    })
}

fn wardle_openapi_v3() -> Value {
    json!({
        "openapi": "3.0.0",
        "info": {"title": "Wardle", "version": "v0"},
        "paths": {
            "/apis/wardle.example.com/v1alpha1/namespaces/{namespace}/flunders": {
                "get": {"operationId": "listWardleV1alpha1NamespacedFlunder",
                        "responses": {"200": {"description": "OK"}}}
            }
        },
        "components": {"schemas": {
            "com.example.wardle.v1alpha1.Flunder": {"type": "object", "description": "A flunder."}
        }}
    })
}

fn metrics_discovery() -> Value {
    json!({"kind": "APIResourceList", "apiVersion": "v1",
    "groupVersion": "external.metrics.k8s.io/v1beta1",
    "resources": [
        {"name": "externalmetrics", "singularName": "", "namespaced": true,
         "kind": "ExternalMetricValueList", "verbs": ["get"]}
    ]})
}

impl ExtState {
    fn record(&self, req: &Request<Incoming>, client_cn: &str) -> Option<Seen> {
        let h = req.headers();
        let get_all = |names: &[String]| -> Vec<String> {
            names
                .iter()
                .flat_map(|n| h.get_all(n.as_str()).iter())
                .filter_map(|v| v.to_str().ok().map(str::to_owned))
                .collect()
        };
        let mut extra = Vec::new();
        for (k, v) in h {
            for p in &self.trust.extra_prefixes {
                if let Some(rest) = k.as_str().strip_prefix(&p.to_ascii_lowercase()) {
                    extra.push((rest.to_owned(), v.to_str().unwrap_or("").to_owned()));
                }
            }
        }
        let seen = Seen {
            method: req.method().to_string(),
            path: req.uri().path().to_owned(),
            version: req.version(),
            client_cn: client_cn.to_owned(),
            user: get_all(&self.trust.user_headers).into_iter().next(),
            groups: get_all(&self.trust.group_headers),
            extra,
            authorization: h.contains_key("authorization"),
            impersonate: h.keys().any(|k| k.as_str().starts_with("impersonate-")),
        };
        self.seen.lock().unwrap().push(seen.clone());
        // Upstream request-header authentication: identity headers are only
        // believed from an allowed front-proxy client certificate.
        self.trust
            .allowed_names
            .iter()
            .any(|n| *n == client_cn)
            .then_some(seen)
    }

    fn next_rv(&self) -> String {
        let mut rv = self.rv.lock().unwrap();
        *rv += 1;
        rv.to_string()
    }

    async fn handle(
        self: Arc<Self>,
        mut req: Request<Incoming>,
        cn: Arc<str>,
    ) -> Response<ExtBody> {
        let Some(seen) = self.record(&req, &cn) else {
            return status(401, "Unauthorized", "untrusted front proxy");
        };
        if seen.user.is_none() {
            return status(401, "Unauthorized", "no X-Remote-User");
        }
        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        let method = req.method().clone();
        let huge = self
            .huge_discovery
            .load(std::sync::atomic::Ordering::SeqCst)
            && seen.user.as_deref() != Some("system:kube-aggregator");
        let upgrade = req.headers().contains_key("upgrade");
        match (self.flavor, method.as_str(), path.as_str()) {
            // An upgrade request for the discovery document stalls (the
            // aggregator's own discovery fetches never upgrade).
            (Flavor::Wardle, "GET", WARDLE_GV) if upgrade => {
                tokio::time::sleep(Duration::from_secs(10)).await;
                json_resp(200, &wardle_discovery())
            }
            (Flavor::Wardle, "GET", WARDLE_GV) if huge => {
                json_bytes_resp(200, huge_wardle_discovery())
            }
            (Flavor::Wardle, "GET", WARDLE_GV) => json_resp(200, &wardle_discovery()),
            (Flavor::Keda, "GET", METRICS_GV) => json_resp(200, &metrics_discovery()),
            (Flavor::MetricsServer, "GET", p) => metrics_api::remote_metrics_server(p),
            (Flavor::Wardle, "GET", "/openapi/v2") => json_resp(200, &wardle_openapi_v2()),
            (Flavor::Wardle, "GET", "/openapi/v3") => json_resp(
                200,
                &json!({"paths": {"apis/wardle.example.com/v1alpha1": {
                    "serverRelativeURL": "/openapi/v3/apis/wardle.example.com/v1alpha1?hash=ABC"}}}),
            ),
            (Flavor::Wardle, "GET", "/openapi/v3/apis/wardle.example.com/v1alpha1") => {
                json_resp(200, &wardle_openapi_v3())
            }
            // KEDA-style server with a broken OpenAPI endpoint.
            (Flavor::Keda, "GET", "/openapi/v2") => Response::builder()
                .header("content-type", "application/json")
                .body(full("{\"swagger\": \"2.0\", \"paths\": {not json"))
                .unwrap(),
            (Flavor::Keda, "GET", p) if p.starts_with(METRICS_GV) => {
                let metric = p.rsplit('/').next().unwrap_or("");
                json_resp(
                    200,
                    &json!({"kind": "ExternalMetricValueList",
                        "apiVersion": "external.metrics.k8s.io/v1beta1", "metadata": {},
                        "items": [{"metricName": metric,
                            "metricLabels": {"selector": query},
                            "timestamp": "2026-12-05T00:00:00Z", "value": "42"}]}),
                )
            }
            (Flavor::Wardle, "GET", p) if p.strip_prefix(FLUNDERS) == Some("/partial") => {
                let (tx, rx) = mpsc::channel(1);
                tx.send(Bytes::from_static(b"{")).await.unwrap();
                let closed = Arc::clone(&self.partial_closed);
                tokio::spawn(async move {
                    if timeout(Duration::from_secs(6), tx.closed()).await.is_ok() {
                        closed.notify_one();
                    }
                });
                Response::builder()
                    .header("content-type", "application/json")
                    .body(ChanBody(rx).boxed())
                    .unwrap()
            }
            // Keep this late success separate from the five-second header
            // stall at /slow. That stall must outlast the 1.5 s header budget.
            (Flavor::Wardle, "GET", p) if p.strip_prefix(FLUNDERS) == Some("/late-read") => {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                json_resp(
                    200,
                    &json!({"apiVersion": "wardle.example.com/v1alpha1", "kind": "Flunder",
                            "metadata": {"name": "late-read", "namespace": "default"}}),
                )
            }
            (Flavor::Wardle, _, p) if p.starts_with(FLUNDERS) => {
                let rest = p.strip_prefix(FLUNDERS).unwrap_or("").trim_matches('/');
                let mut parts = rest.split('/').filter(|s| !s.is_empty());
                let name = parts.next().map(str::to_owned);
                let sub = parts.next().map(str::to_owned);
                if sub.as_deref() == Some("attach") {
                    return self.upgrade(&mut req);
                }
                let body = req.into_body().collect().await.unwrap().to_bytes();
                self.flunders(method.as_str(), name, sub, &query, &body)
                    .await
            }
            _ => status(
                404,
                "NotFound",
                "the server could not find the requested resource",
            ),
        }
    }

    /// `…/flunders/<name>/attach`: `101` + an echo of everything sent.
    fn upgrade(&self, req: &mut Request<Incoming>) -> Response<ExtBody> {
        let on = hyper::upgrade::on(&mut *req);
        tokio::spawn(async move {
            let Ok(up) = on.await else { return };
            let mut io = TokioIo::new(up);
            let mut buf = [0_u8; 64];
            while let Ok(n) = io.read(&mut buf).await {
                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Response::builder()
            .status(101)
            .header("connection", "Upgrade")
            .header("upgrade", "echo/1")
            .body(full(Bytes::new()))
            .unwrap()
    }

    async fn flunders(
        &self,
        method: &str,
        name: Option<String>,
        sub: Option<String>,
        query: &str,
        body: &[u8],
    ) -> Response<ExtBody> {
        match (method, name, sub) {
            ("GET", None, None) if query.contains("watch=true") => {
                let (tx, rx) = mpsc::channel(16);
                let mut events = self.events.subscribe();
                tokio::spawn(async move {
                    while let Ok(ev) = events.recv().await {
                        if tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                });
                Response::builder()
                    .header("content-type", "application/json")
                    .header("cache-control", "no-cache, private")
                    .body(ChanBody(rx).boxed())
                    .unwrap()
            }
            ("GET", None, None) => {
                let items: Vec<Value> = self.objects.lock().unwrap().values().cloned().collect();
                json_resp(
                    200,
                    &json!({"kind": "FlunderList", "apiVersion": "wardle.example.com/v1alpha1",
                            "metadata": {"resourceVersion": self.rv.lock().unwrap().to_string()},
                            "items": items}),
                )
            }
            ("POST", None, None) => {
                let mut obj: Value = serde_json::from_slice(body).unwrap();
                let name = obj["metadata"]["name"].as_str().unwrap_or("").to_owned();
                obj["metadata"]["namespace"] = json!("default");
                obj["metadata"]["resourceVersion"] = json!(self.next_rv());
                self.objects.lock().unwrap().insert(name, obj.clone());
                self.emit("ADDED", &obj);
                json_resp(201, &obj)
            }
            ("GET", Some(n), None) if n == "slow" => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                status(404, "NotFound", "too late")
            }
            ("GET", Some(n), None) if n == "redirect" => Response::builder()
                .status(302)
                .header("location", "https://evil.example.com/steal")
                .body(full(Bytes::new()))
                .unwrap(),
            ("GET", Some(n), None) => match self.objects.lock().unwrap().get(&n) {
                Some(o) => json_resp(200, o),
                None => status(404, "NotFound", &format!("flunders {n:?} not found")),
            },
            ("PUT", Some(n), Some(s)) if s == "status" => {
                let mut obj: Value = serde_json::from_slice(body).unwrap();
                obj["metadata"]["resourceVersion"] = json!(self.next_rv());
                self.objects.lock().unwrap().insert(n, obj.clone());
                self.emit("MODIFIED", &obj);
                let mut r = json_resp(200, &obj);
                let h = r.headers_mut();
                h.insert("warning", "299 - \"status updated\"".parse().unwrap());
                h.insert("etag", "\"flunder-v2\"".parse().unwrap());
                r
            }
            ("DELETE", Some(n), None) => match self.objects.lock().unwrap().remove(&n) {
                Some(o) => {
                    self.emit("DELETED", &o);
                    json_resp(200, &o)
                }
                None => status(404, "NotFound", "gone"),
            },
            _ => status(405, "MethodNotAllowed", "nope"),
        }
    }

    fn emit(&self, ty: &str, obj: &Value) {
        let mut line = serde_json::to_vec(&json!({"type": ty, "object": obj})).unwrap();
        line.push(b'\n');
        let _receivers = self.events.send(Bytes::from(line));
    }
}

/// Serves `flavor` on `listener` over TLS (`serving`), requiring a client
/// certificate chaining to the ConfigMap's `requestheader-client-ca-file`.
fn start_ext(
    listener: TcpListener,
    serving: &SignedCertificate,
    trust: FrontProxyTrust,
    flavor: Flavor,
) -> Ext {
    start_ext_with(listener, (cert_of(serving), key_of(serving)), trust, flavor)
}

/// [`start_ext`] presenting any certificate and key.
fn start_ext_with(
    listener: TcpListener,
    (cert, key): (CertificateDer<'static>, PrivateKeyDer<'static>),
    trust: FrontProxyTrust,
    flavor: Flavor,
) -> Ext {
    let mut roots = rustls::RootCertStore::empty();
    for c in &trust.ca {
        roots.add(c.clone()).unwrap();
    }
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let state = Arc::new(ExtState {
        flavor,
        huge_discovery: std::sync::atomic::AtomicBool::new(false),
        trust,
        seen: Mutex::new(Vec::new()),
        objects: Mutex::new(BTreeMap::new()),
        rv: Mutex::new(1),
        events: broadcast::channel(64).0,
        partial_closed: Arc::default(),
    });
    let st = Arc::clone(&state);
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let acceptor = acceptor.clone();
            let st = Arc::clone(&st);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let cn: Arc<str> = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|c| rk_authn::parse_certificate(c).ok())
                    .and_then(|p| p.subject_cn)
                    .unwrap_or_default()
                    .into();
                let svc = hyper::service::service_fn(move |req| {
                    let st = Arc::clone(&st);
                    let cn = Arc::clone(&cn);
                    async move { Ok::<_, Infallible>(st.handle(req, cn).await) }
                });
                let _done = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Ext { state, task }
}

// ---------------------------------------------------------------------------
// Rig: the aggregating apiserver
// ---------------------------------------------------------------------------

struct Rig {
    cluster: ClusterCa,
    ext_ca: ClusterCa,
    users: BTreeMap<&'static str, SignedCertificate>,
    pipeline: Arc<ApiPipeline<MvccCacher>>,
    api: ServerHandle,
    wardle: Option<TcpListener>,
    keda: Option<TcpListener>,
    metrics_server: Option<TcpListener>,
    authz_log: Arc<Mutex<Vec<String>>>,
}

/// Allow-all, except `mallory` on `wardle.example.com`; every decision is
/// logged.
struct TestAuthz(Arc<Mutex<Vec<String>>>);

impl rk_apiserver::Authorizer for TestAuthz {
    fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
        self.0.lock().unwrap().push(format!(
            "{}:{}:{}:{}:{}:{}:{}",
            a.identity.username,
            a.verb,
            a.api_group,
            a.resource,
            a.subresource,
            a.namespace,
            a.name
        ));
        if a.identity.username == "mallory" && a.api_group == WARDLE {
            rk_apiserver::Decision::Deny("no wardle for mallory".to_owned())
        } else {
            rk_apiserver::Decision::Allow
        }
    }
}

impl Rig {
    async fn start() -> Self {
        Self::start_with(|c| c).await
    }

    /// A rig whose aggregation configuration is adjusted by `tune`.
    async fn start_with(tune: impl FnOnce(AggregationConfig) -> AggregationConfig) -> Self {
        Self::start_full(tune, |p| p).await
    }

    /// A rig whose aggregation configuration and pipeline are adjusted.
    async fn start_full(
        tune: impl FnOnce(AggregationConfig) -> AggregationConfig,
        pipe: impl FnOnce(ApiPipeline<MvccCacher>) -> ApiPipeline<MvccCacher>,
    ) -> Self {
        let cluster = new_ca("cluster-ca");
        let ext_ca = new_ca("extension-ca");
        let wardle = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wardle_port = wardle.local_addr().unwrap().port();
        let keda = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let keda_port = keda.local_addr().unwrap().port();
        let metrics_server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let metrics_port = metrics_server.local_addr().unwrap().port();
        let target = |port| Target {
            host: "127.0.0.1".to_owned(),
            port,
        };
        let resolver = StaticResolver::new()
            .with("wardle", "api", target(wardle_port))
            .with("keda", "keda-metrics-apiserver", target(keda_port))
            .with("kube-system", "metrics-server", target(metrics_port));
        let cfg = tune(
            AggregationConfig::generate(cluster.cert_pem())
                .unwrap()
                .with_resolver(resolver)
                .with_discovery_timeout(Duration::from_secs(3))
                // The tests drive reconciles explicitly.
                .with_resync_interval(Duration::from_secs(3600)),
        );
        let authz_log = Arc::new(Mutex::new(Vec::new()));
        let pipeline = Arc::new(pipe(
            ApiPipeline::new(MvccCacher::new())
                .with_authorizer(TestAuthz(Arc::clone(&authz_log)))
                .with_aggregation(cfg),
        ));
        let bundle = rk_authn::CaBundle::from_single_der(cluster.cert_der()).unwrap();
        let authn = ChainAuthenticator::new(
            rk_authn::AuthenticatorChain::new()
                .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle))),
            pipeline.clone(),
        );
        let serving = server_cert(&cluster, &["localhost"]);
        let api = ApiServer::new(Arc::clone(&pipeline))
            .with_authenticator(authn)
            .with_tls(TlsConfig {
                cert_chain: vec![cert_of(&serving)],
                key: key_of(&serving),
                client_ca: vec![CertificateDer::from(cluster.cert_der().to_vec())],
            })
            .unwrap()
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let mut users = BTreeMap::new();
        users.insert("admin", client_cert(&cluster, "admin", &["system:masters"]));
        users.insert("alice", client_cert(&cluster, "alice", &["dev"]));
        users.insert("mallory", client_cert(&cluster, "mallory", &[]));
        let rig = Self {
            cluster,
            ext_ca,
            users,
            pipeline,
            api,
            wardle: Some(wardle),
            keda: Some(keda),
            metrics_server: Some(metrics_server),
            authz_log,
        };
        rig.reconcile().await;
        rig
    }

    async fn reconcile(&self) {
        timeout(T, self.pipeline.reconcile_aggregation())
            .await
            .unwrap()
            .unwrap();
    }

    fn tls(&self, user: &str, h2: bool) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.cluster.cert_der().to_vec()))
            .unwrap();
        let c = &self.users[user];
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert_of(c)], key_of(c))
            .unwrap();
        cfg.alpn_protocols = if h2 {
            vec![b"h2".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        TlsConnector::from(Arc::new(cfg))
    }

    /// One request (HTTP/2 when `h2`); the response body is left streaming.
    async fn send(
        &self,
        user: &str,
        h2: bool,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Response<Incoming> {
        let tcp = TcpStream::connect(self.api.local_addr()).await.unwrap();
        let tls = self
            .tls(user, h2)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let mut b = Request::builder().method(method);
        if h2 {
            b = b.uri(format!("https://localhost{path}"));
        } else {
            b = b.uri(path).header("host", "localhost");
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        if !body.is_empty() {
            b = b.header("content-type", "application/json");
        }
        let req = b.body(Full::new(Bytes::copy_from_slice(body))).unwrap();
        if h2 {
            let (mut s, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(conn);
            timeout(T, s.send_request(req)).await.unwrap().unwrap()
        } else {
            let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _done = conn.with_upgrades().await;
            });
            timeout(T, s.send_request(req)).await.unwrap().unwrap()
        }
    }

    async fn call_h(
        &self,
        user: &str,
        h2: bool,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap, Bytes) {
        let r = self.send(user, h2, method, path, headers, body).await;
        let (parts, b) = r.into_parts();
        let b = timeout(T, b.collect()).await.unwrap().unwrap().to_bytes();
        (parts.status, parts.headers, b)
    }

    async fn call(
        &self,
        user: &str,
        method: &str,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let raw = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(body).unwrap()
        };
        let (code, _, b) = self.call_h(user, false, method, path, &[], &raw).await;
        let v = serde_json::from_slice(&b).unwrap_or_else(|_| json!(String::from_utf8_lossy(&b)));
        (code, v)
    }

    async fn admin(&self, method: &str, path: &str, body: &Value) -> Value {
        let (code, v) = self.call("admin", method, path, body).await;
        assert!(code.is_success(), "{method} {path}: {code} {v}");
        v
    }

    /// The published front-proxy trust, as an extension server reads it.
    async fn front_proxy_trust(&self) -> FrontProxyTrust {
        let cm = self
            .admin(
                "GET",
                "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication",
                &Value::Null,
            )
            .await;
        let d = &cm["data"];
        FrontProxyTrust {
            ca: pem_certs(d["requestheader-client-ca-file"].as_str().unwrap()),
            allowed_names: json_list(d["requestheader-allowed-names"].as_str().unwrap()),
            user_headers: json_list(d["requestheader-username-headers"].as_str().unwrap()),
            group_headers: json_list(d["requestheader-group-headers"].as_str().unwrap()),
            extra_prefixes: json_list(d["requestheader-extra-headers-prefix"].as_str().unwrap()),
        }
    }

    async fn start_wardle(&mut self) -> Ext {
        let serving = server_cert(&self.ext_ca, &["api.wardle.svc"]);
        let trust = self.front_proxy_trust().await;
        start_ext(self.wardle.take().unwrap(), &serving, trust, Flavor::Wardle)
    }

    /// Wardle serving `cert` / `key` (any certificate).
    async fn start_wardle_serving(
        &mut self,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Ext {
        let trust = self.front_proxy_trust().await;
        start_ext_with(
            self.wardle.take().unwrap(),
            (cert, key),
            trust,
            Flavor::Wardle,
        )
    }

    async fn start_keda(&mut self) -> Ext {
        let serving = server_cert(&self.ext_ca, &["keda-metrics-apiserver.keda.svc"]);
        let trust = self.front_proxy_trust().await;
        start_ext(self.keda.take().unwrap(), &serving, trust, Flavor::Keda)
    }

    async fn start_metrics_server(&mut self) -> Ext {
        let serving = server_cert(&self.ext_ca, &["metrics-server.kube-system.svc"]);
        let trust = self.front_proxy_trust().await;
        start_ext(
            self.metrics_server.take().unwrap(),
            &serving,
            trust,
            Flavor::MetricsServer,
        )
    }

    fn ext_ca_bundle(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.ext_ca.cert_pem())
    }

    async fn service(&self, ns: &str, name: &str) {
        let (code, _) = self
            .call(
                "admin",
                "POST",
                "/api/v1/namespaces",
                &json!({"metadata": {"name": ns}}),
            )
            .await;
        assert!(code.is_success() || code == StatusCode::CONFLICT, "{code}");
        self.admin(
            "POST",
            &format!("/api/v1/namespaces/{ns}/services"),
            &json!({"metadata": {"name": name, "namespace": ns},
                    "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 6443}]}}),
        )
        .await;
    }

    async fn api_service(&self, body: Value) -> Value {
        self.admin("POST", APISERVICES, &body).await
    }

    async fn get_api_service(&self, name: &str) -> Value {
        self.admin("GET", &format!("{APISERVICES}/{name}"), &Value::Null)
            .await
    }

    async fn available(&self, name: &str) -> (String, String, String) {
        let a = self.get_api_service(name).await;
        let c = a["status"]["conditions"]
            .as_array()
            .and_then(|cs| cs.iter().find(|c| c["type"] == "Available"))
            .cloned()
            .unwrap_or_else(|| panic!("no Available condition on {name}: {a}"));
        (
            c["status"].as_str().unwrap().to_owned(),
            c["reason"].as_str().unwrap().to_owned(),
            c["message"].as_str().unwrap().to_owned(),
        )
    }

    async fn aggregated_discovery(&self) -> Value {
        let (code, _, b) = self
            .call_h(
                "admin",
                false,
                "GET",
                "/apis",
                &[(
                    "accept",
                    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
                )],
                &[],
            )
            .await;
        assert_eq!(code, StatusCode::OK);
        serde_json::from_slice(&b).unwrap()
    }
}

fn wardle_api_service(ca_bundle: Option<&str>, insecure: bool) -> Value {
    let mut spec = json!({
        "group": WARDLE, "version": "v1alpha1",
        "groupPriorityMinimum": 1000, "versionPriority": 15,
        "service": {"namespace": "wardle", "name": "api"}
    });
    if let Some(ca) = ca_bundle {
        spec["caBundle"] = json!(ca);
    }
    if insecure {
        spec["insecureSkipTLSVerify"] = json!(true);
    }
    json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
           "metadata": {"name": "v1alpha1.wardle.example.com"}, "spec": spec})
}

fn group_names(groups: &Value) -> Vec<String> {
    groups
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            g["name"]
                .as_str()
                .or_else(|| g["metadata"]["name"].as_str())
                .unwrap()
                .to_owned()
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_apiservices_and_the_extension_authentication_configmap() {
    let rig = Rig::start().await;
    // Every local group-version is registered `Local`, `onstart`.
    for name in [
        "v1.",
        "v1.apps",
        "v1.apiregistration.k8s.io",
        "v1.coordination.k8s.io",
    ] {
        let a = rig.get_api_service(name).await;
        assert_eq!(
            a["metadata"]["labels"]["kube-aggregator.kubernetes.io/automanaged"], "onstart",
            "{a}"
        );
        assert!(a["spec"].get("service").is_none_or(Value::is_null), "{a}");
        assert_eq!(
            rig.available(name).await,
            (
                "True".to_owned(),
                "Local".to_owned(),
                "Local APIServices are always available".to_owned()
            )
        );
    }
    assert_eq!(
        rig.get_api_service("v1.apps").await["spec"]["groupPriorityMinimum"],
        17800
    );
    // `kubectl get apiservices` table columns.
    let (code, _, b) = rig
        .call_h(
            "admin",
            false,
            "GET",
            APISERVICES,
            &[("accept", "application/json;as=Table;v=v1;g=meta.k8s.io")],
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let t: Value = serde_json::from_slice(&b).unwrap();
    let cols: Vec<&str> = t["columnDefinitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(cols, ["Name", "Service", "Available", "Age"]);
    let row = t["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["cells"][0] == "v1.apps")
        .unwrap();
    assert_eq!(row["cells"][1], "Local");
    assert_eq!(row["cells"][2], "True");
    // `apiregistration.k8s.io` leads `/apis` (priority 18000).
    let (_, groups) = rig.call("admin", "GET", "/apis", &Value::Null).await;
    assert_eq!(group_names(&groups["groups"])[0], "apiregistration.k8s.io");

    // The ConfigMap extension servers read.
    let cm = rig
        .admin(
            "GET",
            "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication",
            &Value::Null,
        )
        .await;
    let d = &cm["data"];
    assert_eq!(d["client-ca-file"], rig.cluster.cert_pem());
    assert_eq!(d["requestheader-allowed-names"], "[\"front-proxy-client\"]");
    assert_eq!(d["requestheader-username-headers"], "[\"X-Remote-User\"]");
    assert_eq!(d["requestheader-group-headers"], "[\"X-Remote-Group\"]");
    assert_eq!(
        d["requestheader-extra-headers-prefix"],
        "[\"X-Remote-Extra-\"]"
    );
    assert_eq!(d["requestheader-uid-headers"], "[\"X-Remote-Uid\"]");
    // The published front-proxy CA verifies the aggregator's client
    // certificate, whose CN is an allowed name.
    let cfg = rig.pipeline.aggregation_config().unwrap();
    let ca = pem_certs(d["requestheader-client-ca-file"].as_str().unwrap());
    let bundle = rk_authn::CaBundle::from_single_der(ca[0].as_ref()).unwrap();
    let parsed = rk_authn::parse_certificate(cfg.proxy_client_cert_chain[0].as_ref()).unwrap();
    assert_eq!(parsed.subject_cn.as_deref(), Some("front-proxy-client"));
    let x509 = rk_authn::X509Authenticator::new(bundle);
    let who = x509
        .authenticate_der(cfg.proxy_client_cert_chain[0].as_ref(), &[], &SystemClock)
        .unwrap();
    assert_eq!(who.username, "front-proxy-client");
    // Idempotent: a second reconcile writes nothing.
    let rv = cm["metadata"]["resourceVersion"].clone();
    rig.reconcile().await;
    let again = rig
        .admin(
            "GET",
            "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication",
            &Value::Null,
        )
        .await;
    assert_eq!(again["metadata"]["resourceVersion"], rv);

    // Validation.
    let (code, v) = rig
        .call(
            "admin",
            "POST",
            APISERVICES,
            &json!({"metadata": {"name": "wrong"},
                    "spec": {"group": "x.io", "version": "v1", "groupPriorityMinimum": 1, "versionPriority": 1}}),
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
}

/// R9-01 (aggregated leg): an ordinary aggregated read spends the request
/// deadline started at receipt (`filters/request_deadline.go:64-99`
/// wraps the aggregator too): a remote answering after it gets the client
/// `504` at the deadline, not its late `200`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregated_read_answers_504_at_its_request_deadline() {
    let mut rig = Rig::start().await;
    let ext = rig.start_wardle().await;
    let ca = rig.ext_ca_bundle();
    rig.api_service(wardle_api_service(Some(&ca), false)).await;
    rig.service("wardle", "api").await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");
    let slow = format!("{FLUNDERS}/late-read");
    let started = std::time::Instant::now();
    let (code, v) = rig
        .call("alice", "GET", &format!("{slow}?timeout=1s"), &Value::Null)
        .await;
    let took = started.elapsed();
    assert_eq!(code, StatusCode::GATEWAY_TIMEOUT, "{v}");
    assert_eq!(v["reason"], "Timeout", "{v}");
    assert_eq!(
        v["message"], "Timeout: request did not complete within the allotted timeout",
        "{v}"
    );
    assert!(
        took < Duration::from_millis(1400),
        "answered at the deadline: {took:?}"
    );
    assert!(!ext.seen_path(&slow).is_empty(), "the read was forwarded");
    // With a normal request budget the same handler really does return 200.
    let (code, value) = rig.call("alice", "GET", &slow, &Value::Null).await;
    assert_eq!(code, StatusCode::OK, "{value}");
    assert_eq!(value["metadata"]["name"], "late-read");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sample_apiserver_through_the_aggregator() {
    let mut rig = Rig::start().await;
    let ext = rig.start_wardle().await;
    let ca = rig.ext_ca_bundle();

    // No Service yet: `ServiceNotFound`, requests are `503`.
    rig.api_service(wardle_api_service(Some(&ca), false)).await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
    assert_eq!(
        (st.as_str(), reason.as_str()),
        ("False", "ServiceNotFound"),
        "{msg}"
    );
    let (code, v) = rig.call("alice", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["reason"], "ServiceUnavailable");
    // ...while built-in discovery is served, the group listed but stale.
    let (code, groups) = rig.call("admin", "GET", "/apis", &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    assert!(group_names(&groups["groups"]).contains(&WARDLE.to_owned()));
    let agg = rig.aggregated_discovery().await;
    let w = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == WARDLE)
        .unwrap();
    assert_eq!(w["versions"][0]["freshness"], "Stale");

    // The Service appears: the discovery check passes over verified mTLS.
    rig.service("wardle", "api").await;
    rig.reconcile().await;
    assert_eq!(
        rig.available("v1alpha1.wardle.example.com").await,
        (
            "True".to_owned(),
            "Passed".to_owned(),
            "all checks passed".to_owned()
        )
    );
    let checks = ext.seen_path(WARDLE_GV);
    let c = checks.last().unwrap();
    assert_eq!(c.client_cn, "front-proxy-client");
    assert_eq!(c.user.as_deref(), Some("system:kube-aggregator"));
    assert_eq!(c.groups, ["system:masters"]);

    // CRUD over HTTP/2 to the aggregator (and HTTP/2 to the extension),
    // with spoofed identity headers that must never reach it.
    let spoof = [
        ("x-remote-user", "root"),
        ("x-remote-group", "system:masters"),
        ("x-remote-extra-scopes", "everything"),
        ("X-Remote-Uid", "0"),
    ];
    let flunder = json!({"apiVersion": "wardle.example.com/v1alpha1", "kind": "Flunder",
                         "metadata": {"name": "f1"}, "spec": {"reference": "x"}});
    let (code, _, b) = rig
        .call_h(
            "alice",
            true,
            "POST",
            FLUNDERS,
            &spoof,
            &serde_json::to_vec(&flunder).unwrap(),
        )
        .await;
    assert_eq!(code, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let created = ext.seen().into_iter().find(|s| s.method == "POST").unwrap();
    assert_eq!(created.user.as_deref(), Some("alice"));
    assert_eq!(created.groups, ["dev", "system:authenticated"]);
    // Only the server-stamped x509 authenticated extras (key escaped);
    // the spoofed `X-Remote-Extra-Scopes` is gone.
    assert_eq!(created.extra.len(), 3, "{:?}", created.extra);
    assert_eq!(
        created.extra[0].0,
        "authentication.kubernetes.io%2fcredential-id"
    );
    assert!(created.extra[0].1.starts_with("X509SHA256="));
    assert_eq!(
        created.extra[1].0,
        "authentication.rustkube.io%2fclient-cert-pubkey-sha256"
    );
    assert_eq!(
        created.extra[2].0,
        "authentication.rustkube.io%2fclient-cert-sha256"
    );
    assert!(!created.authorization && !created.impersonate);
    assert_eq!(created.version, http::Version::HTTP_2);
    assert_eq!(created.client_cn, "front-proxy-client");

    // Impersonation: the impersonated identity (with escaped extras) is
    // stamped; the `Impersonate-*` headers themselves are consumed.
    let (code, _, b) = rig
        .call_h(
            "admin",
            false,
            "GET",
            &format!("{FLUNDERS}/f1"),
            &[
                ("impersonate-user", "bob"),
                ("impersonate-group", "ops"),
                ("impersonate-extra-example.org%2fscopes", "read write"),
                ("authorization", "Bearer should-not-leak"),
            ],
            &[],
        )
        .await;
    // The bearer token is not a valid credential for the x509-only chain,
    // but the client certificate already authenticated the caller.
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let got: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(got["metadata"]["name"], "f1");
    let imp = ext
        .seen_path(&format!("{FLUNDERS}/f1"))
        .into_iter()
        .last()
        .unwrap();
    assert_eq!(imp.user.as_deref(), Some("bob"));
    assert!(imp.groups.contains(&"ops".to_owned()), "{:?}", imp.groups);
    assert_eq!(
        imp.extra,
        [("example.org%2fscopes".to_owned(), "read write".to_owned())]
    );
    assert!(!imp.authorization && !imp.impersonate);

    // Authorization happens before proxying.
    let before = ext.seen().len();
    let (code, v) = rig.call("mallory", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(ext.seen().len(), before);
    assert!(
        rig.authz_log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l == "mallory:list:wardle.example.com:flunders::default:")
    );

    // WATCH streams through unbuffered: an event created after the watch
    // started arrives while the response is still open.
    let watch = rig
        .send(
            "alice",
            false,
            "GET",
            &format!("{FLUNDERS}?watch=true"),
            &[],
            &[],
        )
        .await;
    assert_eq!(watch.status(), StatusCode::OK);
    assert_eq!(watch.headers()["content-type"], "application/json");
    assert!(
        watch
            .headers()
            .get("transfer-encoding")
            .is_none_or(|v| v == "chunked")
    );
    let mut body = watch.into_body();
    // Give the extension's watch subscription a moment to register.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let f2 = json!({"metadata": {"name": "f2"}, "spec": {}});
    let (code, _) = rig.call("alice", "POST", FLUNDERS, &f2).await;
    assert_eq!(code, StatusCode::CREATED);
    let frame = timeout(T, body.frame()).await.unwrap().unwrap().unwrap();
    let ev: Value = serde_json::from_slice(frame.data_ref().unwrap()).unwrap();
    assert_eq!(ev["type"], "ADDED");
    assert_eq!(ev["object"]["metadata"]["name"], "f2");
    drop(body);

    // LIST, a subresource PUT with forwarded `Warning` / `ETag` /
    // `Cache-Control` headers, DELETE.
    let (code, list) = rig.call("alice", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(list["kind"], "FlunderList");
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    let mut f1 = got.clone();
    f1["status"] = json!({"phase": "Ready"});
    let (code, h, _) = rig
        .call_h(
            "alice",
            true,
            "PUT",
            &format!("{FLUNDERS}/f1/status"),
            &[],
            &serde_json::to_vec(&f1).unwrap(),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(h["warning"], "299 - \"status updated\"");
    assert_eq!(h["etag"], "\"flunder-v2\"");
    assert_eq!(h["cache-control"], "no-cache, private");
    assert_eq!(h["content-type"], "application/json");
    let (code, _) = rig
        .call("alice", "DELETE", &format!("{FLUNDERS}/f2"), &Value::Null)
        .await;
    assert_eq!(code, StatusCode::OK);
    let (code, v) = rig
        .call("alice", "GET", &format!("{FLUNDERS}/f2"), &Value::Null)
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["reason"], "NotFound");

    // An HTTP/1.1 upgrade is spliced end to end.
    let resp = rig
        .send(
            "alice",
            false,
            "GET",
            &format!("{FLUNDERS}/f1/attach"),
            &[("connection", "Upgrade"), ("upgrade", "echo/1")],
            &[],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut up = TokioIo::new(timeout(T, hyper::upgrade::on(resp)).await.unwrap().unwrap());
    up.write_all(b"ping").await.unwrap();
    let mut buf = [0_u8; 4];
    timeout(T, up.read_exact(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf, b"ping");

    // Merged legacy discovery: `/apis/<group>` locally, `/apis/<g>/<v>`
    // proxied to the extension.
    let (_, g) = rig
        .call("alice", "GET", &format!("/apis/{WARDLE}"), &Value::Null)
        .await;
    assert_eq!(g["kind"], "APIGroup");
    assert_eq!(
        g["preferredVersion"]["groupVersion"],
        "wardle.example.com/v1alpha1"
    );
    let (_, rl) = rig.call("alice", "GET", WARDLE_GV, &Value::Null).await;
    assert_eq!(rl, wardle_discovery());
    // Aggregated discovery v2 carries the extension's resources, current.
    let agg = rig.aggregated_discovery().await;
    let items = agg["items"].as_array().unwrap();
    let w = items
        .iter()
        .find(|g| g["metadata"]["name"] == WARDLE)
        .unwrap();
    assert_eq!(w["versions"][0]["freshness"], "Current");
    let res = &w["versions"][0]["resources"][0];
    assert_eq!(res["resource"], "flunders");
    assert_eq!(res["scope"], "Namespaced");
    assert_eq!(res["shortNames"], json!(["fl"]));
    assert_eq!(res["subresources"][0]["subresource"], "status");
    // Priority order: 1000 sorts after every built-in group.
    let names = group_names(&agg["items"]);
    assert_eq!(names.last().unwrap(), WARDLE);

    // Merged OpenAPI v2: the extension's paths and definitions are in, the
    // hostile overrides of built-in paths / definitions are not.
    let (_, v2) = rig.call("alice", "GET", "/openapi/v2", &Value::Null).await;
    assert!(
        v2["paths"]["/apis/wardle.example.com/v1alpha1/namespaces/{namespace}/flunders"]["get"]
            .is_object()
    );
    assert!(v2["definitions"]["com.example.wardle.v1alpha1.Flunder"].is_object());
    assert_ne!(
        v2["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["operationId"],
        "hijacked"
    );
    assert_ne!(
        v2["definitions"]["io.k8s.api.core.v1.Pod"]["description"],
        "pwned"
    );
    assert!(v2["paths"]["/apis/apps/v1/deployments"].is_object());
    // The merged document still encodes as gnostic protobuf.
    let (code, h, pb) = rig
        .call_h(
            "alice",
            false,
            "GET",
            "/openapi/v2",
            &[(
                "accept",
                "application/com.github.proto-openapi.spec.v2@v1.0+protobuf",
            )],
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(h["content-type"].to_str().unwrap().contains("protobuf"));
    assert!(!pb.is_empty());
    // OpenAPI v3: indexed and served.
    let (_, idx) = rig.call("alice", "GET", "/openapi/v3", &Value::Null).await;
    let url = idx["paths"]["apis/wardle.example.com/v1alpha1"]["serverRelativeURL"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(idx["paths"]["apis/apps/v1"].is_object());
    let (code, v3) = rig.call("alice", "GET", &url, &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(v3, wardle_openapi_v3());

    // The extension stops: `FailedDiscoveryCheck`, `503`, `Stale`, while
    // built-in discovery and OpenAPI keep the last good documents.
    ext.stop();
    rig.reconcile().await;
    let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
    assert_eq!(
        (st.as_str(), reason.as_str()),
        ("False", "FailedDiscoveryCheck")
    );
    assert!(
        msg.starts_with("failing or missing response from https://127.0.0.1:"),
        "{msg}"
    );
    let (code, _) = rig.call("alice", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    let agg = rig.aggregated_discovery().await;
    let w = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == WARDLE)
        .unwrap();
    assert_eq!(w["versions"][0]["freshness"], "Stale");
    assert_eq!(w["versions"][0]["resources"][0]["resource"], "flunders");
    let (code, v2) = rig.call("alice", "GET", "/openapi/v2", &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    assert!(v2["definitions"]["com.example.wardle.v1alpha1.Flunder"].is_object());
    let (code, _) = rig
        .call("alice", "GET", "/api/v1/namespaces", &Value::Null)
        .await;
    assert_eq!(code, StatusCode::OK);

    // Deleting the APIService withdraws the group everywhere.
    rig.admin(
        "DELETE",
        &format!("{APISERVICES}/v1alpha1.wardle.example.com"),
        &Value::Null,
    )
    .await;
    let (_, groups) = rig.call("admin", "GET", "/apis", &Value::Null).await;
    assert!(!group_names(&groups["groups"]).contains(&WARDLE.to_owned()));
    let (code, _) = rig.call("alice", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (_, idx) = rig.call("alice", "GET", "/openapi/v3", &Value::Null).await;
    assert!(
        idx["paths"]
            .get("apis/wardle.example.com/v1alpha1")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keda_external_metrics_apiservice() {
    let mut rig = Rig::start().await;
    let ext = rig.start_keda().await;
    rig.service("keda", "keda-metrics-apiserver").await;
    rig.api_service(json!({
        "apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
        "metadata": {"name": "v1beta1.external.metrics.k8s.io"},
        "spec": {"group": "external.metrics.k8s.io", "version": "v1beta1",
                 "groupPriorityMinimum": 100, "versionPriority": 100,
                 "caBundle": rig.ext_ca_bundle(),
                 "service": {"namespace": "keda", "name": "keda-metrics-apiserver", "port": 443}}
    }))
    .await;
    rig.reconcile().await;
    assert_eq!(
        rig.available("v1beta1.external.metrics.k8s.io").await.0,
        "True"
    );
    // The HPA controller's external metric request.
    let (code, v) = rig
        .call(
            "alice",
            "GET",
            &format!(
                "{METRICS_GV}/namespaces/default/s0-rabbitmq-queueLength?labelSelector=scaledobject.keda.sh%2Fname%3Dworker"
            ),
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert_eq!(v["kind"], "ExternalMetricValueList");
    assert_eq!(v["items"][0]["metricName"], "s0-rabbitmq-queueLength");
    assert_eq!(v["items"][0]["value"], "42");
    assert_eq!(
        v["items"][0]["metricLabels"]["selector"],
        "labelSelector=scaledobject.keda.sh%2Fname%3Dworker"
    );
    let seen = ext
        .seen()
        .into_iter()
        .rfind(|s| s.path.ends_with("s0-rabbitmq-queueLength"))
        .unwrap();
    assert_eq!(seen.user.as_deref(), Some("alice"));
    // Discovery lists the group (priority 100: last); the malformed OpenAPI
    // contributes nothing and breaks nothing.
    let (_, rl) = rig.call("alice", "GET", METRICS_GV, &Value::Null).await;
    assert_eq!(rl["resources"][0]["name"], "externalmetrics");
    let agg = rig.aggregated_discovery().await;
    assert_eq!(
        group_names(&agg["items"]).last().unwrap(),
        "external.metrics.k8s.io"
    );
    let (code, v2) = rig.call("alice", "GET", "/openapi/v2", &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    assert!(v2["paths"]["/api/v1/namespaces"].is_object());
    let (_, idx) = rig.call("alice", "GET", "/openapi/v3", &Value::Null).await;
    assert!(
        idx["paths"]
            .get("apis/external.metrics.k8s.io/v1beta1")
            .is_none()
    );
    assert!(idx["paths"]["api/v1"].is_object());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_tls_is_verified_against_the_ca_bundle() {
    let mut rig = Rig::start().await;
    let ext = rig.start_wardle().await;
    rig.service("wardle", "api").await;
    // A caBundle that did not sign the extension's certificate.
    let other = new_ca("someone-else");
    let wrong = base64::engine::general_purpose::STANDARD.encode(other.cert_pem());
    rig.api_service(wardle_api_service(Some(&wrong), false))
        .await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
    assert_eq!(
        (st.as_str(), reason.as_str()),
        ("False", "FailedDiscoveryCheck")
    );
    assert!(msg.contains("tls"), "{msg}");
    assert!(
        ext.seen().is_empty(),
        "no request may reach an unverified server"
    );
    let (code, _) = rig.call("alice", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    // No caBundle at all: still verified (and failing), never trusted.
    let mut a = rig.get_api_service("v1alpha1.wardle.example.com").await;
    a["spec"]["caBundle"] = Value::Null;
    rig.admin(
        "PUT",
        &format!("{APISERVICES}/v1alpha1.wardle.example.com"),
        &a,
    )
    .await;
    rig.reconcile().await;
    assert_eq!(
        rig.available("v1alpha1.wardle.example.com").await.1,
        "FailedDiscoveryCheck"
    );
    assert!(ext.seen().is_empty());
    // `insecureSkipTLSVerify: true`, explicitly: accepted.
    let mut a = rig.get_api_service("v1alpha1.wardle.example.com").await;
    a["spec"]["insecureSkipTLSVerify"] = json!(true);
    rig.admin(
        "PUT",
        &format!("{APISERVICES}/v1alpha1.wardle.example.com"),
        &a,
    )
    .await;
    rig.reconcile().await;
    assert_eq!(
        rig.available("v1alpha1.wardle.example.com").await.1,
        "Passed"
    );
    let (code, _) = rig.call("alice", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    // The front-proxy client certificate is still presented.
    assert!(
        ext.seen()
            .iter()
            .all(|s| s.client_cn == "front-proxy-client")
    );
}

/// [WEBHOOK-CA-LEAF]: an extension serving a self-signed `cA: TRUE`
/// certificate (`openssl req -x509`'s default) with that certificate as
/// the `APIService`'s `caBundle` is verified, as Go's `crypto/x509` does
/// (a leaf in the roots pool is its own chain): available and proxied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_extension_serving_its_own_self_signed_ca_is_trusted() {
    use crate::test_cert::{Spec, self_signed};
    let mut rig = Rig::start().await;
    let served = self_signed(&Spec {
        dns: vec!["api.wardle.svc".to_owned()],
        ips: Vec::new(),
        ..Spec::ca_leaf("wardle")
    });
    let ext = rig.start_wardle_serving(served.cert(), served.key()).await;
    rig.service("wardle", "api").await;
    let bundle = base64::engine::general_purpose::STANDARD.encode(&served.pem);
    rig.api_service(wardle_api_service(Some(&bundle), false))
        .await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");
    let (code, body) = rig.call("alice", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(!ext.seen().is_empty(), "the extension was called");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_apiservice_takes_over_a_builtin_group_version() {
    let mut rig = Rig::start().await;
    let ext = rig.start_wardle().await;
    rig.service("wardle", "api").await;
    rig.admin(
        "POST",
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        &json!({"metadata": {"name": "local-pc"}, "value": 7}),
    )
    .await;
    // The user takes ownership of the built-in `v1.scheduling.k8s.io`
    // (dropping the automanaged label) and points it at the extension.
    let name = "v1.scheduling.k8s.io";
    let mut a = rig.get_api_service(name).await;
    a["metadata"]["labels"] = json!({});
    a["spec"]["service"] = json!({"namespace": "wardle", "name": "api", "port": 443});
    a["spec"]["caBundle"] = json!(rig.ext_ca_bundle());
    rig.admin("PUT", &format!("{APISERVICES}/{name}"), &a).await;
    rig.reconcile().await;
    // The extension answers 404 for its discovery of a group it does not
    // serve: the check fails, and requests are `503` — never served locally.
    let (st, reason, _) = rig.available(name).await;
    assert_eq!(
        (st.as_str(), reason.as_str()),
        ("False", "FailedDiscoveryCheck")
    );
    let (code, _) = rig
        .call(
            "admin",
            "GET",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        ext.seen_path("/apis/scheduling.k8s.io/v1")
            .iter()
            .any(|s| s.user.as_deref() == Some("system:kube-aggregator"))
    );
    // Discovery reflects the remote group-version (stale, no resources).
    let agg = rig.aggregated_discovery().await;
    let s = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == "scheduling.k8s.io")
        .unwrap();
    assert_eq!(s["versions"][0]["freshness"], "Stale");
    // Handing it back (`service: null`) restores local serving.
    let mut a = rig.get_api_service(name).await;
    a["spec"]["service"] = Value::Null;
    a["spec"]["caBundle"] = Value::Null;
    rig.admin("PUT", &format!("{APISERVICES}/{name}"), &a).await;
    rig.reconcile().await;
    assert_eq!(rig.available(name).await.1, "Local");
    let (code, v) = rig
        .call(
            "admin",
            "GET",
            "/apis/scheduling.k8s.io/v1/priorityclasses/local-pc",
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{v}");
    let agg = rig.aggregated_discovery().await;
    let s = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == "scheduling.k8s.io")
        .unwrap();
    assert_eq!(s["versions"][0]["freshness"], "Current");
    assert_eq!(
        s["versions"][0]["resources"][0]["resource"],
        "priorityclasses"
    );
    // The user-owned object (no automanaged label) is left alone by the
    // registration controller.
    let a = rig.get_api_service(name).await;
    assert!(
        a["metadata"]["labels"]
            .get("kube-aggregator.kubernetes.io/automanaged")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aggregation_is_opt_in() {
    let api = ApiPipeline::new(MvccCacher::new());
    assert!(!api.aggregation_enabled());
    let snap = api.catalog().snapshot();
    assert!(snap.group("apiregistration.k8s.io").is_none());
    assert!(snap.remote().is_empty());
    // A no-op without the layer.
    api.reconcile_aggregation().await.unwrap();
    api.publish_extension_apiserver_authentication()
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// R2 regressions (Astra 6.2 R1 review)
// ---------------------------------------------------------------------------

/// A wardle extension, its Service and a verified `APIService`, `Available`.
async fn available_wardle(rig: &mut Rig) -> Ext {
    let ext = rig.start_wardle().await;
    rig.service("wardle", "api").await;
    let ca = rig.ext_ca_bundle();
    rig.api_service(wardle_api_service(Some(&ca), false)).await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");
    ext
}

/// Points the built-in `name` (user-owned: label dropped) at `service`.
async fn take_over(rig: &Rig, name: &str, service: Value, ca: Option<String>) {
    let mut a = rig.get_api_service(name).await;
    a["metadata"]["labels"] = json!({});
    a["spec"]["service"] = service;
    match ca {
        Some(ca) => a["spec"]["caBundle"] = json!(ca),
        None => a["spec"]["insecureSkipTLSVerify"] = json!(true),
    }
    rig.admin("PUT", &format!("{APISERVICES}/{name}"), &a).await;
    rig.reconcile().await;
}

/// P1-2: route matching decodes the path exactly like the local router —
/// percent-encoded group / version segments still hit the takeover and can
/// never reach the built-in storage behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn percent_encoded_paths_cannot_bypass_a_takeover() {
    let mut rig = Rig::start().await;
    let _ext = rig.start_wardle().await;
    rig.service("wardle", "api").await;
    rig.admin(
        "POST",
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        &json!({"metadata": {"name": "local-pc"}, "value": 7}),
    )
    .await;
    let ca = rig.ext_ca_bundle();
    take_over(
        &rig,
        "v1.scheduling.k8s.io",
        json!({"namespace": "wardle", "name": "api", "port": 443}),
        Some(ca),
    )
    .await;
    for path in [
        "/apis/scheduling.k8s.io/v1/priorityclasses/local-pc",
        "/apis/scheduling.k8s.io/v%31/priorityclasses/local-pc",
        "/apis/scheduling.k8s.io/%761/priorityclasses/local-pc",
        "/apis/scheduling%2Ek8s.io/v1/priorityclasses/local-pc",
        "/apis/scheduling.k8s.io/v1/priorityclasses/",
    ] {
        let (code, v) = rig.call("admin", "GET", path, &Value::Null).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{path}: {v}");
        assert_ne!(v["metadata"]["name"], "local-pc", "{path}");
        // Routed by the proxy (the takeover is unavailable), not merely
        // stopped by the pipeline's local-storage guard.
        assert_eq!(v["message"], "service unavailable", "{path}: {v}");
    }
    // Paths the local router refuses are refused, never served.
    let (code, _) = rig
        .call(
            "admin",
            "GET",
            "/apis/scheduling.k8s.io/v1%2Fpriorityclasses",
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
}

/// P1-4: a takeover persisted before the server started is routed from the
/// first request, and a remote `APIService` whose Service DNS name is
/// invalid is a `503` route — neither ever falls back to local storage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_and_invalid_takeovers_never_fall_back_to_local_storage() {
    let mut rig = Rig::start().await;
    rig.admin(
        "POST",
        "/apis/coordination.k8s.io/v1/namespaces/default/leases",
        &json!({"metadata": {"name": "local-lease"}}),
    )
    .await;
    // `bad name.wardle.svc` is not a DNS name: no TLS server name.
    take_over(
        &rig,
        "v1.coordination.k8s.io",
        json!({"namespace": "wardle", "name": "bad name", "port": 443}),
        None,
    )
    .await;
    let lease = "/apis/coordination.k8s.io/v1/namespaces/default/leases/local-lease";
    let (code, v) = rig.call("admin", "GET", lease, &Value::Null).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("invalid service DNS name"),
        "{v}"
    );

    // A second server over the same storage (a restart): its very first
    // request is already routed to the (unavailable) remote.
    let store = rig.pipeline.store().clone();
    let pipeline = Arc::new(
        ApiPipeline::new(store).with_aggregation(
            AggregationConfig::generate(rig.cluster.cert_pem())
                .unwrap()
                .with_resync_interval(Duration::from_secs(3600)),
        ),
    );
    let bundle = rk_authn::CaBundle::from_single_der(rig.cluster.cert_der()).unwrap();
    let authn = ChainAuthenticator::new(
        rk_authn::AuthenticatorChain::new()
            .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle))),
        pipeline.clone(),
    );
    let serving = server_cert(&rig.cluster, &["localhost"]);
    let api = ApiServer::new(Arc::clone(&pipeline))
        .with_authenticator(authn)
        .with_tls(TlsConfig {
            cert_chain: vec![cert_of(&serving)],
            key: key_of(&serving),
            client_ca: vec![CertificateDer::from(rig.cluster.cert_der().to_vec())],
        })
        .unwrap()
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    rig.api = api;
    rig.pipeline = pipeline;
    let (code, v) = rig.call("admin", "GET", lease, &Value::Null).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

/// P1-6: custom `requestheader-*` names are published, stamped, and every
/// client-supplied value under them (and under the defaults) is stripped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_requestheader_names_strip_spoofed_identity() {
    let mut rig = Rig::start_with(|c| {
        c.with_requestheader_headers(
            &["X-Custom-User"],
            &["X-Custom-Group"],
            &["X-Custom-Uid"],
            &["X-Custom-Extra-"],
        )
    })
    .await;
    let trust = rig.front_proxy_trust().await;
    assert_eq!(trust.user_headers, ["X-Custom-User"]);
    assert_eq!(trust.extra_prefixes, ["X-Custom-Extra-"]);
    let ext = available_wardle(&mut rig).await;
    let (code, _, _) = rig
        .call_h(
            "alice",
            true,
            "GET",
            FLUNDERS,
            &[
                ("x-custom-user", "root"),
                ("X-CUSTOM-GROUP", "system:masters"),
                ("x-custom-uid", "0"),
                ("x-custom-extra-scopes", "cluster-admin"),
                ("x-remote-user", "root"),
                ("x-remote-group", "system:masters"),
            ],
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let seen = ext.seen_path(FLUNDERS);
    let s = seen.last().unwrap();
    assert_eq!(s.user.as_deref(), Some("alice"));
    assert!(!s.groups.iter().any(|g| g == "system:masters"), "{s:?}");
    assert!(s.groups.iter().any(|g| g == "dev"), "{s:?}");
    assert!(s.extra.iter().all(|(k, _)| k != "scopes"), "{s:?}");
}

/// P1-3: authorization attributes come from the wire router.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aggregated_authorization_follows_the_wire_router() {
    let mut rig = Rig::start().await;
    let _ext = available_wardle(&mut rig).await;
    let logged = |rig: &Rig, entry: &str| rig.authz_log.lock().unwrap().iter().any(|l| l == entry);
    // A named GET with `watch=true` is a `get` (like upstream).
    let (code, _) = rig
        .call(
            "alice",
            "GET",
            &format!("{FLUNDERS}/f1?watch=true"),
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(logged(
        &rig,
        "alice:get:wardle.example.com:flunders::default:f1"
    ));
    // Duplicate keys: the first value decides (`watch=false` → `list`).
    let (code, _) = rig
        .call(
            "alice",
            "GET",
            &format!("{FLUNDERS}?watch=false&watch=1"),
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(logged(
        &rig,
        "alice:list:wardle.example.com:flunders::default:"
    ));
    assert!(!logged(
        &rig,
        "alice:watch:wardle.example.com:flunders::default:"
    ));
    // A `metadata.name` field selector names the object.
    let (code, _) = rig
        .call(
            "alice",
            "GET",
            &format!("{FLUNDERS}?fieldSelector=metadata.name%3Df2"),
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(logged(
        &rig,
        "alice:list:wardle.example.com:flunders::default:f2"
    ));
}

/// P1-9 + redirect hygiene: APF classifies proxied requests, response
/// headers are bounded (`504`), concurrency is bounded (`429`), client
/// discovery is size-capped, and redirects are never forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_apf_timeouts_concurrency_and_bounded_discovery() {
    let mut rig = Rig::start_with(|c| {
        c.with_response_header_timeout(Duration::from_millis(1500))
            .with_max_in_flight(1)
    })
    .await;
    let ext = available_wardle(&mut rig).await;
    // Proxied through APF: the flow-schema headers are stamped.
    let (code, h, _) = rig.call_h("admin", false, "GET", FLUNDERS, &[], &[]).await;
    assert_eq!(code, StatusCode::OK);
    assert!(h.contains_key("x-kubernetes-pf-flowschema-uid"), "{h:?}");
    // (The server drops the finished body — and its slot — right after the
    // client read it.)
    tokio::time::sleep(Duration::from_millis(200)).await;
    // One slow request holds the only slot ...
    let rig = Arc::new(rig);
    let slow = {
        let rig = Arc::clone(&rig);
        tokio::spawn(async move {
            rig.call("admin", "GET", &format!("{FLUNDERS}/slow"), &Value::Null)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    // ... so a concurrent one is refused, ...
    let (code, v) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS, "{v}");
    // ... and the slow one times out waiting for response headers.
    let (code, v) = timeout(T, slow).await.unwrap().unwrap();
    assert_eq!(code, StatusCode::GATEWAY_TIMEOUT, "{v}");
    // The slot is released.
    let (code, _) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    // Redirects are refused.
    let (code, v) = rig
        .call(
            "admin",
            "GET",
            &format!("{FLUNDERS}/redirect"),
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::BAD_GATEWAY, "{v}");
    // Client-facing discovery is capped like the controller's fetches.
    let (code, _) = rig.call("admin", "GET", WARDLE_GV, &Value::Null).await;
    assert_eq!(code, StatusCode::OK);
    // Encode the 33 MiB document outside the proxy's header timeout.
    let _warm = huge_wardle_discovery();
    ext.state
        .huge_discovery
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (code, v) = rig.call("admin", "GET", WARDLE_GV, &Value::Null).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

/// P1-7: an `ExternalName` Service never resolves — the aggregator does not
/// look the name up or dial it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_name_services_are_never_dialed() {
    let mut rig = Rig::start_with(|c| c.with_resolver(rk_apiserver::EndpointResolver)).await;
    let port = rig.wardle.as_ref().unwrap().local_addr().unwrap().port();
    let ext = rig.start_wardle().await;
    let (code, _) = rig
        .call(
            "admin",
            "POST",
            "/api/v1/namespaces",
            &json!({"metadata": {"name": "wardle"}}),
        )
        .await;
    assert!(code.is_success(), "{code}");
    rig.admin(
        "POST",
        "/api/v1/namespaces/wardle/services",
        &json!({"metadata": {"name": "api", "namespace": "wardle"},
                "spec": {"type": "ExternalName", "externalName": "localhost",
                         "ports": [{"name": "https", "port": port}]}}),
    )
    .await;
    let mut a = wardle_api_service(None, true);
    a["spec"]["service"]["port"] = json!(port);
    rig.api_service(a).await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
    assert_eq!(
        (st.as_str(), reason.as_str()),
        ("False", "ServiceAccessError"),
        "{msg}"
    );
    let (code, _) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(ext.seen().is_empty(), "the ExternalName target was dialed");
}

/// Upstream `apiServerStrategy`: a PUT without `resourceVersion` is
/// refused, and a local `APIService` is `Available` as created.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apiservice_strategy_create_and_unconditional_update() {
    let rig = Rig::start().await;
    let created = rig
        .api_service(json!({"metadata": {"name": "v1.local.example.com"},
            "spec": {"group": "local.example.com", "version": "v1",
                     "groupPriorityMinimum": 1000, "versionPriority": 15}}))
        .await;
    let c = &created["status"]["conditions"][0];
    assert_eq!(
        (
            c["type"].as_str(),
            c["status"].as_str(),
            c["reason"].as_str()
        ),
        (Some("Available"), Some("True"), Some("Local")),
        "{created}"
    );
    let mut a = created.clone();
    a["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    let (code, v) = rig
        .call(
            "admin",
            "PUT",
            &format!("{APISERVICES}/v1.local.example.com"),
            &a,
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    // A deleted `onstart` APIService is not recreated by the next reconcile.
    rig.admin("DELETE", &format!("{APISERVICES}/v1.apps"), &Value::Null)
        .await;
    rig.reconcile().await;
    let (code, _) = rig
        .call(
            "admin",
            "GET",
            &format!("{APISERVICES}/v1.apps"),
            &Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
}

/// Resolves every Service to a fixed, settable list of endpoints (no
/// address policy: the test endpoints are loopback).
#[derive(Debug, Default)]
struct ListResolver(Arc<Mutex<Vec<Target>>>);

impl rk_apiserver::ServiceResolver for ListResolver {
    fn resolve(
        &self,
        ctx: &rk_apiserver::ResolveContext<'_>,
    ) -> Result<Target, rk_apiserver::Unavailable> {
        self.resolve_all(ctx)?.into_iter().next().ok_or_else(|| {
            rk_apiserver::Unavailable::new("MissingEndpoints", "no endpoints configured")
        })
    }

    fn resolve_all(
        &self,
        _ctx: &rk_apiserver::ResolveContext<'_>,
    ) -> Result<Vec<Target>, rk_apiserver::Unavailable> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn uses_endpoint_slices(&self) -> bool {
        false
    }
}

/// P1-7: a blackholed first endpoint (TCP accepted, TLS never answered)
/// gets only its share of the dial budget — both the controller's discovery
/// check and the proxy fail over to the healthy second endpoint before
/// their deadlines. Consecutive operations rotate the start endpoint, so of
/// each pair one starts at the blackhole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blackholed_endpoint_fails_over_within_the_deadline() {
    let endpoints = Arc::new(Mutex::new(Vec::new()));
    let resolver = ListResolver(Arc::clone(&endpoints));
    let dial = Duration::from_secs(3);
    let mut rig = Rig::start_with(|c| {
        c.with_resolver(resolver)
            .with_dial_timeout(dial)
            .with_discovery_timeout(Duration::from_secs(2))
    })
    .await;
    let blackhole = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let healthy = rig.wardle.as_ref().unwrap().local_addr().unwrap().port();
    *endpoints.lock().unwrap() = vec![
        Target {
            host: "127.0.0.1".to_owned(),
            port: blackhole.local_addr().unwrap().port(),
        },
        Target {
            host: "127.0.0.1".to_owned(),
            port: healthy,
        },
    ];
    let _ext = rig.start_wardle().await;
    rig.service("wardle", "api").await;
    let ca = rig.ext_ca_bundle();
    rig.api_service(wardle_api_service(Some(&ca), false)).await;
    // Discovery checks: without per-endpoint budgets the blackhole eats the
    // whole 2s fetch deadline (`FailedDiscoveryCheck`).
    for _ in 0..2 {
        rig.reconcile().await;
        let (st, reason, msg) = rig.available("v1alpha1.wardle.example.com").await;
        assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");
    }
    // Proxied requests: each succeeds well within the overall dial budget
    // (a blackholed first endpoint costs half of it, not all of it).
    for _ in 0..2 {
        let t0 = std::time::Instant::now();
        let (code, v) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert!(t0.elapsed() < dial, "took {:?}", t0.elapsed());
    }
    drop(blackhole);
}

/// P1-9: an `Upgrade` header neither exempts an ordinary aggregated
/// resource request from API Priority and Fairness nor from the
/// response-header timeout — an extension ignoring the upgrade and stalling
/// is a `504`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_headers_do_not_bypass_apf_or_the_header_timeout() {
    let mut rig =
        Rig::start_with(|c| c.with_response_header_timeout(Duration::from_millis(1500))).await;
    let _ext = available_wardle(&mut rig).await;
    let upgrade = [("connection", "Upgrade"), ("upgrade", "echo/1")];
    // (a) Classified and admitted by APF (flow-schema headers stamped),
    // although the client asked for an upgrade the extension ignores.
    let (code, h, _) = rig
        .call_h("admin", false, "GET", FLUNDERS, &upgrade, &[])
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(h.contains_key("x-kubernetes-pf-flowschema-uid"), "{h:?}");
    // (b) The stalling extension never sends headers: `504` at the
    // response-header timeout, not after the extension's 5s.
    let t0 = std::time::Instant::now();
    let (code, h, b) = rig
        .call_h(
            "admin",
            false,
            "GET",
            &format!("{FLUNDERS}/slow"),
            &upgrade,
            &[],
        )
        .await;
    assert_eq!(
        code,
        StatusCode::GATEWAY_TIMEOUT,
        "{}",
        String::from_utf8_lossy(&b)
    );
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "took {:?}",
        t0.elapsed()
    );
    assert!(h.contains_key("x-kubernetes-pf-flowschema-uid"), "{h:?}");
    // A genuine connect subresource upgrade is still APF exempt (its `101`
    // arrives within the header timeout).
    let resp = rig
        .send(
            "admin",
            false,
            "GET",
            &format!("{FLUNDERS}/f1/attach"),
            &upgrade,
            &[],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert!(
        !resp
            .headers()
            .contains_key("x-kubernetes-pf-flowschema-uid"),
        "{:?}",
        resp.headers()
    );
    let mut up = TokioIo::new(timeout(T, hyper::upgrade::on(resp)).await.unwrap().unwrap());
    up.write_all(b"ping").await.unwrap();
    let mut buf = [0_u8; 4];
    timeout(T, up.read_exact(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf, b"ping");
}

// ---------------------------------------------------------------------------
// R4 regressions (Astra 6.2 R3 sign-off)
// ---------------------------------------------------------------------------

/// R4 P1-9: an upgrade request for a group-version discovery document
/// (`/apis/<g>/<v>`) is bounded by the response-header timeout even when
/// the discovery timeout is longer — a stalling extension is a `504` at
/// `response_header_timeout`, not at `discovery_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_discovery_upgrade_never_outwaits_the_header_timeout() {
    let header = Duration::from_millis(500);
    let discovery = Duration::from_secs(8);
    let mut rig = Rig::start_with(|c| {
        c.with_response_header_timeout(header)
            .with_discovery_timeout(discovery)
    })
    .await;
    let _ext = available_wardle(&mut rig).await;
    // A plain discovery request is still served.
    let (code, _, b) = rig.call_h("admin", false, "GET", WARDLE_GV, &[], &[]).await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let upgrade = [("connection", "Upgrade"), ("upgrade", "echo/1")];
    let t0 = std::time::Instant::now();
    let (code, _, b) = rig
        .call_h("admin", false, "GET", WARDLE_GV, &upgrade, &[])
        .await;
    let took = t0.elapsed();
    assert_eq!(
        code,
        StatusCode::GATEWAY_TIMEOUT,
        "{}",
        String::from_utf8_lossy(&b)
    );
    assert!(took >= header, "took {took:?}");
    assert!(
        took < Duration::from_secs(4),
        "took {took:?} (discovery {discovery:?})"
    );
}

mod metrics_api;

/// R10-03. A partial ordinary response has already committed its 200.
/// The body must fail at the request deadline and free the only slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_aggregated_response_expires_and_releases_its_slot() {
    let mut rig = Rig::start_with(|c| c.with_max_in_flight(1)).await;
    let _ext = available_wardle(&mut rig).await;
    let started = std::time::Instant::now();
    let r = rig
        .send(
            "admin",
            false,
            "GET",
            &format!("{FLUNDERS}/partial?timeout=1s"),
            &[],
            &[],
        )
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    let mut body = r.into_body();
    let frame = timeout(T, body.frame()).await.unwrap().unwrap().unwrap();
    assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"{"));
    let end = timeout(Duration::from_secs(2), body.frame()).await;
    let elapsed = started.elapsed();
    let (code, _) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert!(
        matches!(end, Ok(Some(Err(_)))),
        "body still pending or clean EOF at {elapsed:?}, next GET {code}"
    );
    assert!(
        elapsed >= Duration::from_millis(850) && elapsed < Duration::from_secs(2),
        "{elapsed:?}"
    );
    assert_eq!(code, StatusCode::OK, "slot still held");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_deadline_errors_honor_pretty_at_receipt_and_on_expiry() {
    let mut rig = Rig::start().await;
    let ext = available_wardle(&mut rig).await;
    let path = format!("{FLUNDERS}/late-read");
    for (query, expected, pretty) in [
        ("pretty=false&timeout=%FF", StatusCode::BAD_REQUEST, false),
        ("timeout=%FF&pretty=true", StatusCode::BAD_REQUEST, true),
        (
            "pretty=true&timeout=500ms",
            StatusCode::GATEWAY_TIMEOUT,
            true,
        ),
    ] {
        let (code, _, body) = rig
            .call_h("admin", false, "GET", &format!("{path}?{query}"), &[], &[])
            .await;
        assert_eq!(code, expected, "{query}: {body:?}");
        let status: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["code"], expected.as_u16());
        assert_eq!(body.starts_with(b"{\n"), pretty, "{query}: {body:?}");
        if code == StatusCode::BAD_REQUEST {
            assert!(ext.seen_path(&path).is_empty(), "{query}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_timeout_bytes_never_reach_the_extension() {
    let mut rig = Rig::start().await;
    let ext = available_wardle(&mut rig).await;
    let path = format!("{FLUNDERS}/late-read");
    let (code, status) = rig
        .call(
            "alice",
            "GET",
            &format!("{path}?timeout=%FF&timeout=1s"),
            &Value::Null,
        )
        .await;
    let forwarded = ext.seen_path(&path).len();
    assert_eq!((code, forwarded), (StatusCode::BAD_REQUEST, 0), "{status}");
    assert!(
        status["message"]
            .as_str()
            .unwrap()
            .contains("invalid timeout specified in the request URL"),
        "{status}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_filter_preserves_extension_options_and_exempt_watch() {
    let mut rig = Rig::start().await;
    let ext = available_wardle(&mut rig).await;
    for query in [
        "timeout=5s&timeout=%FF",
        "limit=%FF&timeout=5s",
        "timeout=%zz&timeout=5s",
    ] {
        let (code, v) = rig
            .call("alice", "GET", &format!("{FLUNDERS}?{query}"), &Value::Null)
            .await;
        assert_eq!(code, StatusCode::OK, "{query} {v}");
    }
    let r = rig
        .send(
            "alice",
            false,
            "GET",
            &format!("{FLUNDERS}?watch=true&timeout=%FF"),
            &[],
            &[],
        )
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(ext.seen_path(FLUNDERS).len(), 4);
}

/// Hold the actual server response without a client polling its frames.
async fn unpolled_partial(rig: &Rig, seconds: u32) -> Response<rk_apiserver::server::ResBody> {
    let path = format!("{FLUNDERS}/partial");
    let target = format!("{path}?timeout={seconds}s");
    let route = rig.pipeline.aggregated_route(&path).await.unwrap().unwrap();
    // Obtain an empty Incoming for the synthetic GET without constructing
    // another server. HEAD never contributes any frames.
    let empty = rig
        .send("admin", false, "HEAD", "/version", &[], &[])
        .await
        .into_body();
    assert!(empty.is_end_stream());
    let request = Request::builder().uri(target.as_str()).body(empty).unwrap();
    let (_stop, rx) = tokio::sync::watch::channel(None);
    let identity = rk_client_api::Identity::new("admin").with_group("system:masters");
    let received = rk_apiserver::Received::at(rk_wire::Method::Get, &target).unwrap();
    received
        .serve(
            rig.pipeline.proxy_aggregated(route, &identity, request, rx),
            Err,
        )
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_an_unpolled_body_closes_upstream_before_the_timer() {
    let mut rig = Rig::start_with(|c| c.with_max_in_flight(1)).await;
    let ext = available_wardle(&mut rig).await;
    let held = unpolled_partial(&rig, 30).await;
    assert_eq!(held.status(), StatusCode::OK);
    let (busy, _) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(busy, StatusCode::TOO_MANY_REQUESTS);
    drop(held);
    timeout(Duration::from_secs(3), ext.state.partial_closed.notified())
        .await
        .expect("early drop closes the upstream response");
    let (free, _) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(free, StatusCode::OK);
}

/// The upstream and the semaphore must both be released before the
/// downstream requests its first frame, even when the body is still held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpolled_aggregated_body_cancels_upstream_and_returns_capacity() {
    let mut rig = Rig::start_with(|c| c.with_max_in_flight(1)).await;
    let ext = available_wardle(&mut rig).await;
    let held = unpolled_partial(&rig, 1).await;
    assert_eq!(held.status(), StatusCode::OK);
    let (busy, _) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(busy, StatusCode::TOO_MANY_REQUESTS);
    timeout(Duration::from_secs(3), ext.state.partial_closed.notified())
        .await
        .expect("backend cancelled before any body poll");
    let (free, _) = rig.call("admin", "GET", FLUNDERS, &Value::Null).await;
    assert_eq!(free, StatusCode::OK);
    let mut body = held.into_body();
    assert!(
        !body.is_end_stream(),
        "a timeout must not look like clean EOF"
    );
    let err = timeout(T, body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::TimedOut
    );
}
