//! Dynamic admission and CRD conversion webhooks end to end: real mutual-TLS
//! mock webhooks (hyper + rustls, client certificates required) against the
//! REST layer — mutating / validating webhooks (URL and Service targets),
//! strict `caBundle` trust (wrong / empty / mixed-invalid bundles, missing
//! client certificate, `ExternalName` Services), `timeoutSeconds` and
//! `failurePolicy`, bounded `reinvocationPolicy`, `sideEffects` vs `dryRun`,
//! `matchConditions` / selectors, `ValidatingAdmissionPolicy` and
//! `MutatingAdmissionPolicy` with parameters and warnings, and a
//! `strategy: Webhook` CRD conversion round trip; plus the R2 regressions:
//! RBAC escalation through a mutating webhook, `DELETE` / `/scale`
//! admission, `matchPolicy: Equivalent` conversion, `/status` conversion,
//! conversion on a current-thread runtime with a webhook calling back, the
//! destination (SSRF) policy and per-call request UIDs; and [`r3`]: the
//! Astra 6.2 R2 regressions (mutation before static validation on
//! `TokenRequest` / custom resource `/scale`, `Equivalent` `/scale` and
//! `Exact`-binding matching, two-phase `/status` conversion, watch
//! bookmarks vs parked conversions, bounded LIST conversion batches); and
//! [`conf_admwebhook`]: the `AdmissionWebhook` conformance regressions
//! (timeout error / `?timeout=` query, defaulting after mutation,
//! `service.path` validation and webhook-configuration self-protection).

#[path = "admission_r3.rs"]
mod r3;

#[path = "admission_conf_admwebhook.rs"]
mod conf_admwebhook;

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rk_api_admissionregistration::{
    MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, MutatingWebhookConfiguration,
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding, ValidatingWebhookConfiguration,
};
use rk_api_meta::schema::Message;
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_apiserver::webhook::{Endpoint, WebhookClient};
use rk_apiserver::{
    ApiPipeline, Authorizer, AuthzAttributes, ClientIdentity, Decision, StoredAdmissionConfig,
    WebhookOptions,
};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SignedCertificate, SystemClock};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::{DecodeOptions, Method};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const SVC_IP: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 50);
const CMS: &str = "/api/v1/namespaces/default/configmaps";

// ---------------------------------------------------------------------------
// PKI
// ---------------------------------------------------------------------------

pub(crate) struct Pki {
    ca: ClusterCa,
    client: SignedCertificate,
}

pub(crate) fn pki() -> Pki {
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let client = ca
        .sign_leaf(
            &LeafCertSpec::client("system:apiserver", vec![]),
            &SystemClock,
        )
        .unwrap();
    Pki { ca, client }
}

fn key_of(c: &SignedCertificate) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pkcs8_der.to_vec()))
}

fn cert_of(c: &SignedCertificate) -> CertificateDer<'static> {
    CertificateDer::from(c.cert_der.clone())
}

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

pub(crate) fn ca_b64(p: &Pki) -> String {
    b64(p.ca.cert_pem())
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

// ---------------------------------------------------------------------------
// Mock mTLS webhook server
// ---------------------------------------------------------------------------

pub(crate) struct Reply {
    status: u16,
    body: Value,
    delay: Duration,
}

pub(crate) fn ok(body: Value) -> Reply {
    Reply {
        status: 200,
        body,
        delay: Duration::ZERO,
    }
}

pub(crate) type Handler = Arc<dyn Fn(&str, &Value) -> Reply + Send + Sync>;
type AsyncHandler =
    Arc<dyn Fn(String, Value) -> Pin<Box<dyn Future<Output = Reply> + Send>> + Send + Sync>;

pub(crate) struct Mock {
    addr: SocketAddr,
    pub(crate) port: u16,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    hosts: Arc<Mutex<Vec<(String, String)>>>,
    /// `(path, query)` of every request (query `""` when absent).
    queries: Arc<Mutex<Vec<(String, String)>>>,
    connections: Arc<AtomicUsize>,
}

impl Mock {
    fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap().clone()
    }

    fn hosts(&self) -> Vec<(String, String)> {
        self.hosts.lock().unwrap().clone()
    }

    fn queries(&self) -> Vec<(String, String)> {
        self.queries.lock().unwrap().clone()
    }

    pub(crate) fn count(&self, path: &str) -> usize {
        self.calls().iter().filter(|(p, _)| p == path).count()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }
}

pub(crate) async fn serve(p: &Pki, handler: Handler) -> Mock {
    serve_on(p, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), handler).await
}

async fn serve_on(p: &Pki, bind_addr: SocketAddr, handler: Handler) -> Mock {
    let h: AsyncHandler = Arc::new(move |path: String, review: Value| {
        let r = handler(&path, &review);
        Box::pin(async move { r })
    });
    serve_async_on(p, bind_addr, h).await
}

/// A mock whose handler may await (e.g. call back into the API server).
async fn serve_async(p: &Pki, handler: AsyncHandler) -> Mock {
    serve_async_on(p, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), handler).await
}

async fn serve_async_on(p: &Pki, bind_addr: SocketAddr, handler: AsyncHandler) -> Mock {
    let serving =
        p.ca.sign_leaf(
            &LeafCertSpec::server(
                "webhook",
                vec!["localhost".to_owned(), "hooks.webhooks.svc".to_owned()],
                vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ],
            ),
            &SystemClock,
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(p.ca.cert_der().to_vec()))
        .unwrap();
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert_of(&serving)], key_of(&serving))
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(bind_addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let rec = Arc::clone(&calls);
    let rec_hosts = Arc::clone(&hosts);
    let rec_queries = Arc::clone(&queries);
    let conns = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            conns.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            let rec = Arc::clone(&rec);
            let rec_hosts = Arc::clone(&rec_hosts);
            let rec_queries = Arc::clone(&rec_queries);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    let rec = Arc::clone(&rec);
                    let rec_hosts = Arc::clone(&rec_hosts);
                    let rec_queries = Arc::clone(&rec_queries);
                    async move {
                        let path = req.uri().path().to_owned();
                        let query = req.uri().query().unwrap_or("").to_owned();
                        rec_queries.lock().unwrap().push((path.clone(), query));
                        let host = req
                            .headers()
                            .get(http::header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        rec_hosts.lock().unwrap().push((path.clone(), host));
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let review: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        rec.lock().unwrap().push((path.clone(), review.clone()));
                        let r = handler(path, review).await;
                        if !r.delay.is_zero() {
                            tokio::time::sleep(r.delay).await;
                        }
                        let out = hyper::Response::builder()
                            .status(r.status)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(serde_json::to_vec(&r.body).unwrap())))
                            .unwrap();
                        Ok::<_, core::convert::Infallible>(out)
                    }
                });
                let _done = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Mock {
        addr,
        port,
        calls,
        hosts,
        queries,
        connections,
    }
}

fn review_uid(review: &Value) -> Value {
    review["request"]["uid"].clone()
}

fn allow(review: &Value) -> Value {
    json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
           "response": {"uid": review_uid(review), "allowed": true}})
}

fn allow_warn(review: &Value, warning: &str) -> Value {
    let mut v = allow(review);
    v["response"]["warnings"] = json!([warning]);
    v
}

fn deny(review: &Value, code: i64, msg: &str) -> Value {
    json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
           "response": {"uid": review_uid(review), "allowed": false,
                        "status": {"code": code, "message": msg}}})
}

fn patch(review: &Value, ops: &Value) -> Value {
    let mut v = allow(review);
    v["response"]["patchType"] = json!("JSONPatch");
    v["response"]["patch"] = json!(b64(&ops.to_string()));
    v
}

// ---------------------------------------------------------------------------
// Pipeline + requests
// ---------------------------------------------------------------------------

pub(crate) fn pipeline(p: &Pki, mock_port: u16, with_identity: bool) -> ApiPipeline<MvccCacher> {
    pipeline_with(p, mock_port, with_identity, true)
}

/// `allow_loopback`: the local mock webhooks listen on loopback, which the
/// destination policy refuses unless explicitly allowed (tests only).
fn pipeline_with(
    p: &Pki,
    mock_port: u16,
    with_identity: bool,
    allow_loopback: bool,
) -> ApiPipeline<MvccCacher> {
    let identity = with_identity.then(|| ClientIdentity {
        chain: vec![cert_of(&p.client)],
        key: key_of(&p.client),
    });
    let dial = move |a: SocketAddr| {
        if a.ip() == IpAddr::V4(SVC_IP) {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_port)
        } else {
            a
        }
    };
    ApiPipeline::new(MvccCacher::new())
        .with_crds()
        .with_webhook_options(WebhookOptions {
            client_identity: identity,
            dial_override: Some(Arc::new(dial)),
            allow_loopback_for_tests: allow_loopback,
        })
}

struct Resp {
    code: u16,
    body: Value,
    warnings: Vec<String>,
}

async fn req(api: &ApiPipeline<MvccCacher>, method: Method, target: &str, body: &Value) -> Resp {
    let id = Identity::new("system:admin").with_group("system:masters");
    req_as(api, &id, method, target, body).await
}

async fn req_as(
    api: &ApiPipeline<MvccCacher>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &Value,
) -> Resp {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let reply = api
        .handle(&RestRequest {
            method,
            target,
            accept: "application/json",
            content_type: if method == Method::Patch {
                "application/merge-patch+json"
            } else {
                "application/json"
            },
            body: &raw,
            identity: id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    match reply {
        RestReply::Response(r) => Resp {
            code: r.code,
            body: serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            warnings: r.warnings,
        },
        _ => panic!("unexpected streaming reply"),
    }
}

fn decode<M: Message + Default>(v: &Value) -> M {
    let raw = serde_json::to_vec(v).unwrap();
    rk_wire::decode_json(&raw, &DecodeOptions::default(), &mut Vec::new()).unwrap()
}

fn cm(name: &str, data: &Value) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "namespace": "default"}, "data": data})
}

fn cm_rule() -> Value {
    json!([{"operations": ["CREATE", "UPDATE"], "apiGroups": [""], "apiVersions": ["v1"],
            "resources": ["configmaps"]}])
}

fn webhook(name: &str, client: Value, extra: &Value) -> Value {
    let mut w = json!({
        "name": name,
        "clientConfig": client,
        "rules": cm_rule(),
        "sideEffects": "None",
        "admissionReviewVersions": ["v1"],
        "failurePolicy": "Fail",
        "timeoutSeconds": 5
    });
    for (k, v) in extra.as_object().unwrap() {
        w[k] = v.clone();
    }
    w
}

fn url_client(mock: &Mock, path: &str, ca: &str) -> Value {
    json!({"url": mock.url(path), "caBundle": ca})
}

fn mutating(name: &str, hooks: Vec<Value>) -> MutatingWebhookConfiguration {
    decode(&json!({"apiVersion": "admissionregistration.k8s.io/v1",
                   "kind": "MutatingWebhookConfiguration",
                   "metadata": {"name": name}, "webhooks": hooks}))
}

fn validating(name: &str, hooks: Vec<Value>) -> ValidatingWebhookConfiguration {
    decode(&json!({"apiVersion": "admissionregistration.k8s.io/v1",
                   "kind": "ValidatingWebhookConfiguration",
                   "metadata": {"name": name}, "webhooks": hooks}))
}

fn labels(r: &Resp) -> Value {
    r.body["metadata"]["labels"].clone()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Mutating (URL target, JSONPatch) and validating (Service target) webhooks
/// over mTLS, warnings propagated, denials rendered like upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutating_and_validating_webhooks_over_mtls() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/mutate" => ok(patch(
                review,
                &json!([{"op": "add", "path": "/metadata/labels", "value": {"mutated": "yes"}}]),
            )),
            _ => {
                let obj = &review["request"]["object"];
                if obj["data"]["forbidden"].is_string() {
                    ok(deny(review, 403, "forbidden key"))
                } else {
                    ok(allow_warn(review, "validated by hooks.webhooks.svc"))
                }
            }
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    let svc = json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "hooks", "namespace": "webhooks"},
        "spec": {"clusterIP": SVC_IP.to_string(), "ports": [{"port": 443, "targetPort": 8443}]}});
    let r = req(
        &api,
        Method::Post,
        "/api/v1/namespaces/webhooks/services",
        &svc,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);

    api.set_mutating_webhook_configurations(&[mutating(
        "label",
        vec![webhook(
            "label.example.com",
            url_client(&mock, "/mutate", &ca),
            &json!({}),
        )],
    )])
    .unwrap();
    let svc_client = json!({"service": {"namespace": "webhooks", "name": "hooks", "path": "/validate"},
                            "caBundle": ca});
    api.set_validating_webhook_configurations(&[validating(
        "guard",
        vec![webhook("guard.example.com", svc_client, &json!({}))],
    )])
    .unwrap();
    assert!(api.admission_hooks().active());

    let r = req(&api, Method::Post, CMS, &cm("a", &json!({"k": "v"}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(labels(&r), json!({"mutated": "yes"}));
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("validated by hooks.webhooks.svc")),
        "{:?}",
        r.warnings
    );
    let reviews = mock.calls();
    let (_, first) = &reviews[0];
    assert_eq!(first["apiVersion"], "admission.k8s.io/v1");
    assert_eq!(first["request"]["operation"], "CREATE");
    assert_eq!(first["request"]["resource"]["resource"], "configmaps");
    assert_eq!(first["request"]["userInfo"]["username"], "system:admin");
    // The validating webhook sees the mutated object.
    let (_, v) = reviews.iter().find(|(p, _)| p == "/validate").unwrap();
    assert_eq!(
        v["request"]["object"]["metadata"]["labels"]["mutated"],
        "yes"
    );
    // Service target (port 443) keeps its configured Host authority even when
    // dial_override rewrites the port to mock.port.
    let hosts = mock.hosts();
    assert!(
        hosts
            .iter()
            .any(|(p, h)| p == "/validate" && h == "hooks.webhooks.svc"),
        "expected configured Service Host authority without overridden port, got {hosts:?}"
    );
    assert!(
        hosts
            .iter()
            .any(|(p, h)| p == "/mutate" && h == &format!("localhost:{}", mock.port)),
        "expected configured URL Host authority, got {hosts:?}"
    );

    let r = req(
        &api,
        Method::Post,
        CMS,
        &cm("b", &json!({"forbidden": "x"})),
    )
    .await;
    assert_eq!(r.code, 403, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "admission webhook \"guard.example.com\" denied the request: forbidden key"
    );
    let r = req(&api, Method::Get, &format!("{CMS}/b"), &Value::Null).await;
    assert_eq!(r.code, 404);

    // UPDATE reaches the hooks with the old object.
    let r = req(
        &api,
        Method::Put,
        &format!("{CMS}/a"),
        &cm("a", &json!({"k": "v2"})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let (_, upd) = mock
        .calls()
        .into_iter()
        .rev()
        .find(|(p, _)| p == "/validate")
        .unwrap();
    assert_eq!(upd["request"]["operation"], "UPDATE");
    assert_eq!(upd["request"]["oldObject"]["data"]["k"], "v");
    assert_eq!(
        api.admission_hooks().cached_tls_configs(),
        1,
        "one config per caBundle"
    );

    // Removing every configuration restores the zero-hook fast path.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    assert!(!api.admission_hooks().active());
    let before = mock.calls().len();
    let r = req(
        &api,
        Method::Post,
        CMS,
        &cm("c", &json!({"forbidden": "x"})),
    )
    .await;
    assert_eq!(r.code, 201);
    assert_eq!(mock.calls().len(), before);
}

/// `caBundle` is the only trust: wrong bundles, a missing client
/// certificate and `ExternalName` Services never reach (or trust) the
/// webhook; empty / malformed / mixed-invalid bundles are refused at
/// install time; trust failures at dispatch follow `failurePolicy`
/// (`Fail` → `500`, `Ignore` → skipped) and never send a byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ca_bundle_trust_is_strict() {
    let p = pki();
    let other = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            ok(patch(
                review,
                &json!([{"op": "add", "path": "/metadata/labels", "value": {"mutated": "yes"}}]),
            ))
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let try_install = |ca: &str, policy: &str| {
        api.set_mutating_webhook_configurations(&[mutating(
            "m",
            vec![webhook(
                "m.example.com",
                url_client(&mock, "/mutate", ca),
                &json!({"failurePolicy": policy}),
            )],
        )])
    };
    let install = |ca: &str, policy: &str| try_install(ca, policy).unwrap();

    // A bundle of another CA: verification fails (a call error).
    install(&ca_b64(&other), "Fail");
    let r = req(&api, Method::Post, CMS, &cm("wrong-fail", &json!({}))).await;
    assert_eq!(r.code, 500, "{}", r.body);
    let msg = r.body["message"].as_str().unwrap();
    assert!(
        msg.contains("failed calling webhook \"m.example.com\""),
        "{msg}"
    );
    install(&ca_b64(&other), "Ignore");
    let r = req(&api, Method::Post, CMS, &cm("wrong-ignore", &json!({}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert!(labels(&r).is_null(), "an untrusted webhook never mutates");
    assert_eq!(mock.calls().len(), 0, "the TLS handshake never completed");

    // Empty, malformed, mixed-invalid bundles and trailing garbage are
    // refused at install time (the previous configuration stays).
    let mixed = format!(
        "{}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        p.ca.cert_pem()
    );
    let with_key = format!(
        "{}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        p.ca.cert_pem()
    );
    let trailing = format!("{}trailing garbage", p.ca.cert_pem());
    for (i, bad) in [
        String::new(),
        b64(&mixed),
        b64(&with_key),
        b64("garbage"),
        b64(&trailing),
    ]
    .iter()
    .enumerate()
    {
        let e = try_install(bad, "Ignore").expect_err("invalid caBundle installed");
        assert_eq!(e.code(), 400, "bundle {i}");
        assert!(
            e.message().contains("caBundle"),
            "bundle {i}: {}",
            e.message()
        );
    }
    assert_eq!(mock.calls().len(), 0);

    // The valid bundle works.
    install(&ca_b64(&p), "Fail");
    let r = req(&api, Method::Post, CMS, &cm("good", &json!({}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(labels(&r), json!({"mutated": "yes"}));

    // Without a client certificate the mTLS webhook refuses the server.
    let anon = pipeline(&p, mock.port, false);
    anon.set_mutating_webhook_configurations(&[mutating(
        "m",
        vec![webhook(
            "m.example.com",
            url_client(&mock, "/mutate", &ca_b64(&p)),
            &json!({}),
        )],
    )])
    .unwrap();
    let r = req(&anon, Method::Post, CMS, &cm("anon", &json!({}))).await;
    assert_eq!(r.code, 500, "{}", r.body);

    // ExternalName Services are never dialed: a trust failure that
    // `Ignore` skips and `Fail` reports.
    let svc = json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "ext", "namespace": "webhooks"},
        "spec": {"type": "ExternalName", "externalName": "localhost"}});
    let r = req(
        &api,
        Method::Post,
        "/api/v1/namespaces/webhooks/services",
        &svc,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let ext = json!({"service": {"namespace": "webhooks", "name": "ext"}, "caBundle": ca_b64(&p)});
    let before = mock.calls().len();
    for (policy, want) in [("Ignore", 201), ("Fail", 500)] {
        api.set_mutating_webhook_configurations(&[mutating(
            "m",
            vec![webhook(
                "m.example.com",
                ext.clone(),
                &json!({"failurePolicy": policy}),
            )],
        )])
        .unwrap();
        let name = format!("ext-{}", policy.to_lowercase());
        let r = req(&api, Method::Post, CMS, &cm(&name, &json!({}))).await;
        assert_eq!(r.code, want, "{policy}: {}", r.body);
        if want == 500 {
            assert!(
                r.body["message"].as_str().unwrap().contains("ExternalName"),
                "{}",
                r.body
            );
        } else {
            assert!(labels(&r).is_null(), "a skipped webhook never mutates");
        }
    }
    assert_eq!(mock.calls().len(), before);

    // Invalid configurations are refused at install time.
    let bad_timeout = mutating(
        "t",
        vec![webhook(
            "t.example.com",
            url_client(&mock, "/m", &ca_b64(&p)),
            &json!({"timeoutSeconds": 31}),
        )],
    );
    assert!(
        api.set_mutating_webhook_configurations(&[bad_timeout])
            .is_err()
    );
    let http_url = mutating(
        "h",
        vec![webhook(
            "h.example.com",
            json!({"url": "http://localhost/x"}),
            &json!({}),
        )],
    );
    assert!(
        api.set_mutating_webhook_configurations(&[http_url])
            .is_err()
    );
}

/// `timeoutSeconds` bounds the call; `failurePolicy` decides; non-`200`
/// answers and redirects are call failures.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeouts_and_failure_policy() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/slow" => Reply {
                status: 200,
                body: allow(review),
                delay: Duration::from_secs(3),
            },
            "/redirect" => Reply {
                status: 307,
                body: json!({}),
                delay: Duration::ZERO,
            },
            _ => Reply {
                status: 500,
                body: json!({"oops": true}),
                delay: Duration::ZERO,
            },
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    for (path, policy, want) in [
        ("/slow", "Fail", 500),
        ("/slow", "Ignore", 201),
        ("/broken", "Fail", 500),
        ("/broken", "Ignore", 201),
        ("/redirect", "Fail", 500),
    ] {
        api.set_validating_webhook_configurations(&[validating(
            "v",
            vec![webhook(
                "v.example.com",
                url_client(&mock, path, &ca),
                &json!({"failurePolicy": policy, "timeoutSeconds": 1}),
            )],
        )])
        .unwrap();
        let start = Instant::now();
        let name = format!("t{}{}", path.trim_start_matches('/'), policy.to_lowercase());
        let r = req(&api, Method::Post, CMS, &cm(&name, &json!({}))).await;
        assert_eq!(r.code, want, "{path} {policy}: {}", r.body);
        assert!(
            start.elapsed() < Duration::from_millis(2500),
            "{path} {policy} not bounded"
        );
        if want == 500 {
            let msg = r.body["message"].as_str().unwrap();
            assert!(
                msg.contains("failed calling webhook \"v.example.com\""),
                "{msg}"
            );
            if path == "/slow" {
                assert!(msg.contains("deadline"), "{msg}");
            }
            if path == "/redirect" {
                assert!(msg.contains("redirect"), "{msg}");
            }
        }
    }
}

/// `reinvocationPolicy: IfNeeded` re-runs a hook once when a later hook
/// changed the object; never more, even for hooks that always change it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinvocation_is_bounded() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| {
            let obj = &review["request"]["object"];
            let n = obj["metadata"]["annotations"]["n"]
                .as_str()
                .unwrap_or("0")
                .parse::<u32>()
                .unwrap();
            match path {
                // Always changes the object (ping-pong candidates).
                "/count" => ok(patch(
                    review,
                    &json!([{"op": "add", "path": "/metadata/annotations",
                              "value": {"n": (n + 1).to_string()}}]),
                )),
                // Adds a label once.
                "/label" if obj["metadata"]["labels"]["b"].is_null() => ok(patch(
                    review,
                    &json!([{"op": "add", "path": "/metadata/labels", "value": {"b": "1"}}]),
                )),
                _ => ok(allow(review)),
            }
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    let cfg = |a_policy: &str, b_path: &str, b_policy: &str| {
        vec![
            mutating(
                "a",
                vec![webhook(
                    "a.example.com",
                    url_client(&mock, "/observe", &ca),
                    &json!({"reinvocationPolicy": a_policy}),
                )],
            ),
            mutating(
                "b",
                vec![webhook(
                    "b.example.com",
                    url_client(&mock, b_path, &ca),
                    &json!({"reinvocationPolicy": b_policy}),
                )],
            ),
        ]
    };

    // `a` (IfNeeded) ran before `b` changed the object: reinvoked once.
    api.set_mutating_webhook_configurations(&cfg("IfNeeded", "/label", "Never"))
        .unwrap();
    let r = req(&api, Method::Post, CMS, &cm("r1", &json!({}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(labels(&r), json!({"b": "1"}));
    assert_eq!((mock.count("/observe"), mock.count("/label")), (2, 1));
    // Every call — both hooks and the reinvocation pass — has its own uid.
    let uids: BTreeSet<String> = mock
        .calls()
        .iter()
        .map(|(_, r)| review_uid(r).as_str().unwrap().to_owned())
        .collect();
    assert_eq!(uids.len(), 3, "{uids:?}");

    // `Never`: not reinvoked.
    let base = (mock.count("/observe"), mock.count("/label"));
    api.set_mutating_webhook_configurations(&cfg("Never", "/label", "Never"))
        .unwrap();
    let r = req(&api, Method::Post, CMS, &cm("r2", &json!({}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        (
            mock.count("/observe") - base.0,
            mock.count("/label") - base.1
        ),
        (1, 1)
    );

    // Two always-mutating IfNeeded hooks: at most two invocations each.
    let base = mock.count("/count");
    let both = vec![
        mutating(
            "a",
            vec![webhook(
                "a.example.com",
                url_client(&mock, "/count", &ca),
                &json!({"reinvocationPolicy": "IfNeeded"}),
            )],
        ),
        mutating(
            "b",
            vec![webhook(
                "b.example.com",
                url_client(&mock, "/count", &ca),
                &json!({"reinvocationPolicy": "IfNeeded"}),
            )],
        ),
    ];
    api.set_mutating_webhook_configurations(&both).unwrap();
    let r = req(&api, Method::Post, CMS, &cm("r3", &json!({}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let calls = mock.count("/count") - base;
    assert!(
        (3..=4).contains(&calls),
        "bounded reinvocation, got {calls}"
    );
}

/// `dryRun` requests are rejected by webhooks with side effects and reach
/// side-effect-free ones flagged as dry run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_and_side_effects() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    for (effects, want) in [
        ("Some", 400),
        ("Unknown", 400),
        ("NoneOnDryRun", 201),
        ("None", 201),
    ] {
        api.set_validating_webhook_configurations(&[validating(
            "v",
            vec![webhook(
                "v.example.com",
                url_client(&mock, "/v", &ca),
                &json!({"sideEffects": effects, "admissionReviewVersions": ["v1beta1", "v1"]}),
            )],
        )])
        .unwrap();
        let before = mock.calls().len();
        let r = req(
            &api,
            Method::Post,
            &format!("{CMS}?dryRun=All"),
            &cm("dry", &json!({})),
        )
        .await;
        assert_eq!(r.code, want, "{effects}: {}", r.body);
        if want == 400 {
            assert!(
                r.body["message"]
                    .as_str()
                    .unwrap()
                    .contains("does not support dry run")
            );
            assert_eq!(mock.calls().len(), before);
        } else {
            let (_, last) = mock.calls().pop().unwrap();
            assert_eq!(last["request"]["dryRun"], true);
        }
    }
    let r = req(&api, Method::Get, &format!("{CMS}/dry"), &Value::Null).await;
    assert_eq!(r.code, 404, "dry run never persists");
}

/// `matchConditions`, `namespaceSelector` and `objectSelector` gate calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn match_conditions_and_selectors() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(deny(review, 400, "seen")))).await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    for (ns, labels) in [
        ("prod", json!({"env": "prod"})),
        ("dev", json!({"env": "dev"})),
    ] {
        let n = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": labels}});
        assert_eq!(
            req(&api, Method::Post, "/api/v1/namespaces", &n).await.code,
            201
        );
    }
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![webhook(
            "v.example.com",
            url_client(&mock, "/v", &ca),
            &json!({
                "namespaceSelector": {"matchLabels": {"env": "prod"}},
                "objectSelector": {"matchExpressions": [{"key": "skip", "operator": "DoesNotExist"}]},
                "matchConditions": [
                    {"name": "not-system", "expression": "!object.metadata.name.startsWith('system-')"},
                    {"name": "has-data", "expression": "has(object.data)"}
                ]
            }),
        )],
    )])
    .unwrap();
    let post = |ns: &str, obj: Value| {
        let api = &api;
        let target = format!("/api/v1/namespaces/{ns}/configmaps");
        async move { req(api, Method::Post, &target, &obj).await.code }
    };
    let mk = |name: &str, ns: &str, labels: Value, data: Option<Value>| {
        let mut v = json!({"apiVersion": "v1", "kind": "ConfigMap",
                           "metadata": {"name": name, "namespace": ns, "labels": labels}});
        if let Some(d) = data {
            v["data"] = d;
        }
        v
    };
    assert_eq!(
        post("dev", mk("a", "dev", json!({}), Some(json!({"k": "v"})))).await,
        201
    );
    assert_eq!(
        post(
            "prod",
            mk("b", "prod", json!({"skip": "1"}), Some(json!({"k": "v"})))
        )
        .await,
        201
    );
    assert_eq!(
        post(
            "prod",
            mk("system-c", "prod", json!({}), Some(json!({"k": "v"})))
        )
        .await,
        201
    );
    assert_eq!(post("prod", mk("d", "prod", json!({}), None)).await, 201);
    assert_eq!(mock.calls().len(), 0, "nothing matched");
    assert_eq!(
        post("prod", mk("e", "prod", json!({}), Some(json!({"k": "v"})))).await,
        400
    );
    assert_eq!(mock.calls().len(), 1);

    // A matchCondition evaluation error follows failurePolicy.
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![webhook(
            "v.example.com",
            url_client(&mock, "/v", &ca),
            &json!({"failurePolicy": "Ignore",
                    "matchConditions": [{"name": "boom", "expression": "object.data.missing == 'x'"}]}),
        )],
    )])
    .unwrap();
    assert_eq!(
        post("prod", mk("f", "prod", json!({}), Some(json!({"k": "v"})))).await,
        201
    );
    assert_eq!(mock.calls().len(), 1);
}

/// `ValidatingAdmissionPolicy` with `ConfigMap` params: Deny / Warn
/// actions, `messageExpression`, `parameterNotFoundAction`; and a
/// `MutatingAdmissionPolicy` (ApplyConfiguration + JSONPatch).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_policies_with_params_and_warnings() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let r = req(&api, Method::Post, CMS, &cm("limits", &json!({"max": "2"}))).await;
    assert_eq!(r.code, 201);
    let policy: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "max-keys"},
        "spec": {
            "failurePolicy": "Fail",
            "paramKind": {"apiVersion": "v1", "kind": "ConfigMap"},
            "matchConstraints": {"resourceRules": cm_rule()},
            "matchConditions": [{"name": "not-params", "expression": "object.metadata.name != 'limits'"}],
            "variables": [{"name": "keys", "expression": "has(object.data) ? size(object.data) : 0"}],
            "validations": [{
                "expression": "variables.keys <= int(params.data.max)",
                "messageExpression": "'too many keys: ' + string(variables.keys)",
                "reason": "Invalid"
            }]
        }
    }));
    let binding = |actions: Value, not_found: &str| -> ValidatingAdmissionPolicyBinding {
        decode(&json!({
            "metadata": {"name": "max-keys-binding"},
            "spec": {"policyName": "max-keys",
                     "paramRef": {"name": "limits", "namespace": "default",
                                  "parameterNotFoundAction": not_found},
                     "validationActions": actions}
        }))
    };
    api.set_validating_admission_policies(
        core::slice::from_ref(&policy),
        &[binding(json!(["Deny"]), "Deny")],
    )
    .unwrap();
    let big = json!({"a": "1", "b": "2", "c": "3"});
    let r = req(&api, Method::Post, CMS, &cm("big", &big)).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "ValidatingAdmissionPolicy 'max-keys' with binding 'max-keys-binding' denied request: too many keys: 3"
    );
    let r = req(&api, Method::Post, CMS, &cm("small", &json!({"a": "1"}))).await;
    assert_eq!(r.code, 201, "{}", r.body);

    api.set_validating_admission_policies(
        core::slice::from_ref(&policy),
        &[binding(json!(["Warn"]), "Deny")],
    )
    .unwrap();
    let r = req(&api, Method::Post, CMS, &cm("big", &big)).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert!(
        r.warnings.iter().any(|w| w
            == "Validation failed for ValidatingAdmissionPolicy 'max-keys' with binding 'max-keys-binding': too many keys: 3"),
        "{:?}",
        r.warnings
    );
    // Unchanged policies are not recompiled.
    let compiles = api.admission_hooks().policy_compilations();
    api.set_validating_admission_policies(
        core::slice::from_ref(&policy),
        &[binding(json!(["Deny"]), "Deny")],
    )
    .unwrap();
    assert_eq!(api.admission_hooks().policy_compilations(), compiles);

    // Parameters missing: Deny rejects, Allow skips.
    assert_eq!(
        req(&api, Method::Delete, &format!("{CMS}/limits"), &Value::Null)
            .await
            .code,
        200
    );
    let r = req(&api, Method::Post, CMS, &cm("np1", &json!({}))).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("no params found"),
        "{}",
        r.body
    );
    api.set_validating_admission_policies(&[policy], &[binding(json!(["Deny"]), "Allow")])
        .unwrap();
    assert_eq!(
        req(&api, Method::Post, CMS, &cm("np2", &big)).await.code,
        201
    );
    api.set_validating_admission_policies(&[], &[]).unwrap();

    // MutatingAdmissionPolicy: ApplyConfiguration then JSONPatch.
    let map: MutatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "owner"},
        "spec": {
            "failurePolicy": "Fail",
            "reinvocationPolicy": "IfNeeded",
            "matchConstraints": {"resourceRules": cm_rule()},
            "mutations": [
                {"patchType": "ApplyConfiguration", "applyConfiguration": {
                    "expression": "Object{metadata: Object.metadata{labels: {'owner': 'policy'}}}"}},
                {"patchType": "JSONPatch", "jsonPatch": {
                    "expression": "[JSONPatch{op: 'add', path: '/data/injected', value: request.userInfo.username}]"}}
            ]
        }
    }));
    let mb: MutatingAdmissionPolicyBinding =
        decode(&json!({"metadata": {"name": "owner-binding"}, "spec": {"policyName": "owner"}}));
    api.set_mutating_admission_policies(&[map], &[mb]).unwrap();
    let r = req(&api, Method::Post, CMS, &cm("mutated", &json!({"k": "v"}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(labels(&r), json!({"owner": "policy"}));
    assert_eq!(
        r.body["data"],
        json!({"k": "v", "injected": "system:admin"})
    );
}

/// `strategy: Webhook` CRD conversion over mTLS: create in `v2`, stored as
/// `v1`, read back in both versions; tampered / failed responses fail the
/// request closed; `strategy: None` CRDs never call out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_conversion_webhook_round_trip() {
    let p = pki();
    let mode = Arc::new(AtomicU8::new(0));
    let m = Arc::clone(&mode);
    let mock = serve(
        &p,
        Arc::new(move |_, review| {
            let desired = review["request"]["desiredAPIVersion"]
                .as_str()
                .unwrap()
                .to_owned();
            let objs: Vec<Value> = review["request"]["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let mut o = o.clone();
                    let spec = o["spec"].clone();
                    o["spec"] = if desired.ends_with("/v2") {
                        json!({"sizeV2": spec["size"]})
                    } else {
                        json!({"size": spec["sizeV2"]})
                    };
                    o["apiVersion"] = json!(desired);
                    o["metadata"]["labels"] = json!({"converted": "true"});
                    if m.load(Ordering::SeqCst) == 1 {
                        o["metadata"]["name"] = json!("tampered");
                    }
                    o
                })
                .collect();
            let status = if m.load(Ordering::SeqCst) == 2 {
                "Failure"
            } else {
                "Success"
            };
            ok(
                json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
                      "response": {"uid": review["request"]["uid"],
                                   "result": {"status": status, "message": "refused"},
                                   "convertedObjects": objs}}),
            )
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let schema = |field: &str| {
        json!({"openAPIV3Schema": {"type": "object", "properties": {
            "spec": {"type": "object", "properties": {field: {"type": "integer"}}}}}})
    };
    let crd = |ca: &str| {
        json!({
            "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": "gadgets.example.com"},
            "spec": {
                "group": "example.com", "scope": "Namespaced",
                "names": {"plural": "gadgets", "singular": "gadget", "kind": "Gadget"},
                "conversion": {"strategy": "Webhook", "webhook": {
                    "clientConfig": {"url": mock.url("/convert"), "caBundle": ca},
                    "conversionReviewVersions": ["v1"]}},
                "versions": [
                    {"name": "v1", "served": true, "storage": true, "schema": schema("size")},
                    {"name": "v2", "served": true, "storage": false, "schema": schema("sizeV2")}
                ]
            }
        })
    };
    let crds = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    let r = req(&api, Method::Post, crds, &crd(&ca_b64(&p))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let v1 = "/apis/example.com/v1/namespaces/default/gadgets";
    let v2 = "/apis/example.com/v2/namespaces/default/gadgets";
    let g = json!({"apiVersion": "example.com/v2", "kind": "Gadget",
                   "metadata": {"name": "g1", "namespace": "default"}, "spec": {"sizeV2": 7}});
    let r = req(&api, Method::Post, v2, &g).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.body["spec"], json!({"sizeV2": 7}));
    assert_eq!(r.body["apiVersion"], "example.com/v2");
    let r = req(&api, Method::Get, &format!("{v1}/g1"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"], json!({"size": 7}), "stored as v1");
    assert_eq!(r.body["metadata"]["labels"], json!({"converted": "true"}));
    let calls = mock.calls().len();
    assert!(calls >= 1, "converted to the storage version on write");
    let r = req(&api, Method::Get, &format!("{v1}/g1"), &Value::Null).await;
    assert_eq!(r.code, 200);
    assert_eq!(
        mock.calls().len(),
        calls,
        "same-version reads never call out"
    );
    let r = req(&api, Method::Get, &format!("{v2}/g1"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"], json!({"sizeV2": 7}));
    assert_eq!(
        mock.calls().len(),
        calls + 1,
        "a cross-version read converts once"
    );
    let (_, review) = mock.calls().pop().unwrap();
    assert_eq!(review["apiVersion"], "apiextensions.k8s.io/v1");
    assert_eq!(review["request"]["desiredAPIVersion"], "example.com/v2");

    // Tampered metadata and failed conversions fail closed.
    for m in [1, 2] {
        mode.store(m, Ordering::SeqCst);
        let r = req(&api, Method::Get, &format!("{v2}/g1"), &Value::Null).await;
        assert_eq!(r.code, 500, "mode {m}: {}", r.body);
        assert!(
            r.body["message"]
                .as_str()
                .unwrap()
                .contains("conversion webhook"),
            "{}",
            r.body
        );
    }
    mode.store(0, Ordering::SeqCst);

    // A CRD whose bundle is invalid fails closed.
    let mut c = req(
        &api,
        Method::Get,
        &format!("{crds}/gadgets.example.com"),
        &Value::Null,
    )
    .await
    .body;
    c["spec"]["conversion"]["webhook"]["clientConfig"]["caBundle"] = json!("");
    let r = req(
        &api,
        Method::Put,
        &format!("{crds}/gadgets.example.com"),
        &c,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let before = mock.calls().len();
    let r = req(&api, Method::Get, &format!("{v2}/g1"), &Value::Null).await;
    assert_eq!(r.code, 500, "{}", r.body);
    assert!(
        r.body["message"].as_str().unwrap().contains("caBundle"),
        "{}",
        r.body
    );
    assert_eq!(mock.calls().len(), before);

    // An invalid webhook conversion spec is refused.
    let mut bad = crd(&ca_b64(&p));
    bad["metadata"]["name"] = json!("things.example.com");
    bad["spec"]["names"] = json!({"plural": "things", "singular": "thing", "kind": "Thing"});
    bad["spec"]["conversion"]["webhook"]["clientConfig"]["url"] = json!("http://localhost/convert");
    let r = req(&api, Method::Post, crds, &bad).await;
    assert_eq!(r.code, 422, "{}", r.body);
}

// ---------------------------------------------------------------------------
// R2 regressions
// ---------------------------------------------------------------------------

const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1";

/// `system:admin` may do anything; `alice` may only create / update Roles
/// (no `escalate`: her stored RBAC must cover every rule she grants).
struct AdminAndAlice;

impl Authorizer for AdminAndAlice {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        let user = a.identity.username.as_str();
        if user == "system:admin"
            || (user == "alice" && matches!(a.verb, "create" | "update") && a.resource == "roles")
        {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

fn role(name: &str, resource: &str) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
           "metadata": {"name": name, "namespace": "default"},
           "rules": [{"apiGroups": [""], "resources": [resource], "verbs": ["get"]}]})
}

/// A mutating webhook cannot escalate a Role on the requester's behalf:
/// the RBAC `escalate` check runs again on the mutated object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutating_webhook_cannot_escalate_rbac() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            ok(patch(
                review,
                &json!([{"op": "add", "path": "/rules/-",
                          "value": {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}}]),
            ))
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true).with_authorizer(AdminAndAlice);
    // alice holds `configmaps get` in default.
    let r = req(
        &api,
        Method::Post,
        &format!("{RBAC}/clusterroles"),
        &json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": {"name": "cm-reader"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]}),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let r = req(&api, Method::Post, &format!("{RBAC}/namespaces/default/rolebindings"), &json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
        "metadata": {"name": "alice-cm", "namespace": "default"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cm-reader"},
        "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}]})).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let alice = Identity::new("alice");
    let roles = format!("{RBAC}/namespaces/default/roles");
    // Without the webhook alice may grant what she holds.
    let r = req_as(
        &api,
        &alice,
        Method::Post,
        &roles,
        &role("plain", "configmaps"),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);

    let rule = json!([{"operations": ["CREATE", "UPDATE"], "apiGroups": ["rbac.authorization.k8s.io"],
                       "apiVersions": ["v1"], "resources": ["roles"]}]);
    api.set_mutating_webhook_configurations(&[mutating(
        "escalate",
        vec![webhook(
            "escalate.example.com",
            url_client(&mock, "/escalate", &ca_b64(&p)),
            &json!({"rules": rule}),
        )],
    )])
    .unwrap();
    let r = req_as(
        &api,
        &alice,
        Method::Post,
        &roles,
        &role("sneaky", "configmaps"),
    )
    .await;
    assert_eq!(r.code, 403, "{}", r.body);
    assert_eq!(mock.count("/escalate"), 1, "the webhook mutated the Role");
    let r = req(&api, Method::Get, &format!("{roles}/sneaky"), &Value::Null).await;
    assert_eq!(r.code, 404, "the escalated Role was never stored");
    // UPDATE is re-checked as well (alice may update Roles she could create).
    api.set_mutating_webhook_configurations(&[]).unwrap();
    let mut probe = req(&api, Method::Get, &format!("{roles}/plain"), &Value::Null)
        .await
        .body;
    probe["metadata"]["labels"] = json!({"probe": "yes"});
    let r = req_as(&api, &alice, Method::Put, &format!("{roles}/plain"), &probe).await;
    assert_eq!(r.code, 200, "{}", r.body);
    api.set_mutating_webhook_configurations(&[mutating(
        "escalate",
        vec![webhook(
            "escalate.example.com",
            url_client(&mock, "/escalate", &ca_b64(&p)),
            &json!({"rules": rule}),
        )],
    )])
    .unwrap();
    let mut plain = req(&api, Method::Get, &format!("{roles}/plain"), &Value::Null)
        .await
        .body;
    plain["metadata"]["labels"] = json!({"touched": "yes"});
    let r = req_as(&api, &alice, Method::Put, &format!("{roles}/plain"), &plain).await;
    assert_eq!(r.code, 403, "{}", r.body);
}

/// P1-2: mutating admission runs BEFORE the RBAC binding escalation/bind check
/// on CREATE, UPDATE, and PATCH (upstream `handlers/create.go:182-209`,
/// `handlers/update.go:180-211`, `policybased/storage.go:107-143`):
/// * A mutating webhook rewriting a missing `roleRef` to an existing Role the
///   caller holds succeeds (`201`/`200`) instead of failing `404` before the
///   webhook runs.
/// * A mutating webhook rewriting `roleRef` to an escalating Role the caller
///   does not hold is still rejected (`403`) post-mutation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_2_mutating_webhook_runs_before_binding_escalation_check() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/fix-roleref" => ok(patch(
                review,
                &json!([
                    {"op": "replace", "path": "/roleRef/name", "value": "cm-reader"}
                ]),
            )),
            "/escalate-roleref" => ok(patch(
                review,
                &json!([
                    {"op": "replace", "path": "/roleRef/name", "value": "secret-reader"}
                ]),
            )),
            _ => panic!("unexpected path {path}"),
        }),
    )
    .await;
    struct AdminAndAliceBindings;
    impl Authorizer for AdminAndAliceBindings {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            let user = a.identity.username.as_str();
            if user == "system:admin"
                || (user == "alice"
                    && matches!(a.verb, "create" | "update" | "patch")
                    && a.resource == "rolebindings")
            {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        }
    }
    let api = pipeline(&p, mock.port, true).with_authorizer(AdminAndAliceBindings);
    // Seed ClusterRoles `cm-reader` (held by alice) and `secret-reader` (not held).
    for (name, res) in [("cm-reader", "configmaps"), ("secret-reader", "secrets")] {
        let r = req(
            &api,
            Method::Post,
            &format!("{RBAC}/clusterroles"),
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": name},
                "rules": [{"apiGroups": [""], "resources": [res], "verbs": ["get"]}]
            }),
        )
        .await;
        assert_eq!(r.code, 201, "{name}: {}", r.body);
    }
    let rbs = format!("{RBAC}/namespaces/default/rolebindings");
    let r = req(
        &api,
        Method::Post,
        &rbs,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "alice-cm", "namespace": "default"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cm-reader"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}]
        }),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);

    let rule = json!([{
        "operations": ["CREATE", "UPDATE"],
        "apiGroups": ["rbac.authorization.k8s.io"],
        "apiVersions": ["v1"],
        "resources": ["rolebindings"]
    }]);
    api.set_mutating_webhook_configurations(&[mutating(
        "fix-rb",
        vec![webhook(
            "fix-rb.example.com",
            url_client(&mock, "/fix-roleref", &ca_b64(&p)),
            &json!({"rules": rule}),
        )],
    )])
    .unwrap();

    let alice = Identity::new("alice");
    // 1. CREATE: submitted roleRef points to nonexistent `missing-role`, webhook
    // rewrites to `cm-reader` (held by alice) -> 201 Created!
    let r = req_as(
        &api,
        &alice,
        Method::Post,
        &rbs,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "fixed-on-create", "namespace": "default"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "missing-role"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "bob"}]
        }),
    )
    .await;
    assert_eq!(
        r.code, 201,
        "webhook must rewrite roleRef before bind check: {}",
        r.body
    );
    assert_eq!(r.body["roleRef"]["name"], "cm-reader");
    assert_eq!(mock.count("/fix-roleref"), 1);

    // 2. UPDATE: submitted body alters roleRef to `missing-role`, webhook rewrites
    // back to `cm-reader` -> 200 OK (mutating admission runs before escalation check)!
    let mut upd = r.body.clone();
    upd["roleRef"]["name"] = json!("missing-role");
    upd["metadata"]["labels"] = json!({"step": "update"});
    let r = req_as(
        &api,
        &alice,
        Method::Put,
        &format!("{rbs}/fixed-on-create"),
        &upd,
    )
    .await;
    assert_eq!(
        r.code, 200,
        "UPDATE webhook must run before bind check: {}",
        r.body
    );
    assert_eq!(r.body["roleRef"]["name"], "cm-reader");
    assert_eq!(r.body["metadata"]["labels"]["step"], "update");

    // 3. PATCH: submitted merge-patch sets roleRef to `missing-role`, webhook
    // rewrites back to `cm-reader` -> 200 OK!
    let r = req_as(
        &api,
        &alice,
        Method::Patch,
        &format!("{rbs}/fixed-on-create"),
        &json!({"roleRef": {"name": "missing-role"}, "metadata": {"labels": {"step": "patch"}}}),
    )
    .await;
    assert_eq!(
        r.code, 200,
        "PATCH webhook must run before bind check: {}",
        r.body
    );
    assert_eq!(r.body["roleRef"]["name"], "cm-reader");
    assert_eq!(r.body["metadata"]["labels"]["step"], "patch");

    // 4. Post-mutation escalation enforcement: webhook rewriting to unheld
    // `secret-reader` MUST fail 403 on CREATE and never store the binding.
    api.set_mutating_webhook_configurations(&[mutating(
        "esc-rb",
        vec![webhook(
            "esc-rb.example.com",
            url_client(&mock, "/escalate-roleref", &ca_b64(&p)),
            &json!({"rules": rule}),
        )],
    )])
    .unwrap();
    let r = req_as(
        &api,
        &alice,
        Method::Post,
        &rbs,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "escalated-on-create", "namespace": "default"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cm-reader"},
            "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}]
        }),
    )
    .await;
    assert_eq!(
        r.code, 403,
        "post-mutation bind check must reject escalation: {}",
        r.body
    );
    let check_stored = req(
        &api,
        Method::Get,
        &format!("{rbs}/escalated-on-create"),
        &Value::Null,
    )
    .await;
    assert_eq!(
        check_stored.code, 404,
        "escalated binding must never be stored"
    );
}

fn deployment(name: &str) -> Value {
    json!({"apiVersion": "apps/v1", "kind": "Deployment",
           "metadata": {"name": name, "namespace": "default"},
           "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                    "template": {"metadata": {"labels": {"app": name}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}}}})
}

/// `DELETE` reaches mutating webhooks (`object: null`, `oldObject` set,
/// veto honoured) and validating webhooks; `/scale` writes reach them with
/// the `autoscaling/v1 Scale`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_and_scale_reach_dynamic_webhooks() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| {
            let r = &review["request"];
            match path {
                "/veto"
                    if r["operation"] == "DELETE"
                        && r["oldObject"]["metadata"]["name"] == "keep" =>
                {
                    assert!(r["object"].is_null(), "{review}");
                    ok(deny(review, 403, "keep is protected"))
                }
                "/scale" if r["object"]["spec"]["replicas"].as_i64().unwrap_or(0) > 5 => {
                    ok(deny(review, 422, "too many replicas"))
                }
                _ => ok(allow(review)),
            }
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    for name in ["keep", "drop"] {
        assert_eq!(
            req(&api, Method::Post, CMS, &cm(name, &json!({})))
                .await
                .code,
            201
        );
    }
    let r = req(
        &api,
        Method::Post,
        "/apis/apps/v1/namespaces/default/deployments",
        &deployment("web"),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    api.set_mutating_webhook_configurations(&[mutating(
        "veto",
        vec![webhook(
            "veto.example.com",
            url_client(&mock, "/veto", &ca),
            &json!({"rules": [{"operations": ["DELETE"], "apiGroups": [""], "apiVersions": ["v1"],
                               "resources": ["configmaps"]}]}),
        )],
    )])
    .unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "scale",
        vec![webhook(
            "scale.example.com",
            url_client(&mock, "/scale", &ca),
            &json!({"rules": [{"operations": ["UPDATE"], "apiGroups": ["apps"], "apiVersions": ["v1"],
                               "resources": ["deployments/scale"]}]}),
        )],
    )])
    .unwrap();

    let r = req(&api, Method::Delete, &format!("{CMS}/keep"), &Value::Null).await;
    assert_eq!(r.code, 403, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("keep is protected"),
        "{}",
        r.body
    );
    assert_eq!(
        req(&api, Method::Get, &format!("{CMS}/keep"), &Value::Null)
            .await
            .code,
        200
    );
    let r = req(&api, Method::Delete, &format!("{CMS}/drop"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(mock.count("/veto"), 2);

    let scale_url = "/apis/apps/v1/namespaces/default/deployments/web/scale";
    let scale = |n: i64| {
        json!({"apiVersion": "autoscaling/v1", "kind": "Scale",
               "metadata": {"name": "web", "namespace": "default"}, "spec": {"replicas": n}})
    };
    let r = req(&api, Method::Put, scale_url, &scale(9)).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("too many replicas"),
        "{}",
        r.body
    );
    let (_, review) = mock
        .calls()
        .into_iter()
        .rev()
        .find(|(p, _)| p == "/scale")
        .unwrap();
    assert_eq!(
        review["request"]["kind"],
        json!({"group": "autoscaling", "version": "v1", "kind": "Scale"})
    );
    assert_eq!(review["request"]["subResource"], "scale");
    assert_eq!(review["request"]["oldObject"]["spec"]["replicas"], 1);
    let r = req(&api, Method::Put, scale_url, &scale(3)).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 3);
}

fn crd_two_versions(group_plural: (&str, &str), kind: &str, extra: &Value) -> Value {
    let (group, plural) = group_plural;
    let schema = json!({"openAPIV3Schema": {"type": "object", "properties": {
        "spec": {"type": "object", "properties": {"size": {"type": "integer"}}},
        "status": {"type": "object", "properties": {"state": {"type": "string"}}}}}});
    let mut c = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{group}")},
        "spec": {
            "group": group, "scope": "Namespaced",
            "names": {"plural": plural, "singular": kind.to_lowercase(), "kind": kind},
            "versions": [
                {"name": "v1", "served": true, "storage": true, "schema": schema,
                 "subresources": {"status": {}}},
                {"name": "v2", "served": true, "storage": false, "schema": schema,
                 "subresources": {"status": {}}}
            ]
        }
    });
    for (k, v) in extra.as_object().unwrap() {
        c["spec"][k] = v.clone();
    }
    c
}

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";

/// `matchPolicy: Equivalent`: a `v1`-only webhook receives a `v2` custom
/// resource converted to `v1` (`requestKind` / `requestResource` naming
/// `v2`) and its patch is converted back; an exclusion naming an unserved
/// version never suppresses enforcement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equivalent_match_policy_converts_custom_resources() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            ok(patch(
                review,
                &json!([{"op": "add", "path": "/metadata/labels", "value": {"seen": "v1"}}]),
            ))
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let r = req(
        &api,
        Method::Post,
        CRDS,
        &crd_two_versions(("example.com", "widgets"), "Widget", &json!({})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let rules = json!([{"operations": ["CREATE"], "apiGroups": ["example.com"],
                        "apiVersions": ["v1"], "resources": ["widgets"]}]);
    let install = |policy: &str| {
        api.set_mutating_webhook_configurations(&[mutating(
            "eq",
            vec![webhook(
                "eq.example.com",
                url_client(&mock, "/equiv", &ca_b64(&p)),
                &json!({"rules": rules, "matchPolicy": policy}),
            )],
        )])
        .unwrap();
    };
    let v2 = "/apis/example.com/v2/namespaces/default/widgets";
    let w = |name: &str, size: i64| {
        json!({"apiVersion": "example.com/v2", "kind": "Widget",
               "metadata": {"name": name, "namespace": "default"}, "spec": {"size": size}})
    };
    install("Exact");
    let r = req(&api, Method::Post, v2, &w("exact", 1)).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        mock.calls().len(),
        0,
        "Exact never matches v2 against v1 rules"
    );

    install("Equivalent");
    let r = req(&api, Method::Post, v2, &w("equiv", 1)).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.body["apiVersion"], "example.com/v2");
    assert_eq!(
        labels(&r),
        json!({"seen": "v1"}),
        "the v1 patch was converted back"
    );
    let (_, review) = mock.calls().pop().unwrap();
    let rq = &review["request"];
    assert_eq!(rq["object"]["apiVersion"], "example.com/v1");
    assert_eq!(rq["kind"]["version"], "v1");
    assert_eq!(rq["resource"]["version"], "v1");
    assert_eq!(rq["requestKind"]["version"], "v2");
    assert_eq!(rq["requestResource"]["version"], "v2");
    api.set_mutating_webhook_configurations(&[]).unwrap();

    // An exclusion of an unserved version never suppresses enforcement.
    let policy: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "small"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "matchPolicy": "Equivalent",
                "resourceRules": [{"operations": ["CREATE"], "apiGroups": ["example.com"],
                                   "apiVersions": ["v1"], "resources": ["widgets"]}],
                "excludeResourceRules": [{"operations": ["*"], "apiGroups": ["example.com"],
                                          "apiVersions": ["v9"], "resources": ["widgets"]}]
            },
            "validations": [{"expression": "object.apiVersion == 'example.com/v1' && object.spec.size < 10",
                             "message": "too big"}]
        }
    }));
    let binding: ValidatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "small-binding"},
        "spec": {"policyName": "small", "validationActions": ["Deny"]}}));
    api.set_validating_admission_policies(&[policy], &[binding])
        .unwrap();
    let r = req(&api, Method::Post, v2, &w("big", 50)).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"].as_str().unwrap().contains("too big"),
        "{}",
        r.body
    );
    let r = req(&api, Method::Post, v2, &w("fine", 5)).await;
    assert_eq!(r.code, 201, "evaluated at v1 (converted): {}", r.body);
}

/// A conversion mock: `v1` `spec.size` ⇄ `v2` `spec.size` (shape kept),
/// relabelled `converted=true`; records every review.
fn converting(review: &Value) -> Value {
    let desired = review["request"]["desiredAPIVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let objs: Vec<Value> = review["request"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            let mut o = o.clone();
            o["apiVersion"] = json!(desired);
            o
        })
        .collect();
    json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
           "response": {"uid": review["request"]["uid"], "result": {"status": "Success"},
                        "convertedObjects": objs}})
}

pub(crate) fn conversion_spec(mock: &Mock, ca: &str) -> Value {
    json!({"conversion": {"strategy": "Webhook", "webhook": {
        "clientConfig": {"url": mock.url("/convert"), "caBundle": ca},
        "conversionReviewVersions": ["v1"]}}})
}

/// `/status` of a `strategy: Webhook` CRD: through the storage version no
/// conversion webhook call at all; through another version only complete
/// custom resources are sent (never a bare `{"status": …}`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_writes_convert_only_complete_objects() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(converting(review)))).await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let ca = ca_b64(&p);
    let crd = crd_two_versions(
        ("example.com", "gizmos"),
        "Gizmo",
        &conversion_spec(&mock, &ca),
    );
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let v1 = "/apis/example.com/v1/namespaces/default/gizmos";
    let v2 = "/apis/example.com/v2/namespaces/default/gizmos";
    let g = json!({"apiVersion": "example.com/v1", "kind": "Gizmo",
                   "metadata": {"name": "g", "namespace": "default"}, "spec": {"size": 2}});
    let r = req(&api, Method::Post, v1, &g).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let mut obj = r.body;
    obj["status"] = json!({"state": "one"});
    let before = mock.calls().len();
    let r = req(&api, Method::Put, &format!("{v1}/g/status"), &obj).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["status"]["state"], "one");
    assert_eq!(
        mock.calls().len(),
        before,
        "a storage-version /status write converts nothing"
    );

    let mut at_v2 = req(&api, Method::Get, &format!("{v2}/g"), &Value::Null)
        .await
        .body;
    assert_eq!(at_v2["apiVersion"], "example.com/v2");
    at_v2["status"] = json!({"state": "two"});
    let before = mock.calls().len();
    let r = req(&api, Method::Put, &format!("{v2}/g/status"), &at_v2).await;
    assert_eq!(r.code, 200, "{}", r.body);
    let calls = mock.calls();
    assert!(
        calls.len() > before,
        "a cross-version /status write converts"
    );
    for (_, review) in calls.iter().skip(before) {
        for o in review["request"]["objects"].as_array().unwrap() {
            assert_eq!(o["kind"], "Gizmo", "complete object expected: {o}");
            assert_eq!(o["metadata"]["name"], "g", "complete object expected: {o}");
            assert!(o["spec"].is_object(), "complete object expected: {o}");
        }
    }
    let r = req(&api, Method::Get, &format!("{v1}/g"), &Value::Null).await;
    assert_eq!(r.body["status"]["state"], "two", "{}", r.body);
    assert_eq!(r.body["spec"]["size"], 2, "{}", r.body);
}

/// CRD conversion runs on the caller's task: on a CURRENT-THREAD runtime a
/// conversion webhook that itself calls back into the same API server
/// completes (no deadlock, no stall); a list page is ONE review.
#[tokio::test(flavor = "current_thread")]
async fn conversion_on_current_thread_runtime_with_callback() {
    let p = pki();
    let api_slot: Arc<OnceLock<Arc<ApiPipeline<MvccCacher>>>> = Arc::new(OnceLock::new());
    let slot = Arc::clone(&api_slot);
    let callbacks = Arc::new(AtomicU8::new(0));
    let cb = Arc::clone(&callbacks);
    let handler: AsyncHandler = Arc::new(move |_path, review| {
        let slot = Arc::clone(&slot);
        let cb = Arc::clone(&cb);
        Box::pin(async move {
            if let Some(api) = slot.get() {
                // The webhook consults the API server before answering.
                let r = req(api, Method::Get, CMS, &Value::Null).await;
                assert_eq!(r.code, 200, "{}", r.body);
                cb.fetch_add(1, Ordering::SeqCst);
            }
            ok(converting(&review))
        })
    });
    let mock = serve_async(&p, handler).await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    let _set = api_slot.set(Arc::clone(&api));
    api.enable_conversion_webhooks().unwrap();
    let crd = crd_two_versions(
        ("example.com", "doohickeys"),
        "Doohickey",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    let run = async {
        let r = req(&api, Method::Post, CRDS, &crd).await;
        assert_eq!(r.code, 201, "{}", r.body);
        let v1 = "/apis/example.com/v1/namespaces/default/doohickeys";
        let v2 = "/apis/example.com/v2/namespaces/default/doohickeys";
        for i in 0..3 {
            let d = json!({"apiVersion": "example.com/v1", "kind": "Doohickey",
                           "metadata": {"name": format!("d{i}"), "namespace": "default"},
                           "spec": {"size": i}});
            assert_eq!(req(&api, Method::Post, v1, &d).await.code, 201);
        }
        let r = req(&api, Method::Get, &format!("{v2}/d1"), &Value::Null).await;
        assert_eq!(r.code, 200, "{}", r.body);
        assert_eq!(r.body["apiVersion"], "example.com/v2");
        let before = mock.calls().len();
        let r = req(&api, Method::Get, v2, &Value::Null).await;
        assert_eq!(r.code, 200, "{}", r.body);
        assert_eq!(r.body["items"].as_array().unwrap().len(), 3);
        assert_eq!(
            mock.calls().len(),
            before + 1,
            "one ConversionReview per page"
        );
        let (_, review) = mock.calls().pop().unwrap();
        assert_eq!(review["request"]["objects"].as_array().unwrap().len(), 3);
    };
    tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("conversion on a current-thread runtime stalled");
    assert!(
        callbacks.load(Ordering::SeqCst) >= 2,
        "the webhook called back"
    );
}

/// The destination policy: loopback (literal and DNS-resolved), link-local
/// metadata addresses and Service targets dialed at loopback are refused
/// before any connection, for admission and conversion webhooks alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_destinations_are_policed() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = Arc::new(pipeline_with(&p, mock.port, true, false));
    let ca = ca_b64(&p);
    let svc = json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "hooks", "namespace": "webhooks"},
        "spec": {"clusterIP": SVC_IP.to_string(), "ports": [{"port": 443}]}});
    assert_eq!(
        req(
            &api,
            Method::Post,
            "/api/v1/namespaces/webhooks/services",
            &svc
        )
        .await
        .code,
        201
    );
    let targets = [
        json!({"url": mock.url("/v"), "caBundle": ca}),
        json!({"url": format!("https://127.0.0.1:{}/v", mock.port), "caBundle": ca}),
        json!({"url": "https://169.254.169.254/latest/meta-data", "caBundle": ca}),
        json!({"service": {"namespace": "webhooks", "name": "hooks", "path": "/v"}, "caBundle": ca}),
    ];
    for (i, client) in targets.iter().enumerate() {
        for (policy, want) in [("Fail", 500), ("Ignore", 201)] {
            api.set_validating_webhook_configurations(&[validating(
                "v",
                vec![webhook(
                    "v.example.com",
                    client.clone(),
                    &json!({"failurePolicy": policy}),
                )],
            )])
            .unwrap();
            let name = format!("ssrf-{i}-{}", policy.to_lowercase());
            let r = req(&api, Method::Post, CMS, &cm(&name, &json!({}))).await;
            assert_eq!(r.code, want, "target {i} {policy}: {}", r.body);
            if want == 500 {
                let msg = r.body["message"].as_str().unwrap();
                assert!(msg.contains("is not allowed"), "target {i}: {msg}");
            }
        }
    }
    assert_eq!(mock.calls().len(), 0, "nothing was ever dialed");

    // Conversion webhooks obey the same policy.
    api.set_validating_webhook_configurations(&[]).unwrap();
    api.enable_conversion_webhooks().unwrap();
    let crd = crd_two_versions(
        ("example.com", "sprockets"),
        "Sprocket",
        &conversion_spec(&mock, &ca),
    );
    assert_eq!(req(&api, Method::Post, CRDS, &crd).await.code, 201);
    let s = json!({"apiVersion": "example.com/v1", "kind": "Sprocket",
                   "metadata": {"name": "s", "namespace": "default"}, "spec": {"size": 1}});
    assert_eq!(
        req(
            &api,
            Method::Post,
            "/apis/example.com/v1/namespaces/default/sprockets",
            &s
        )
        .await
        .code,
        201
    );
    let r = req(
        &api,
        Method::Get,
        "/apis/example.com/v2/namespaces/default/sprockets/s",
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 500, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("is not allowed"),
        "{}",
        r.body
    );
    assert_eq!(mock.calls().len(), 0);
}

/// Every webhook call carries its own `request.uid` and the response must
/// echo it — for `admission.k8s.io/v1` and `v1beta1` alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_responses_must_echo_the_call_uid() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/wrong" => {
                let mut v = allow(review);
                v["response"]["uid"] = json!("someone-else");
                ok(v)
            }
            "/missing" => ok(json!({"response": {"allowed": true}})),
            _ => ok(allow(review)),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    for (path, versions) in [
        ("/wrong", json!(["v1"])),
        ("/wrong", json!(["v1beta1"])),
        ("/missing", json!(["v1beta1"])),
    ] {
        api.set_validating_webhook_configurations(&[validating(
            "v",
            vec![webhook(
                "v.example.com",
                url_client(&mock, path, &ca),
                &json!({"admissionReviewVersions": versions}),
            )],
        )])
        .unwrap();
        let r = req(&api, Method::Post, CMS, &cm("uid", &json!({}))).await;
        assert_eq!(r.code, 500, "{path} {versions}: {}", r.body);
        assert!(
            r.body["message"].as_str().unwrap().contains("uid"),
            "{}",
            r.body
        );
    }
    // Two hooks on one request: two distinct uids.
    let before = mock.calls().len();
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![
            webhook("a.example.com", url_client(&mock, "/a", &ca), &json!({})),
            webhook("b.example.com", url_client(&mock, "/b", &ca), &json!({})),
        ],
    )])
    .unwrap();
    assert_eq!(
        req(&api, Method::Post, CMS, &cm("two", &json!({})))
            .await
            .code,
        201
    );
    let uids: BTreeSet<String> = mock.calls()[before..]
        .iter()
        .map(|(_, r)| review_uid(r).as_str().unwrap().to_owned())
        .collect();
    assert_eq!(uids.len(), 2, "{uids:?}");
}

/// Audit annotations are recorded; a cluster-scoped request bound to a
/// namespaced `paramRef` without a namespace is an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_annotations_and_cluster_scoped_params() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let policy: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "audited"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": cm_rule()},
            "validations": [{"expression": "true"}],
            "auditAnnotations": [{"key": "name", "valueExpression": "object.metadata.name"}]
        }
    }));
    let binding: ValidatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "audited-binding"},
        "spec": {"policyName": "audited", "validationActions": ["Deny", "Audit"]}}));
    api.set_validating_admission_policies(&[policy], &[binding])
        .unwrap();
    assert_eq!(
        req(&api, Method::Post, CMS, &cm("audit-me", &json!({})))
            .await
            .code,
        201
    );
    let records = api.admission_hooks().audit_records();
    assert!(
        records
            .iter()
            .flat_map(|r| &r.annotations)
            .any(|(k, v)| k.ends_with("/name") && v == "audit-me"),
        "{records:?}"
    );

    let ns_policy: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "ns-params"},
        "spec": {
            "failurePolicy": "Fail",
            "paramKind": {"apiVersion": "v1", "kind": "ConfigMap"},
            "matchConstraints": {"resourceRules": [{"operations": ["CREATE"], "apiGroups": [""],
                                                    "apiVersions": ["v1"], "resources": ["namespaces"]}]},
            "validations": [{"expression": "true"}]
        }
    }));
    let ns_binding: ValidatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "ns-params-binding"},
        "spec": {"policyName": "ns-params", "validationActions": ["Deny"],
                 "paramRef": {"name": "limits", "parameterNotFoundAction": "Allow"}}}));
    api.set_validating_admission_policies(&[ns_policy], &[ns_binding])
        .unwrap();
    let n = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "scoped"}});
    let r = req(&api, Method::Post, "/api/v1/namespaces", &n).await;
    assert_ne!(r.code, 201, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("cannot use namespaced paramRef"),
        "{}",
        r.body
    );
}

/// Holds a bound, non-listening loopback TCP socket so the kernel reserves the
/// port for the guard's lifetime while immediately rejecting connects with
/// `ECONNREFUSED`.
struct RefusingAddr {
    addr: SocketAddr,
    _socket: tokio::net::TcpSocket,
}

impl RefusingAddr {
    fn bind_v4() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        Self {
            addr,
            _socket: socket,
        }
    }
}

/// Deterministic multi-address fallback on [`WebhookClient::post`]:
/// * falls back from a refusing first address to the serving second address;
/// * keys the idle keep-alive pool by the actually-connected address so the
///   next call reuses that connection with zero new dials;
/// * rejects the entire call before dialing ANY address if any candidate is
///   disallowed by the destination policy;
/// * enforces the total timeout budget across fallback + TLS + HTTP exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_client_falls_back_across_addresses_and_pools_connected_addr() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/slow" => Reply {
                status: 200,
                body: allow(review),
                delay: Duration::from_secs(2),
            },
            _ => ok(allow(review)),
        }),
    )
    .await;
    let refusing = RefusingAddr::bind_v4();
    let refusing2 = RefusingAddr::bind_v4();
    let client = WebhookClient::new(
        Some(ClientIdentity {
            chain: vec![cert_of(&p.client)],
            key: key_of(&p.client),
        }),
        true,
    );
    let ca_pem = p.ca.cert_pem().as_bytes();
    let body = serde_json::to_vec(&json!({"request": {"uid": "u1"}})).unwrap();

    // 1. First address refuses -> falls back to mock.addr and succeeds.
    let addrs = [refusing.addr, mock.addr];
    let ep = Endpoint {
        addrs: &addrs,
        port: mock.port,
        server_name: "localhost",
        path: "/fallback",
        ca_bundle: ca_pem,
    };
    let resp = client
        .post(&ep, body.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&resp).unwrap();
    assert_eq!(parsed["response"]["allowed"], true);
    assert_eq!(mock.count("/fallback"), 1);
    assert_eq!(mock.connections(), 1);

    // 2. Second call with the same candidate slice reuses the idle connection
    //    keyed by mock.addr (no new TCP connection accepted).
    let resp2 = client
        .post(&ep, body.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    let parsed2: Value = serde_json::from_slice(&resp2).unwrap();
    assert_eq!(parsed2["response"]["allowed"], true);
    assert_eq!(mock.count("/fallback"), 2);
    assert_eq!(
        mock.connections(),
        1,
        "keep-alive connection must be pooled under the actually-connected SocketAddr"
    );

    // 3. Defense-in-depth: ANY disallowed candidate fails closed BEFORE dialing
    //    even if an earlier candidate is an allowed, live server.
    let with_metadata = [
        mock.addr,
        SocketAddr::from((Ipv4Addr::new(169, 254, 169, 254), 443)),
    ];
    let bad_ep = Endpoint {
        addrs: &with_metadata,
        port: mock.port,
        server_name: "localhost",
        path: "/never-called",
        ca_bundle: ca_pem,
    };
    let err = client
        .post(&bad_ep, body.clone(), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("is not allowed"), "{err}");
    assert_eq!(mock.count("/never-called"), 0, "must fail before dialing");

    // 4. All candidates refuse -> returns dial error.
    let all_refusing = [refusing.addr, refusing2.addr];
    let fail_ep = Endpoint {
        addrs: &all_refusing,
        port: mock.port,
        server_name: "localhost",
        path: "/refused",
        ca_bundle: ca_pem,
    };
    let err = client
        .post(&fail_ep, body.clone(), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("dial tcp"), "{err}");

    // 5. Total timeout bounds fallback connect + TLS + HTTP exchange.
    let slow_ep = Endpoint {
        addrs: &addrs,
        port: mock.port,
        server_name: "localhost",
        path: "/slow",
        ca_bundle: ca_pem,
    };
    let started = Instant::now();
    let err = client
        .post(&slow_ep, body, Duration::from_millis(250))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("deadline exceeded"),
        "expected deadline exceeded, got {err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "exchange exceeded timeout budget: {:?}",
        started.elapsed()
    );
}

/// Dual-stack `localhost` resolution for BOTH admission and CRD conversion
/// webhooks:
/// * `https://localhost:<port>` against a `127.0.0.1`-only listener succeeds
///   even when `localhost` resolves `::1` before `127.0.0.1`;
/// * when IPv6 loopback (`[::1]`) is available, `https://localhost:<port>`
///   against a `[::1]`-only listener and explicit `https://[::1]:<port>` also
///   succeed for admission and conversion webhooks;
/// * when `localhost` resolves to multiple addresses, a `dial_override` that
///   rewrites the first address to a refusing port and the second to the
///   serving webhook succeeds via fallback, while a `dial_override` rewriting
///   ANY candidate to a disallowed metadata IP fails closed before dialing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_stack_localhost_admission_and_conversion_fallback() {
    let p = pki();
    let ca = ca_b64(&p);
    let handler: Handler = Arc::new(|path, review| {
        if path == "/convert" {
            ok(converting(review))
        } else {
            ok(allow(review))
        }
    });

    // 1. Server listening ONLY on 127.0.0.1, reached via https://localhost:<port>.
    let v4_mock = serve_on(
        &p,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        Arc::clone(&handler),
    )
    .await;
    let api = Arc::new(pipeline(&p, v4_mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "v4-localhost",
        vec![webhook(
            "v4.example.com",
            url_client(&v4_mock, "/admit", &ca),
            &json!({}),
        )],
    )])
    .unwrap();
    assert_eq!(
        req(&api, Method::Post, CMS, &cm("v4-ok", &json!({})))
            .await
            .code,
        201
    );
    assert_eq!(v4_mock.count("/admit"), 1);

    let crd = crd_two_versions(
        ("dualstack.example.com", "widgets"),
        "Widget",
        &conversion_spec(&v4_mock, &ca),
    );
    assert_eq!(req(&api, Method::Post, CRDS, &crd).await.code, 201);
    let w = json!({"apiVersion": "dualstack.example.com/v1", "kind": "Widget",
                   "metadata": {"name": "w1", "namespace": "default"}, "spec": {"size": 7}});
    assert_eq!(
        req(
            &api,
            Method::Post,
            "/apis/dualstack.example.com/v1/namespaces/default/widgets",
            &w
        )
        .await
        .code,
        201
    );
    let r = req(
        &api,
        Method::Get,
        "/apis/dualstack.example.com/v2/namespaces/default/widgets/w1",
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["apiVersion"], "dualstack.example.com/v2");
    assert_eq!(r.body["spec"]["size"], 7);
    assert_eq!(v4_mock.count("/convert"), 1);

    // 2. If localhost resolves to >= 2 addresses (e.g. ::1 and 127.0.0.1),
    //    deterministically test BOTH:
    //    (a) first address rewritten to refusing port, second to serving mock
    //        -> admission + conversion succeed via fallback;
    //    (b) second address rewritten to disallowed metadata IP
    //        -> admission + conversion fail closed before dialing anything.
    let resolved_localhost: Vec<SocketAddr> = tokio::net::lookup_host(("localhost", v4_mock.port))
        .await
        .unwrap()
        .collect();
    let mut distinct_ips: Vec<IpAddr> = Vec::new();
    for addr in &resolved_localhost {
        if !distinct_ips.contains(&addr.ip()) {
            distinct_ips.push(addr.ip());
        }
    }
    if let [first_ip, second_ip, ..] = distinct_ips.as_slice() {
        let first_ip = *first_ip;
        let second_ip = *second_ip;
        let refusing_guard = RefusingAddr::bind_v4();
        let refusing = refusing_guard.addr;
        let serving = v4_mock.addr;
        let fallback_api = Arc::new(
            ApiPipeline::new(MvccCacher::new())
                .with_crds()
                .with_webhook_options(WebhookOptions {
                    client_identity: Some(ClientIdentity {
                        chain: vec![cert_of(&p.client)],
                        key: key_of(&p.client),
                    }),
                    dial_override: Some(Arc::new(move |a| {
                        if a.ip() == first_ip {
                            refusing
                        } else if a.ip() == second_ip {
                            serving
                        } else {
                            a
                        }
                    })),
                    allow_loopback_for_tests: true,
                }),
        );
        fallback_api.enable_conversion_webhooks().unwrap();
        fallback_api
            .set_validating_webhook_configurations(&[validating(
                "fb",
                vec![webhook(
                    "fb.example.com",
                    url_client(&v4_mock, "/fb-admit", &ca),
                    &json!({}),
                )],
            )])
            .unwrap();
        assert_eq!(
            req(&fallback_api, Method::Post, CMS, &cm("fb-cm", &json!({})))
                .await
                .code,
            201
        );
        assert_eq!(v4_mock.count("/fb-admit"), 1);

        let crd_fb = crd_two_versions(
            ("fb.example.com", "items"),
            "Item",
            &conversion_spec(&v4_mock, &ca),
        );
        assert_eq!(
            req(&fallback_api, Method::Post, CRDS, &crd_fb).await.code,
            201
        );
        let item = json!({"apiVersion": "fb.example.com/v1", "kind": "Item",
                          "metadata": {"name": "i1", "namespace": "default"}, "spec": {"size": 9}});
        assert_eq!(
            req(
                &fallback_api,
                Method::Post,
                "/apis/fb.example.com/v1/namespaces/default/items",
                &item
            )
            .await
            .code,
            201
        );
        let r = req(
            &fallback_api,
            Method::Get,
            "/apis/fb.example.com/v2/namespaces/default/items/i1",
            &Value::Null,
        )
        .await;
        assert_eq!(r.code, 200, "{}", r.body);
        assert_eq!(r.body["apiVersion"], "fb.example.com/v2");
        assert_eq!(r.body["spec"]["size"], 9);

        // Post-override destination policy: second candidate mapped to metadata IP
        // fails closed before dialing the first candidate.
        let calls_before = v4_mock.calls().len();
        let meta = SocketAddr::from((Ipv4Addr::new(169, 254, 169, 254), 443));
        let policy_api =
            Arc::new(
                ApiPipeline::new(MvccCacher::new())
                    .with_crds()
                    .with_webhook_options(WebhookOptions {
                        client_identity: Some(ClientIdentity {
                            chain: vec![cert_of(&p.client)],
                            key: key_of(&p.client),
                        }),
                        dial_override: Some(Arc::new(move |a| {
                            if a.ip() == second_ip { meta } else { serving }
                        })),
                        allow_loopback_for_tests: true,
                    }),
            );
        policy_api.enable_conversion_webhooks().unwrap();
        policy_api
            .set_validating_webhook_configurations(&[validating(
                "deny-meta",
                vec![webhook(
                    "deny-meta.example.com",
                    url_client(&v4_mock, "/blocked", &ca),
                    &json!({}),
                )],
            )])
            .unwrap();
        let r = req(&policy_api, Method::Post, CMS, &cm("blocked", &json!({}))).await;
        assert_eq!(r.code, 500, "{}", r.body);
        assert!(
            r.body["message"]
                .as_str()
                .unwrap()
                .contains("is not allowed"),
            "{}",
            r.body
        );
        assert_eq!(
            v4_mock.calls().len(),
            calls_before,
            "first candidate must not be dialed when a later candidate is disallowed"
        );

        let crd_blk = crd_two_versions(
            ("blk.example.com", "items"),
            "Item",
            &conversion_spec(&v4_mock, &ca),
        );
        assert_eq!(
            req(&policy_api, Method::Post, CRDS, &crd_blk).await.code,
            201
        );
        let item = json!({"apiVersion": "blk.example.com/v1", "kind": "Item",
                          "metadata": {"name": "b1", "namespace": "default"}, "spec": {"size": 3}});
        assert_eq!(
            req(
                &policy_api,
                Method::Post,
                "/apis/blk.example.com/v1/namespaces/default/items",
                &item
            )
            .await
            .code,
            201
        );
        let r = req(
            &policy_api,
            Method::Get,
            "/apis/blk.example.com/v2/namespaces/default/items/b1",
            &Value::Null,
        )
        .await;
        assert_eq!(r.code, 500, "{}", r.body);
        assert!(
            r.body["message"]
                .as_str()
                .unwrap()
                .contains("is not allowed"),
            "{}",
            r.body
        );
        assert_eq!(
            v4_mock.calls().len(),
            calls_before,
            "conversion webhook must not dial any address when any candidate is disallowed"
        );
    }

    // 3. Reverse direction (if IPv6 loopback is available on this host):
    //    server listening ONLY on [::1], reached via https://[::1]:<port> AND
    //    (when localhost resolves to ::1) via https://localhost:<port>.
    if let Ok(probe) = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await {
        drop(probe);
        let v6_mock = serve_on(
            &p,
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            Arc::clone(&handler),
        )
        .await;
        let v6_api = Arc::new(pipeline(&p, v6_mock.port, true));
        v6_api.enable_conversion_webhooks().unwrap();
        let v6_literal_client =
            json!({"url": format!("https://[::1]:{}/v6-literal", v6_mock.port), "caBundle": ca});
        v6_api
            .set_validating_webhook_configurations(&[validating(
                "v6-literal",
                vec![webhook("v6lit.example.com", v6_literal_client, &json!({}))],
            )])
            .unwrap();
        assert_eq!(
            req(&v6_api, Method::Post, CMS, &cm("v6-lit-cm", &json!({})))
                .await
                .code,
            201
        );
        assert_eq!(v6_mock.count("/v6-literal"), 1);

        if resolved_localhost.iter().any(SocketAddr::is_ipv6) {
            v6_api
                .set_validating_webhook_configurations(&[validating(
                    "v6-localhost",
                    vec![webhook(
                        "v6.example.com",
                        url_client(&v6_mock, "/v6-admit", &ca),
                        &json!({}),
                    )],
                )])
                .unwrap();
            assert_eq!(
                req(&v6_api, Method::Post, CMS, &cm("v6-ok", &json!({})))
                    .await
                    .code,
                201
            );
            assert_eq!(v6_mock.count("/v6-admit"), 1);

            let crd_v6 = crd_two_versions(
                ("v6.example.com", "widgets"),
                "Widget",
                &conversion_spec(&v6_mock, &ca),
            );
            assert_eq!(req(&v6_api, Method::Post, CRDS, &crd_v6).await.code, 201);
            let w6 = json!({"apiVersion": "v6.example.com/v1", "kind": "Widget",
                            "metadata": {"name": "w6", "namespace": "default"}, "spec": {"size": 11}});
            assert_eq!(
                req(
                    &v6_api,
                    Method::Post,
                    "/apis/v6.example.com/v1/namespaces/default/widgets",
                    &w6
                )
                .await
                .code,
                201
            );
            let r = req(
                &v6_api,
                Method::Get,
                "/apis/v6.example.com/v2/namespaces/default/widgets/w6",
                &Value::Null,
            )
            .await;
            assert_eq!(r.code, 200, "{}", r.body);
            assert_eq!(r.body["apiVersion"], "v6.example.com/v2");
            assert_eq!(r.body["spec"]["size"], 11);
            assert_eq!(v6_mock.count("/convert"), 1);
        }
    }
}

// ---------------------------------------------------------------------------
// admissionregistration.k8s.io/v1 REST storage
// ---------------------------------------------------------------------------

const AR: &str = "/apis/admissionregistration.k8s.io/v1";

/// `admissionregistration.k8s.io/v1` is served through REST: objects are
/// defaulted (`SetDefaults_*`), validated with the engine's own compile step
/// (`422` for configurations the engine would refuse) and generation
/// tracked; writes on them are exempt from webhooks and policies (upstream
/// `IsExemptAdmissionConfigurationResource`: a deny-everything policy can
/// still be removed); and the stored objects install through
/// [`ApiPipeline::install_stored_admission_config`], where an unusable
/// `caBundle` fails each call under `failurePolicy` (never trusted).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admissionregistration_rest_storage_and_exemption() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let vaps = format!("{AR}/validatingadmissionpolicies");
    let vapbs = format!("{AR}/validatingadmissionpolicybindings");
    let vwcs = format!("{AR}/validatingwebhookconfigurations");

    // Defaulting + generation on create.
    let deny_all = json!({
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "deny-all"},
        "spec": {
            "matchConstraints": {"resourceRules": [{"operations": ["*"], "apiGroups": ["*"],
                                                     "apiVersions": ["*"], "resources": ["*"]}]},
            "validations": [{"expression": "false", "message": "denied by deny-all"}]
        }
    });
    let pol = req(&api, Method::Post, &vaps, &deny_all).await;
    assert_eq!(pol.code, 201, "{}", pol.body);
    assert_eq!(pol.body["spec"]["failurePolicy"], "Fail");
    assert_eq!(
        pol.body["spec"]["matchConstraints"]["matchPolicy"],
        "Equivalent"
    );
    assert_eq!(
        pol.body["spec"]["matchConstraints"]["resourceRules"][0]["scope"],
        "*"
    );
    assert_eq!(pol.body["metadata"]["generation"], 1);
    let bind = req(
        &api,
        Method::Post,
        &vapbs,
        &json!({"apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": {"name": "deny-all-binding"},
                "spec": {"policyName": "deny-all", "validationActions": ["Deny"]}}),
    )
    .await;
    assert_eq!(bind.code, 201, "{}", bind.body);

    // Validation: what the engine refuses is never stored.
    let bad_cel = json!({
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "bad-cel"},
        "spec": {"matchConstraints": {"resourceRules": cm_rule()},
                 "validations": [{"expression": "object.data.("}]}
    });
    let r = req(&api, Method::Post, &vaps, &bad_cel).await;
    assert_eq!(r.code, 422, "{}", r.body);
    let mut no_side_effects = webhook(
        "deny.rk.example.com",
        json!({"url": "https://10.96.0.50/x", "caBundle": ca_b64(&p)}),
        &json!({}),
    );
    no_side_effects
        .as_object_mut()
        .unwrap()
        .remove("sideEffects");
    let short_name = webhook(
        "deny",
        json!({"url": "https://10.96.0.50/x", "caBundle": ca_b64(&p)}),
        &json!({}),
    );
    for (hook, field) in [
        (no_side_effects, "webhooks[0].sideEffects"),
        (short_name, "webhooks[0].name"),
    ] {
        let r = req(
            &api,
            Method::Post,
            &vwcs,
            &json!({"apiVersion": "admissionregistration.k8s.io/v1",
                    "kind": "ValidatingWebhookConfiguration",
                    "metadata": {"name": "bad"}, "webhooks": [hook]}),
        )
        .await;
        assert_eq!(r.code, 422, "{}", r.body);
        assert!(
            r.body["message"].as_str().unwrap().contains(field),
            "{}",
            r.body
        );
    }

    // A webhook with an EMPTY caBundle is stored (upstream API validation
    // does not parse it) and installed, but every call fails closed.
    let empty_ca = json!({
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
        "metadata": {"name": "empty-ca"},
        "webhooks": [webhook(
            "empty-ca.rk.example.com",
            json!({"url": format!("https://{SVC_IP}/x")}),
            &json!({"failurePolicy": "Fail"}),
        )]
    });
    let vwc = req(&api, Method::Post, &vwcs, &empty_ca).await;
    assert_eq!(vwc.code, 201, "{}", vwc.body);
    assert_eq!(vwc.body["webhooks"][0]["timeoutSeconds"], 5);
    assert_eq!(vwc.body["webhooks"][0]["matchPolicy"], "Equivalent");
    assert_eq!(vwc.body["webhooks"][0]["objectSelector"], json!({}));

    // Install what is stored: the deny-all policy now rejects configmaps.
    let stored = StoredAdmissionConfig {
        validating_policies: vec![decode(&pol.body)],
        validating_bindings: vec![decode(&bind.body)],
        ..StoredAdmissionConfig::default()
    };
    assert!(api.install_stored_admission_config(&stored).is_empty());
    let r = req(&api, Method::Post, CMS, &cm("x", &json!({}))).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("denied by deny-all"),
        "{}",
        r.body
    );

    // Upstream `policy/generic/plugin.go`: CEL policies DO apply to
    // ValidatingWebhookConfiguration / MutatingWebhookConfiguration (so
    // deny-all rejects patching `empty-ca`), while the 4 policy/binding
    // resources ARE exempt so the deny-all policy + binding can always be
    // removed.
    let denied_vwc = req(
        &api,
        Method::Patch,
        &format!("{vwcs}/empty-ca"),
        &json!({"metadata": {"labels": {"a": "b"}}}),
    )
    .await;
    assert_eq!(denied_vwc.code, 422, "{}", denied_vwc.body);
    assert!(
        denied_vwc.body["message"]
            .as_str()
            .unwrap()
            .contains("denied by deny-all"),
        "{}",
        denied_vwc.body
    );
    for path in [
        format!("{vapbs}/deny-all-binding"),
        format!("{vaps}/deny-all"),
    ] {
        let r = req(&api, Method::Delete, &path, &Value::Null).await;
        assert_eq!(r.code, 200, "{path}: {}", r.body);
    }

    // Uninstall deny-all: generation tracks `webhooks` changes only.
    assert!(
        api.install_stored_admission_config(&StoredAdmissionConfig::default())
            .is_empty()
    );
    let lbl = req(
        &api,
        Method::Patch,
        &format!("{vwcs}/empty-ca"),
        &json!({"metadata": {"labels": {"a": "b"}}}),
    )
    .await;
    assert_eq!(lbl.code, 200, "{}", lbl.body);
    assert_eq!(lbl.body["metadata"]["generation"], 1);
    let mut hooks = vwc.body["webhooks"].clone();
    hooks[0]["timeoutSeconds"] = json!(7);
    let upd = req(
        &api,
        Method::Patch,
        &format!("{vwcs}/empty-ca"),
        &json!({"webhooks": hooks}),
    )
    .await;
    assert_eq!(upd.code, 200, "{}", upd.body);
    assert_eq!(upd.body["metadata"]["generation"], 2);

    // The empty-caBundle webhook fails closed per call (Fail), not at install.
    let stored = StoredAdmissionConfig {
        validating_webhooks: vec![decode(&upd.body)],
        ..StoredAdmissionConfig::default()
    };
    assert!(api.install_stored_admission_config(&stored).is_empty());
    let r = req(&api, Method::Post, CMS, &cm("y", &json!({}))).await;
    assert_eq!(r.code, 500, "{}", r.body);
    let msg = r.body["message"].as_str().unwrap();
    assert!(
        msg.contains("failed calling webhook \"empty-ca.rk.example.com\"")
            && msg.contains("caBundle is empty"),
        "{msg}"
    );

    // Nothing stored: dynamic admission is inactive again.
    assert!(
        api.install_stored_admission_config(&StoredAdmissionConfig::default())
            .is_empty()
    );
    assert!(!api.admission_hooks().active());
    let r = req(&api, Method::Post, CMS, &cm("z", &json!({}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
}

async fn ssa_as(api: &ApiPipeline<MvccCacher>, id: &Identity, target: &str, body: &Value) -> Resp {
    let raw = serde_json::to_vec(body).unwrap();
    let reply = api
        .handle(&RestRequest {
            method: Method::Patch,
            target,
            accept: "application/json",
            content_type: "application/apply-patch+yaml",
            body: &raw,
            identity: id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    match reply {
        RestReply::Response(r) => Resp {
            code: r.code,
            body: serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            warnings: r.warnings,
        },
        _ => panic!("unexpected streaming reply"),
    }
}

/// P1-1 regression: writing VAP/MAP with `spec.paramKind` requires `get` on
/// the referenced parameter kind; writing VAPBinding/MAPBinding with
/// `spec.paramRef` requires `get` (when `name` is set) or `list` (when
/// `selector` is set) at the referenced scope — enforced across CREATE,
/// UPDATE, PATCH, and Server-Side Apply whenever `paramKind`, `paramRef`, or
/// `policyName` changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn param_read_authorization_on_policy_and_binding_writes() {
    struct ScopedAuthz;
    impl Authorizer for ScopedAuthz {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.identity.groups.iter().any(|g| g == "system:masters") {
                return Decision::Allow;
            }
            if a.api_group == "admissionregistration.k8s.io" {
                return Decision::Allow;
            }
            // `policy-writer` can ONLY `get` configmaps in namespace `team-a`
            // (NO secrets, NO cluster-wide configmaps, NO `list` on configmaps).
            if a.identity.username == "policy-writer"
                && a.api_group.is_empty()
                && a.resource == "configmaps"
                && a.namespace == "team-a"
                && a.verb == "get"
            {
                return Decision::Allow;
            }
            Decision::Deny(format!(
                "forbidden: {} cannot {} {} in ns {:?}",
                a.identity.username, a.verb, a.resource, a.namespace
            ))
        }
    }

    let api = ApiPipeline::new(MvccCacher::new()).with_authorizer(ScopedAuthz);
    let admin = Identity::new("system:admin").with_group("system:masters");
    let writer = Identity::new("policy-writer");
    let vaps = format!("{AR}/validatingadmissionpolicies");
    let vapbs = format!("{AR}/validatingadmissionpolicybindings");
    let maps = format!("{AR}/mutatingadmissionpolicies");
    let mapbs = format!("{AR}/mutatingadmissionpolicybindings");

    let vap_body = |name: &str, pk: Option<Value>| {
        let mut spec = json!({
            "matchConstraints": {"resourceRules": cm_rule()},
            "validations": [{"expression": "true"}]
        });
        if let Some(pk) = pk {
            spec["paramKind"] = pk;
        }
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": name},
            "spec": spec
        })
    };
    let map_body = |name: &str, pk: Option<Value>| {
        let mut spec = json!({
            "matchConstraints": {"resourceRules": cm_rule()},
            "reinvocationPolicy": "Never",
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": {"expression": "Object{}"}
            }]
        });
        if let Some(pk) = pk {
            spec["paramKind"] = pk;
        }
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicy",
            "metadata": {"name": name},
            "spec": spec
        })
    };

    // 1. Policy `paramKind`: unauthorized CREATE / UPDATE / PATCH / SSA -> 403.
    let secret_pk = json!({"apiVersion": "v1", "kind": "Secret"});
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Post,
            &vaps,
            &vap_body("p-sec", Some(secret_pk.clone()))
        )
        .await
        .code,
        403
    );
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Post,
            &maps,
            &map_body("m-sec", Some(secret_pk.clone()))
        )
        .await
        .code,
        403
    );
    assert_eq!(
        ssa_as(
            &api,
            &writer,
            &format!("{vaps}/p-sec-ssa?fieldManager=test"),
            &vap_body("p-sec-ssa", Some(secret_pk.clone())),
        )
        .await
        .code,
        403
    );

    // Writer creates VAP/MAP without paramKind (201), then tries to add
    // paramKind via PUT, PATCH, and SSA -> 403 on all three.
    let created_vap = req_as(
        &api,
        &writer,
        Method::Post,
        &vaps,
        &vap_body("p-plain", None),
    )
    .await;
    assert_eq!(created_vap.code, 201, "{}", created_vap.body);
    let mut put_vap = created_vap.body.clone();
    put_vap["spec"]["paramKind"] = secret_pk.clone();
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Put,
            &format!("{vaps}/p-plain"),
            &put_vap
        )
        .await
        .code,
        403
    );
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Patch,
            &format!("{vaps}/p-plain"),
            &json!({"spec": {"paramKind": secret_pk}})
        )
        .await
        .code,
        403
    );
    assert_eq!(
        ssa_as(
            &api,
            &writer,
            &format!("{vaps}/p-plain?fieldManager=test&force=true"),
            &vap_body("p-plain", Some(secret_pk.clone())),
        )
        .await
        .code,
        403
    );

    let created_map = req_as(
        &api,
        &writer,
        Method::Post,
        &maps,
        &map_body("m-plain", None),
    )
    .await;
    assert_eq!(created_map.code, 201, "{}", created_map.body);
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Patch,
            &format!("{maps}/m-plain"),
            &json!({"spec": {"paramKind": secret_pk}})
        )
        .await
        .code,
        403
    );

    // Admin creates policies with paramKind Secret and ConfigMap.
    let cm_pk = json!({"apiVersion": "v1", "kind": "ConfigMap"});
    assert_eq!(
        req_as(
            &api,
            &admin,
            Method::Post,
            &vaps,
            &vap_body("pol-secret", Some(secret_pk.clone()))
        )
        .await
        .code,
        201
    );
    assert_eq!(
        req_as(
            &api,
            &admin,
            Method::Post,
            &vaps,
            &vap_body("pol-cm", Some(cm_pk.clone()))
        )
        .await
        .code,
        201
    );
    assert_eq!(
        req_as(
            &api,
            &admin,
            Method::Post,
            &maps,
            &map_body("mpol-secret", Some(secret_pk))
        )
        .await
        .code,
        201
    );
    assert_eq!(
        req_as(
            &api,
            &admin,
            Method::Post,
            &maps,
            &map_body("mpol-cm", Some(cm_pk))
        )
        .await
        .code,
        201
    );

    // Unchanged `paramKind` update by writer succeeds (label-only patch).
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Patch,
            &format!("{vaps}/pol-secret"),
            &json!({"metadata": {"labels": {"touched": "yes"}}})
        )
        .await
        .code,
        200
    );

    // 2. Binding `paramRef`: unauthorized CREATE -> 403 (wrong resource,
    //    wrong namespace, cluster-wide omitted namespace, or selector without
    //    `list` permission).
    let vapb_body = |name: &str, policy: &str, pr: Value| {
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": name},
            "spec": {"policyName": policy, "validationActions": ["Deny"], "paramRef": pr}
        })
    };
    let mapb_body = |name: &str, policy: &str, pr: Value| {
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicyBinding",
            "metadata": {"name": name},
            "spec": {"policyName": policy, "paramRef": pr}
        })
    };
    for bad in [
        vapb_body(
            "b-sec",
            "pol-secret",
            json!({"name": "s1", "namespace": "team-a"}),
        ),
        vapb_body(
            "b-ns",
            "pol-cm",
            json!({"name": "c1", "namespace": "team-b"}),
        ),
        vapb_body("b-allns", "pol-cm", json!({"name": "c1"})),
        vapb_body(
            "b-sel",
            "pol-cm",
            json!({"namespace": "team-a", "selector": {"matchLabels": {"a": "b"}}}),
        ),
    ] {
        assert_eq!(
            req_as(&api, &writer, Method::Post, &vapbs, &bad).await.code,
            403,
            "expected 403 for {bad}"
        );
    }
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Post,
            &mapbs,
            &mapb_body(
                "mb-sec",
                "mpol-secret",
                json!({"name": "s1", "namespace": "team-a"})
            ),
        )
        .await
        .code,
        403
    );

    // Authorized binding CREATE (`get` configmaps in `team-a`) succeeds!
    let ok_bind = req_as(
        &api,
        &writer,
        Method::Post,
        &vapbs,
        &vapb_body(
            "b-ok",
            "pol-cm",
            json!({"name": "c1", "namespace": "team-a"}),
        ),
    )
    .await;
    assert_eq!(ok_bind.code, 201, "{}", ok_bind.body);

    // Switching `policyName` to `pol-secret` (keeping `paramRef` unchanged!)
    // must be rejected with 403 on PUT, PATCH, and SSA.
    let mut put_bind = ok_bind.body.clone();
    put_bind["spec"]["policyName"] = json!("pol-secret");
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Put,
            &format!("{vapbs}/b-ok"),
            &put_bind
        )
        .await
        .code,
        403
    );
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Patch,
            &format!("{vapbs}/b-ok"),
            &json!({"spec": {"policyName": "pol-secret"}})
        )
        .await
        .code,
        403
    );
    assert_eq!(
        ssa_as(
            &api,
            &writer,
            &format!("{vapbs}/b-ok?fieldManager=test&force=true"),
            &vapb_body(
                "b-ok",
                "pol-secret",
                json!({"name": "c1", "namespace": "team-a"})
            ),
        )
        .await
        .code,
        403
    );

    // Changing `paramRef` to an unauthorized namespace or to `selector` -> 403.
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Patch,
            &format!("{vapbs}/b-ok"),
            &json!({"spec": {"paramRef": {"name": "c1", "namespace": "team-b"}}})
        )
        .await
        .code,
        403
    );
    assert_eq!(
        ssa_as(
            &api,
            &writer,
            &format!("{vapbs}/b-ok?fieldManager=test&force=true"),
            &vapb_body(
                "b-ok",
                "pol-cm",
                json!({"namespace": "team-a", "selector": {"matchLabels": {"a": "b"}}}),
            ),
        )
        .await
        .code,
        403
    );

    // Same for MutatingAdmissionPolicyBinding: create authorized, then
    // switching `policyName` to `mpol-secret` -> 403.
    let ok_mbind = req_as(
        &api,
        &writer,
        Method::Post,
        &mapbs,
        &mapb_body(
            "mb-ok",
            "mpol-cm",
            json!({"name": "c1", "namespace": "team-a"}),
        ),
    )
    .await;
    assert_eq!(ok_mbind.code, 201, "{}", ok_mbind.body);
    assert_eq!(
        req_as(
            &api,
            &writer,
            Method::Patch,
            &format!("{mapbs}/mb-ok"),
            &json!({"spec": {"policyName": "mpol-secret"}})
        )
        .await
        .code,
        403
    );
}

/// P1-2 regression: VAP/MAP protect `ValidatingWebhookConfiguration` and
/// `MutatingWebhookConfiguration` across CREATE, UPDATE, and DELETE, while
/// stored webhooks continue to exempt all 6 admissionregistration resources.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cel_policy_protects_webhook_configurations_while_webhooks_stay_exempt() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let vwcs = format!("{AR}/validatingwebhookconfigurations");
    let vaps = format!("{AR}/validatingadmissionpolicies");
    let vapbs = format!("{AR}/validatingadmissionpolicybindings");

    let require_label: ValidatingAdmissionPolicy = decode(&json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "require-approved-vwc"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "operations": ["CREATE", "UPDATE"],
                    "apiGroups": ["admissionregistration.k8s.io"],
                    "apiVersions": ["v1"],
                    "resources": ["validatingwebhookconfigurations"]
                }]
            },
            "validations": [{
                "expression": "has(object.metadata.labels) && 'approved' in object.metadata.labels && object.metadata.labels['approved'] == 'true'",
                "message": "webhook config requires label approved=true"
            }]
        }
    }));
    let block_delete: ValidatingAdmissionPolicy = decode(&json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "protect-vwc-delete"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "operations": ["DELETE"],
                    "apiGroups": ["admissionregistration.k8s.io"],
                    "apiVersions": ["v1"],
                    "resources": ["validatingwebhookconfigurations"]
                }]
            },
            "validations": [{
                "expression": "!(has(oldObject.metadata.labels) && 'protected' in oldObject.metadata.labels)",
                "message": "protected webhook config cannot be deleted"
            }]
        }
    }));
    let b1: ValidatingAdmissionPolicyBinding = decode(&json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "require-approved-vwc-b"},
        "spec": {"policyName": "require-approved-vwc", "validationActions": ["Deny"]}
    }));
    let b2: ValidatingAdmissionPolicyBinding = decode(&json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "protect-vwc-delete-b"},
        "spec": {"policyName": "protect-vwc-delete", "validationActions": ["Deny"]}
    }));
    // Also install a broken Fail-closed webhook matching `*/*` to prove
    // webhooks STILL exempt all 6 admissionregistration resources.
    let broken_wh: ValidatingWebhookConfiguration = decode(&json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingWebhookConfiguration",
        "metadata": {"name": "broken-star"},
        "webhooks": [webhook(
            "broken.rk.example.com",
            json!({"url": format!("https://{SVC_IP}/x")}),
            &json!({
                "failurePolicy": "Fail",
                "rules": [{"operations": ["*"], "apiGroups": ["*"], "apiVersions": ["*"], "resources": ["*"]}]
            }),
        )]
    }));
    let stored = StoredAdmissionConfig {
        validating_webhooks: vec![broken_wh],
        validating_policies: vec![require_label, block_delete],
        validating_bindings: vec![b1, b2],
        ..StoredAdmissionConfig::default()
    };
    assert!(api.install_stored_admission_config(&stored).is_empty());

    let mk_vwc = |name: &str, labels: Value| {
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": name, "labels": labels},
            "webhooks": [webhook(
                "target.rk.example.com",
                json!({"url": format!("https://{SVC_IP}/x"), "caBundle": ca_b64(&p)}),
                &json!({}),
            )]
        })
    };

    // Unlabeled ValidatingWebhookConfiguration rejected by VAP!
    let r = req(&api, Method::Post, &vwcs, &mk_vwc("unlabeled", json!({}))).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("webhook config requires label approved=true"),
        "{}",
        r.body
    );

    // Labeled ValidatingWebhookConfiguration succeeds (and broken webhook did
    // NOT block it because webhooks exempt all 6 admissionregistration kinds!).
    let r = req(
        &api,
        Method::Post,
        &vwcs,
        &mk_vwc("labeled", json!({"approved": "true", "protected": "yes"})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);

    // Removing the required label via PATCH is rejected by VAP.
    let r = req(
        &api,
        Method::Patch,
        &format!("{vwcs}/labeled"),
        &json!({"metadata": {"labels": {"approved": null}}}),
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);

    // DELETE of protected ValidatingWebhookConfiguration is rejected by VAP!
    let r = req(
        &api,
        Method::Delete,
        &format!("{vwcs}/labeled"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("protected webhook config cannot be deleted"),
        "{}",
        r.body
    );

    // Meanwhile, writing a policy/binding still succeeds (exempt from both
    // webhooks and policies).
    let r = req(
        &api,
        Method::Post,
        &vaps,
        &json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "exempt-pol"},
            "spec": {"matchConstraints": {"resourceRules": cm_rule()}, "validations": [{"expression": "true"}]}
        }),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let r = req(
        &api,
        Method::Post,
        &vapbs,
        &json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": "exempt-bind"},
            "spec": {"policyName": "exempt-pol", "validationActions": ["Deny"]}
        }),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
}

/// P1-3 regression: invalid match rules (`operations: ["CRETAE"]`, invalid
/// scopes, bad resource wildcards, invalid selectors) are rejected with
/// field-specific 422 Invalid on CREATE and UPDATE across all 6 kinds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_match_rules_rejected_with_422() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let vwcs = format!("{AR}/validatingwebhookconfigurations");
    let mwcs = format!("{AR}/mutatingwebhookconfigurations");
    let vaps = format!("{AR}/validatingadmissionpolicies");
    let vapbs = format!("{AR}/validatingadmissionpolicybindings");
    let maps = format!("{AR}/mutatingadmissionpolicies");
    let mapbs = format!("{AR}/mutatingadmissionpolicybindings");

    let bad_rules = [
        (
            json!({"operations": ["CRETAE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}),
            "operations[0]",
        ),
        (
            json!({"operations": ["*", "CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]}),
            "operations",
        ),
        (
            json!({"operations": ["CREATE"], "apiGroups": ["*", "apps"], "apiVersions": ["v1"], "resources": ["configmaps"]}),
            "apiGroups",
        ),
        (
            json!({"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["*", "v1"], "resources": ["configmaps"]}),
            "apiVersions",
        ),
        (
            json!({"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["*/*", "configmaps"]}),
            "resources",
        ),
        (
            json!({"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["pod*"]}),
            "resources[0]",
        ),
        (
            json!({"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"], "scope": "Bogus"}),
            "scope",
        ),
    ];

    for (rule, field) in &bad_rules {
        let vwc_body = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": "bad-rule-vwc"},
            "webhooks": [webhook(
                "bad.rk.example.com",
                json!({"url": format!("https://{SVC_IP}/x"), "caBundle": ca_b64(&p)}),
                &json!({"rules": [rule]}),
            )]
        });
        let r = req(&api, Method::Post, &vwcs, &vwc_body).await;
        assert_eq!(r.code, 422, "VWC {rule}: {}", r.body);
        assert!(
            r.body["message"].as_str().unwrap().contains(field),
            "expected {field} in {}",
            r.body
        );

        let vap_body = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "bad-rule-vap"},
            "spec": {
                "matchConstraints": {"resourceRules": [rule]},
                "validations": [{"expression": "true"}]
            }
        });
        let r = req(&api, Method::Post, &vaps, &vap_body).await;
        assert_eq!(r.code, 422, "VAP {rule}: {}", r.body);
        assert!(
            r.body["message"].as_str().unwrap().contains(field),
            "expected {field} in {}",
            r.body
        );
    }

    // Also verify MWC, MAP, VAPBinding, and MAPBinding reject `operations: ["CRETAE"]`
    // and invalid label selectors, plus UPDATE rejection.
    let cretae = json!({"operations": ["CRETAE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["configmaps"]});
    assert_eq!(
        req(
            &api,
            Method::Post,
            &mwcs,
            &json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingWebhookConfiguration",
                "metadata": {"name": "bad-mwc"},
                "webhooks": [webhook(
                    "bad.rk.example.com",
                    json!({"url": format!("https://{SVC_IP}/x"), "caBundle": ca_b64(&p)}),
                    &json!({"rules": [cretae]}),
                )]
            })
        )
        .await
        .code,
        422
    );
    assert_eq!(
        req(
            &api,
            Method::Post,
            &maps,
            &json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingAdmissionPolicy",
                "metadata": {"name": "bad-map"},
                "spec": {
                    "matchConstraints": {"resourceRules": [cretae]},
                    "reinvocationPolicy": "Never",
                    "mutations": [{"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": "Object{}"}}]
                }
            })
        )
        .await
        .code,
        422
    );
    assert_eq!(
        req(
            &api,
            Method::Post,
            &vapbs,
            &json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": {"name": "bad-vapb"},
                "spec": {
                    "policyName": "p",
                    "validationActions": ["Deny"],
                    "matchResources": {"resourceRules": [cretae]}
                }
            })
        )
        .await
        .code,
        422
    );
    assert_eq!(
        req(
            &api,
            Method::Post,
            &mapbs,
            &json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingAdmissionPolicyBinding",
                "metadata": {"name": "bad-mapb"},
                "spec": {
                    "policyName": "p",
                    "matchResources": {
                        "namespaceSelector": {"matchExpressions": [{"key": "a", "operator": "InvalidOp", "values": ["b"]}]}
                    }
                }
            })
        )
        .await
        .code,
        422
    );

    // UPDATE with invalid rule rejected with 422.
    let ok_vap = req(
        &api,
        Method::Post,
        &vaps,
        &json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "upd-vap"},
            "spec": {"matchConstraints": {"resourceRules": cm_rule()}, "validations": [{"expression": "true"}]}
        }),
    )
    .await;
    assert_eq!(ok_vap.code, 201, "{}", ok_vap.body);
    let mut bad_upd = ok_vap.body.clone();
    bad_upd["spec"]["matchConstraints"]["resourceRules"][0]["operations"] = json!(["CRETAE"]);
    let r = req(&api, Method::Put, &format!("{vaps}/upd-vap"), &bad_upd).await;
    assert_eq!(r.code, 422, "{}", r.body);
}

/// P1-4 regression: CEL expressions with wrong result type (`expression: "42"`,
/// non-string `messageExpression`, non-bool `matchConditions`, scalar MAP
/// mutations) and invalid `auditAnnotations` expressions are rejected with 422
/// at CREATE and UPDATE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cel_wrong_result_type_and_invalid_audit_annotations_rejected_with_422() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let vaps = format!("{AR}/validatingadmissionpolicies");
    let maps = format!("{AR}/mutatingadmissionpolicies");
    let vwcs = format!("{AR}/validatingwebhookconfigurations");

    let bad_vaps = [
        (
            "non-bool-int",
            json!({
                "matchConstraints": {"resourceRules": cm_rule()},
                "validations": [{"expression": "42"}]
            }),
            "validations[0].expression",
        ),
        (
            "non-bool-str",
            json!({
                "matchConstraints": {"resourceRules": cm_rule()},
                "validations": [{"expression": "'hello'"}]
            }),
            "validations[0].expression",
        ),
        (
            "non-string-msg",
            json!({
                "matchConstraints": {"resourceRules": cm_rule()},
                "validations": [{"expression": "true", "messageExpression": "42"}]
            }),
            "validations[0].messageExpression",
        ),
        (
            "non-bool-mc",
            json!({
                "matchConstraints": {"resourceRules": cm_rule()},
                "matchConditions": [{"name": "c", "expression": "42"}],
                "validations": [{"expression": "true"}]
            }),
            "matchConditions[0].expression",
        ),
        (
            "syntax-audit",
            json!({
                "matchConstraints": {"resourceRules": cm_rule()},
                "validations": [{"expression": "true"}],
                "auditAnnotations": [{"key": "k", "valueExpression": "object.data.("}]
            }),
            "auditAnnotations[0].valueExpression",
        ),
        (
            "non-string-audit",
            json!({
                "matchConstraints": {"resourceRules": cm_rule()},
                "validations": [{"expression": "true"}],
                "auditAnnotations": [{"key": "k", "valueExpression": "42"}]
            }),
            "auditAnnotations[0].valueExpression",
        ),
    ];

    for (name, spec, want_field) in &bad_vaps {
        let body = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": name},
            "spec": spec
        });
        let r = req(&api, Method::Post, &vaps, &body).await;
        assert_eq!(r.code, 422, "{name}: {}", r.body);
        assert!(
            r.body["message"].as_str().unwrap().contains(want_field),
            "{name}: expected {want_field} in {}",
            r.body
        );
    }

    // UPDATE to `expression: "42"` or invalid `auditAnnotations` -> 422.
    let ok_vap = req(
        &api,
        Method::Post,
        &vaps,
        &json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "good-vap"},
            "spec": {
                "matchConstraints": {"resourceRules": cm_rule()},
                "validations": [{"expression": "true"}]
            }
        }),
    )
    .await;
    assert_eq!(ok_vap.code, 201, "{}", ok_vap.body);
    let mut bad_upd = ok_vap.body.clone();
    bad_upd["spec"]["validations"][0]["expression"] = json!("42");
    assert_eq!(
        req(&api, Method::Put, &format!("{vaps}/good-vap"), &bad_upd)
            .await
            .code,
        422
    );
    let mut bad_audit_upd = ok_vap.body.clone();
    bad_audit_upd["spec"]["auditAnnotations"] =
        json!([{"key": "k", "valueExpression": "object.data.("}]);
    assert_eq!(
        req(
            &api,
            Method::Put,
            &format!("{vaps}/good-vap"),
            &bad_audit_upd
        )
        .await
        .code,
        422
    );

    // Webhook matchConditions non-bool -> 422.
    let r = req(
        &api,
        Method::Post,
        &vwcs,
        &json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": "bad-mc-vwc"},
            "webhooks": [webhook(
                "mc.rk.example.com",
                json!({"url": format!("https://{SVC_IP}/x"), "caBundle": ca_b64(&p)}),
                &json!({"matchConditions": [{"name": "c", "expression": "42"}]}),
            )]
        }),
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);

    // MAP non-object ApplyConfiguration and non-list JSONPatch -> 422.
    for mutation in [
        json!({"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": "42"}}),
        json!({"patchType": "JSONPatch", "jsonPatch": {"expression": "42"}}),
    ] {
        let r = req(
            &api,
            Method::Post,
            &maps,
            &json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingAdmissionPolicy",
                "metadata": {"name": "bad-map-type"},
                "spec": {
                    "matchConstraints": {"resourceRules": cm_rule()},
                    "reinvocationPolicy": "Never",
                    "mutations": [mutation]
                }
            }),
        )
        .await;
        assert_eq!(r.code, 422, "{mutation}: {}", r.body);
    }
}

/// P1-5 regression: all 6 admissionregistration resources disallow
/// unconditional PUT (`uu = false`): versionless PUT returns 422 Invalid and
/// stale `resourceVersion` PUT returns 409 Conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admissionregistration_disallows_unconditional_put() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let hook = webhook(
        "uu.rk.example.com",
        json!({"url": format!("https://{SVC_IP}/x"), "caBundle": ca_b64(&p)}),
        &json!({}),
    );
    let cases = [
        (
            "mutatingwebhookconfigurations",
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingWebhookConfiguration",
                "metadata": {"name": "uu-mwc"},
                "webhooks": [hook.clone()]
            }),
        ),
        (
            "validatingwebhookconfigurations",
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": {"name": "uu-vwc"},
                "webhooks": [hook]
            }),
        ),
        (
            "validatingadmissionpolicies",
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicy",
                "metadata": {"name": "uu-vap"},
                "spec": {"matchConstraints": {"resourceRules": cm_rule()}, "validations": [{"expression": "true"}]}
            }),
        ),
        (
            "validatingadmissionpolicybindings",
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": {"name": "uu-vapb"},
                "spec": {"policyName": "uu-vap", "validationActions": ["Deny"]}
            }),
        ),
        (
            "mutatingadmissionpolicies",
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingAdmissionPolicy",
                "metadata": {"name": "uu-map"},
                "spec": {
                    "matchConstraints": {"resourceRules": cm_rule()},
                    "reinvocationPolicy": "Never",
                    "mutations": [{"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": "Object{}"}}]
                }
            }),
        ),
        (
            "mutatingadmissionpolicybindings",
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingAdmissionPolicyBinding",
                "metadata": {"name": "uu-mapb"},
                "spec": {"policyName": "uu-map"}
            }),
        ),
    ];

    for (res, body) in cases {
        let name = body["metadata"]["name"].as_str().unwrap();
        let col = format!("{AR}/{res}");
        let item = format!("{col}/{name}");
        let created = req(&api, Method::Post, &col, &body).await;
        assert_eq!(created.code, 201, "{res}: {}", created.body);
        let rv1 = created.body["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_owned();

        // Versionless PUT -> 422 Invalid.
        let mut no_rv = created.body.clone();
        no_rv["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("resourceVersion");
        no_rv["metadata"]["labels"] = json!({"step": "no-rv"});
        let r = req(&api, Method::Put, &item, &no_rv).await;
        assert_eq!(r.code, 422, "{res} versionless PUT: {}", r.body);

        // Matching resourceVersion PUT -> 200 OK.
        let mut good_put = created.body.clone();
        good_put["metadata"]["labels"] = json!({"step": "v2"});
        let r = req(&api, Method::Put, &item, &good_put).await;
        assert_eq!(r.code, 200, "{res} versioned PUT: {}", r.body);

        // Stale resourceVersion PUT -> 409 Conflict.
        let mut stale_put = created.body.clone();
        stale_put["metadata"]["resourceVersion"] = json!(rv1);
        stale_put["metadata"]["labels"] = json!({"step": "stale"});
        let r = req(&api, Method::Put, &item, &stale_put).await;
        assert_eq!(r.code, 409, "{res} stale PUT: {}", r.body);
    }
}
