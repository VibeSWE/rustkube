//! Build-graph node `rk-apiserver-aggregation` through the shipped server:
//! `apiregistration.k8s.io/v1` is served and discovered, local `APIService`s
//! are registered `Available=True`, `kube-system/extension-apiserver-authentication`
//! publishes the persistent cluster CA (`client-ca-file`) and front-proxy CA
//! (`requestheader-client-ca-file`), and a real HTTPS extension API server
//! registered through a selectorless `Service` + hand-written `Endpoints` +
//! `APIService` (TLS verified against `caBundle`) flips `Available=True`, is
//! merged into `/apis`, receives proxied requests over mTLS with the
//! `front-proxy-client` certificate and `X-Remote-User` / `X-Remote-Group`, and
//! flips `Available=False` (requests `503`) once its endpoints disappear.
//!
//! Astra R1 regressions: every caller `X-Remote-*` header is stripped, an
//! `insecureSkipTLSVerify: true` `APIService` is never dialed by default,
//! and `/readyz` (startup) waits for the local aggregation bootstrap and the
//! ConfigMap — never for slow remote `APIService` probes.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;

use super::{raw_https_exchange, raw_https_post_json};
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};

const GROUP: &str = "wardle.example.com";
const VERSION: &str = "v1alpha1";
const APISERVICE: &str = "v1alpha1.wardle.example.com";
const NS: &str = "wardle";
const SVC: &str = "api";

/// One request the mock extension API server saw.
#[derive(Clone, Debug)]
struct Seen {
    path: String,
    client_cn: String,
    user: String,
    groups: Vec<String>,
    /// Every `x-remote-*` header name received.
    remote_headers: Vec<String>,
}

/// A mock extension API server: address, CA PEM, requests seen and TCP
/// connections accepted (a TLS handshake needs one).
struct Extension {
    addr: SocketAddr,
    ca_pem: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    accepted: Arc<AtomicUsize>,
}

/// A non-loopback local address the aggregator may dial (it never dials
/// loopback / link-local); `None` on a host without one.
fn routable_local_ip() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // TEST-NET-1: `connect` only picks the outgoing interface, nothing is sent.
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    rk_apiserver::aggregation::dialable_ip(ip).then_some(ip)
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [
            c.first().copied().unwrap_or(0),
            c.get(1).copied().unwrap_or(0),
            c.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(T[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Starts a mock extension API server on `ip`: TLS for
/// `api.wardle.svc` (signed by its own CA), client certificates required and
/// verified against `front_proxy_ca_pem`.
async fn start_extension(ip: IpAddr, front_proxy_ca_pem: &str) -> Extension {
    let ca = ClusterCa::generate(
        &CaBootstrapConfig {
            common_name: "wardle-ca".to_owned(),
            organization: None,
            ..CaBootstrapConfig::default()
        },
        &SystemClock,
    )
    .unwrap();
    let leaf = ca
        .sign_leaf(
            &LeafCertSpec::server("api", vec![format!("{SVC}.{NS}.svc")], Vec::new()),
            &SystemClock,
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(front_proxy_ca_pem, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(leaf.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let seen_srv = Arc::clone(&seen);
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let seen = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let client_cn = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|d| rk_authn::parse_certificate(d.as_ref()).ok())
                    .and_then(|p| p.subject_cn)
                    .unwrap_or_default();
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    let client_cn = client_cn.clone();
                    async move {
                        let h = |n: &str| -> Vec<String> {
                            req.headers()
                                .get_all(n)
                                .iter()
                                .filter_map(|v| v.to_str().ok().map(str::to_owned))
                                .collect()
                        };
                        let path = req.uri().path().to_owned();
                        let remote_headers = req
                            .headers()
                            .keys()
                            .map(|k| k.as_str().to_owned())
                            .filter(|k| k.starts_with("x-remote-"))
                            .collect();
                        seen.lock().unwrap().push(Seen {
                            path: path.clone(),
                            client_cn,
                            user: h("x-remote-user").join(","),
                            groups: h("x-remote-group"),
                            remote_headers,
                        });
                        let (code, body) = if path == format!("/apis/{GROUP}/{VERSION}") {
                            (
                                200,
                                format!(
                                    r#"{{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"{GROUP}/{VERSION}","resources":[{{"name":"flunders","singularName":"flunder","namespaced":true,"kind":"Flunder","verbs":["get","list"]}}]}}"#
                                ),
                            )
                        } else if path.ends_with("/flunders") {
                            (
                                200,
                                format!(
                                    r#"{{"kind":"FlunderList","apiVersion":"{GROUP}/{VERSION}","metadata":{{}},"items":[{{"metadata":{{"name":"from-extension"}}}}]}}"#
                                ),
                            )
                        } else if path == "/apis/metrics.k8s.io/v1beta1" {
                            (
                                200,
                                r#"{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"metrics.k8s.io/v1beta1","resources":[{"name":"pods","singularName":"","namespaced":true,"kind":"PodMetrics","verbs":["get","list"]}]}"#.to_owned(),
                            )
                        } else if path == "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods/p1"
                        {
                            (
                                200,
                                r#"{"kind":"PodMetrics","apiVersion":"metrics.k8s.io/v1beta1","metadata":{"name":"p1","namespace":"default"},"containers":[]}"#.to_owned(),
                            )
                        } else if path == "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods" {
                            (
                                200,
                                r#"{"kind":"PodMetricsList","apiVersion":"metrics.k8s.io/v1beta1","metadata":{},"items":[{"metadata":{"name":"p1","namespace":"default"},"containers":[]}]}"#.to_owned(),
                            )
                        } else {
                            (404, r#"{"kind":"Status","apiVersion":"v1","status":"Failure","code":404}"#.to_owned())
                        };
                        let mut resp = Response::new(Full::new(Bytes::from(body)));
                        *resp.status_mut() = http::StatusCode::from_u16(code).unwrap();
                        resp.headers_mut().insert(
                            http::header::CONTENT_TYPE,
                            http::HeaderValue::from_static("application/json"),
                        );
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _served = AutoBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Extension {
        addr,
        ca_pem: ca.cert_pem().to_owned(),
        seen,
        accepted,
    }
}

/// The `Available` condition message of `name`.
async fn available_message(addr: SocketAddr, ca: &str, admin: (&str, &str), name: &str) -> String {
    let (_, v) = get_json(
        addr,
        ca,
        admin,
        &format!("/apis/apiregistration.k8s.io/v1/apiservices/{name}"),
    )
    .await;
    v["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["type"] == "Available")
        .and_then(|c| c["message"].as_str())
        .unwrap_or_default()
        .to_owned()
}

/// The `Available` condition `(status, reason)` of `name`.
async fn available(
    addr: SocketAddr,
    ca: &str,
    admin: (&str, &str),
    name: &str,
) -> (String, String) {
    let (code, _, body) = raw_https_exchange(
        addr,
        "GET",
        &format!("/apis/apiregistration.k8s.io/v1/apiservices/{name}"),
        ca,
        Some(admin),
        &[("accept", "application/json")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let v: Value = serde_json::from_slice(&body).unwrap();
    v["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["type"] == "Available")
        .map_or_else(
            || (String::new(), String::new()),
            |c| {
                (
                    c["status"].as_str().unwrap_or("").to_owned(),
                    c["reason"].as_str().unwrap_or("").to_owned(),
                )
            },
        )
}

async fn wait_available(
    addr: SocketAddr,
    ca: &str,
    admin: (&str, &str),
    name: &str,
    want: &str,
) -> (String, String) {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let got = available(addr, ca, admin, name).await;
        if got.0 == want {
            return got;
        }
        assert!(
            Instant::now() < deadline,
            "{name} never became Available={want}: {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn get_json(addr: SocketAddr, ca: &str, admin: (&str, &str), path: &str) -> (u16, Value) {
    let (code, _, body) = raw_https_exchange(
        addr,
        "GET",
        path,
        ca,
        Some(admin),
        &[("accept", "application/json")],
    )
    .await
    .unwrap();
    (code, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn apiregistration_served_with_extension_auth_configmap_and_remote_proxy() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "aggregation-node".to_owned();
    let handle = SingleNodeServer::start(cfg.clone()).await.unwrap();
    let addr = handle.local_addr();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let ca = kc.ca_cert_pem.clone();
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // Discovery: legacy `/apis` and the group-version itself.
    let (code, apis) = get_json(addr, &ca, admin, "/apis").await;
    assert_eq!(code, 200);
    let groups: Vec<&str> = apis["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    assert!(groups.contains(&"apiregistration.k8s.io"), "{groups:?}");
    let (code, rl) = get_json(addr, &ca, admin, "/apis/apiregistration.k8s.io/v1").await;
    assert_eq!(code, 200);
    assert!(
        rl["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "apiservices"),
        "{rl}"
    );

    // Local APIServices are registered (before `/readyz` flipped) and
    // `Available=True` / `Local`.
    let (code, list) = get_json(
        addr,
        &ca,
        admin,
        "/apis/apiregistration.k8s.io/v1/apiservices",
    )
    .await;
    assert_eq!(code, 200);
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["metadata"]["name"].as_str())
        .collect();
    for want in ["v1.", "v1.apps", "v1.apiregistration.k8s.io"] {
        assert!(
            names.contains(&want),
            "missing APIService {want}: {names:?}"
        );
    }
    assert_eq!(
        available(addr, &ca, admin, "v1.apps").await,
        ("True".to_owned(), "Local".to_owned())
    );

    // `kube-system/extension-apiserver-authentication`: the persistent cluster
    // CA and front-proxy CA, and the front-proxy header protocol.
    let fp_ca = handle.pki().front_proxy_ca_pem().to_owned();
    assert!(fp_ca.starts_with("-----BEGIN CERTIFICATE-----"));
    assert_ne!(
        fp_ca, ca,
        "front-proxy CA must be separate from the cluster CA"
    );
    let (code, cm) = get_json(
        addr,
        &ca,
        admin,
        "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication",
    )
    .await;
    assert_eq!(code, 200, "{cm}");
    let d = &cm["data"];
    assert_eq!(d["client-ca-file"].as_str(), Some(ca.as_str()));
    assert_eq!(
        d["requestheader-client-ca-file"].as_str(),
        Some(fp_ca.as_str())
    );
    assert_eq!(d["requestheader-allowed-names"], "[\"front-proxy-client\"]");
    assert_eq!(d["requestheader-username-headers"], "[\"X-Remote-User\"]");
    assert_eq!(d["requestheader-group-headers"], "[\"X-Remote-Group\"]");
    assert_eq!(
        d["requestheader-extra-headers-prefix"],
        "[\"X-Remote-Extra-\"]"
    );

    // A real extension API server registered through Service + Endpoints +
    // APIService (needs a non-loopback address: the aggregator never dials
    // loopback).
    if let Some(ip) = routable_local_ip() {
        let Extension {
            addr: ext,
            ca_pem: ext_ca,
            seen,
            accepted,
        } = start_extension(ip, &fp_ca).await;
        let post = |path: &'static str, body: String| {
            let ca = ca.clone();
            let cert = kc.client_cert_pem.clone();
            let key = kc.client_key_pem.clone();
            async move {
                let (code, out) =
                    raw_https_post_json(addr, path, &ca, Some((&cert, &key)), &body).await;
                assert_eq!(code, 201, "POST {path}: {out}");
            }
        };
        post(
            "/api/v1/namespaces",
            format!(r#"{{"apiVersion":"v1","kind":"Namespace","metadata":{{"name":"{NS}"}}}}"#),
        )
        .await;
        post(
            "/api/v1/namespaces/wardle/services",
            format!(
                r#"{{"apiVersion":"v1","kind":"Service","metadata":{{"name":"{SVC}","namespace":"{NS}"}},"spec":{{"ports":[{{"name":"https","port":443,"targetPort":{}}}]}}}}"#,
                ext.port()
            ),
        )
        .await;
        post(
            "/api/v1/namespaces/wardle/endpoints",
            format!(
                r#"{{"apiVersion":"v1","kind":"Endpoints","metadata":{{"name":"{SVC}","namespace":"{NS}"}},"subsets":[{{"addresses":[{{"ip":"{}"}}],"ports":[{{"name":"https","port":{}}}]}}]}}"#,
                ext.ip(),
                ext.port()
            ),
        )
        .await;
        // Astra R1 P1-6: `insecureSkipTLSVerify: true` is accepted by the
        // API (upstream validation) but the shipped server never dials it
        // (no `--allow-insecure-apiservice-tls`): `Available=False`,
        // requests `503`, and the extension never sees a connection.
        let insecure = "v1alpha1.insecure.example.com";
        post(
            "/apis/apiregistration.k8s.io/v1/apiservices",
            format!(
                r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"{insecure}"}},"spec":{{"group":"insecure.example.com","version":"v1alpha1","service":{{"namespace":"{NS}","name":"{SVC}","port":443}},"insecureSkipTLSVerify":true,"groupPriorityMinimum":1000,"versionPriority":15}}}}"#
            ),
        )
        .await;
        let (status, reason) = wait_available(addr, &ca, admin, insecure, "False").await;
        assert_eq!(
            (status.as_str(), reason.as_str()),
            ("False", "FailedDiscoveryCheck")
        );
        let msg = available_message(addr, &ca, admin, insecure).await;
        assert!(msg.contains("insecureSkipTLSVerify"), "{msg}");
        let (code, _) = get_json(
            addr,
            &ca,
            admin,
            "/apis/insecure.example.com/v1alpha1/namespaces/default/flunders",
        )
        .await;
        assert_eq!(code, 503);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "an insecureSkipTLSVerify APIService was dialed"
        );

        post(
            "/apis/apiregistration.k8s.io/v1/apiservices",
            format!(
                r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"{APISERVICE}"}},"spec":{{"group":"{GROUP}","version":"{VERSION}","service":{{"namespace":"{NS}","name":"{SVC}","port":443}},"caBundle":"{}","groupPriorityMinimum":1000,"versionPriority":15}}}}"#,
                base64(ext_ca.as_bytes())
            ),
        )
        .await;
        let (status, reason) = wait_available(addr, &ca, admin, APISERVICE, "True").await;
        assert_eq!((status.as_str(), reason.as_str()), ("True", "Passed"));

        // Merged discovery.
        let (_, apis) = get_json(addr, &ca, admin, "/apis").await;
        assert!(
            apis["groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["name"] == GROUP),
            "{apis}"
        );

        // Proxied request with front-proxy identity.
        let (code, list) = get_json(
            addr,
            &ca,
            admin,
            &format!("/apis/{GROUP}/{VERSION}/namespaces/default/flunders"),
        )
        .await;
        assert_eq!(code, 200, "{list}");
        assert_eq!(list["items"][0]["metadata"]["name"], "from-extension");
        let hit = seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|s| s.path.ends_with("/flunders"))
            .cloned()
            .unwrap();
        assert_eq!(hit.client_cn, "front-proxy-client");
        assert_eq!(hit.user, "kubernetes-admin");
        assert!(hit.groups.iter().any(|g| g == "system:masters"), "{hit:?}");

        // Astra R1 P1-4: no caller-supplied `X-Remote-*` header (any name)
        // crosses the trust boundary.
        let (code, _, body) = raw_https_exchange(
            addr,
            "GET",
            &format!("/apis/{GROUP}/{VERSION}/namespaces/default/flunders"),
            &ca,
            Some(admin),
            &[
                ("accept", "application/json"),
                ("X-Remote-Review-Marker", "spoofed"),
                ("X-Remote-User", "spoofed"),
                ("x-remote-extra-scopes", "spoofed"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let hit = seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|s| s.path.ends_with("/flunders"))
            .cloned()
            .unwrap();
        assert_eq!(hit.user, "kubernetes-admin");
        assert!(
            !hit.remote_headers
                .iter()
                .any(|h| h == "x-remote-review-marker" || h == "x-remote-extra-scopes"),
            "spoofed x-remote-* headers must be stripped: {hit:?}"
        );
        assert!(
            hit.remote_headers.iter().all(|h| {
                h == "x-remote-user"
                    || h == "x-remote-group"
                    || h.starts_with("x-remote-extra-authentication.")
            }),
            "unexpected x-remote-* header forwarded: {hit:?}"
        );

        // R5 P1 rule 4 (shipped aggregation proxy `apiVersion` + selectors +
        // `metrics.k8s.io` named `?watch=true` via registered APIService):
        // 1. Proxied collection forwards `apiVersion`, `labelSelector`, and
        //    `fieldSelector` into the shipped server's authorizer.
        let (code, list) = get_json(
            addr,
            &ca,
            admin,
            &format!(
                "/apis/{GROUP}/{VERSION}/namespaces/default/flunders?labelSelector=app%3Dweb&fieldSelector=metadata.name%3Df1"
            ),
        )
        .await;
        assert_eq!(code, 200, "{list}");
        let audit_records = handle.audit().snapshot();
        assert!(
            audit_records.iter().any(|r| r.api_group == GROUP
                && r.api_version == VERSION
                && r.resource == "flunders"
                && r.verb == "list"
                && r.label_selector == "app=web"
                && r.field_selector == "metadata.name=f1"),
            "shipped aggregation proxy must forward apiVersion and selectors to authorizer: {audit_records:?}"
        );

        // 2. Register `v1beta1.metrics.k8s.io` backed by the same extension
        //    server and verify named `?watch=true` keeps verb `get` (not
        //    `watch`) while collection requests forward selectors.
        post(
            "/apis/apiregistration.k8s.io/v1/apiservices",
            format!(
                r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"v1beta1.metrics.k8s.io"}},"spec":{{"group":"metrics.k8s.io","version":"v1beta1","service":{{"namespace":"{NS}","name":"{SVC}","port":443}},"caBundle":"{}","groupPriorityMinimum":100,"versionPriority":100}}}}"#,
                base64(ext_ca.as_bytes())
            ),
        )
        .await;
        let (mstatus, mreason) =
            wait_available(addr, &ca, admin, "v1beta1.metrics.k8s.io", "True").await;
        assert_eq!((mstatus.as_str(), mreason.as_str()), ("True", "Passed"));
        for (sa, verbs) in [
            ("metrics-get", r#"["get"]"#),
            ("metrics-list", r#"["list"]"#),
        ] {
            post(
                "/api/v1/namespaces/default/serviceaccounts",
                format!(
                    r#"{{"apiVersion":"v1","kind":"ServiceAccount","metadata":{{"name":"{sa}"}}}}"#
                ),
            )
            .await;
            post(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
                format!(
                    r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{{"name":"r5-{sa}"}},"rules":[{{"apiGroups":["metrics.k8s.io"],"resources":["pods"],"verbs":{verbs}}}]}}"#
                ),
            )
            .await;
            post(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
                format!(
                    r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{{"name":"r5-{sa}"}},"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"r5-{sa}"}},"subjects":[{{"kind":"ServiceAccount","name":"{sa}","namespace":"default"}}]}}"#
                ),
            )
            .await;
        }
        let mut metrics_bearers = Vec::new();
        for sa in ["metrics-get", "metrics-list"] {
            let (code, body) = raw_https_post_json(
                addr,
                &format!("/api/v1/namespaces/default/serviceaccounts/{sa}/token"),
                &ca,
                Some(admin),
                r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
            )
            .await;
            assert_eq!(code, 201, "{body}");
            let v: Value = serde_json::from_str(&body).unwrap();
            metrics_bearers.push(format!("Bearer {}", v["status"]["token"].as_str().unwrap()));
        }
        let metrics_get_bearer = metrics_bearers.remove(0);
        let metrics_list_bearer = metrics_bearers.remove(0);

        // Named `?watch=true` as `get`-only SA -> 200 PodMetrics (verb `get`).
        let (code, _, body) = raw_https_exchange(
            addr,
            "GET",
            "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods/p1?watch=true",
            &ca,
            None,
            &[
                ("accept", "application/json"),
                ("authorization", &metrics_get_bearer),
            ],
        )
        .await
        .unwrap();
        let pm: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            code, 200,
            "named metrics ?watch=true must proxy as get: {pm}"
        );
        assert_eq!(pm["kind"], "PodMetrics", "{pm}");

        // Collection `?watch=true` as `get`-only SA -> 403 (`watch`, not `get`).
        let (code, _, body) = raw_https_exchange(
            addr,
            "GET",
            "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods?watch=true",
            &ca,
            None,
            &[
                ("accept", "application/json"),
                ("authorization", &metrics_get_bearer),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            code,
            403,
            "collection metrics ?watch=true must deny get-only SA: {}",
            String::from_utf8_lossy(&body)
        );

        // Collection list with selectors as `list`-only SA -> 200 + audit sees
        // `apiVersion = "v1beta1"`, `labelSelector = "app=web"`, `fieldSelector = "metadata.name=p1"`.
        let (code, _, body) = raw_https_exchange(
            addr,
            "GET",
            "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods?labelSelector=app%3Dweb&fieldSelector=metadata.name%3Dp1",
            &ca,
            None,
            &[
                ("accept", "application/json"),
                ("authorization", &metrics_list_bearer),
            ],
        )
        .await
        .unwrap();
        let pml: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(code, 200, "collection metrics list must succeed: {pml}");
        assert_eq!(pml["kind"], "PodMetricsList", "{pml}");

        let audit_records = handle.audit().snapshot();
        assert!(
            audit_records.iter().any(|r| r.api_group == "metrics.k8s.io"
                && r.api_version == "v1beta1"
                && r.resource == "pods"
                && r.name == "p1"
                && r.verb == "get"),
            "named metrics ?watch=true must audit verb get with apiVersion v1beta1: {audit_records:?}"
        );
        assert!(
            audit_records.iter().any(|r| r.api_group == "metrics.k8s.io"
                && r.api_version == "v1beta1"
                && r.resource == "pods"
                && r.verb == "list"
                && r.label_selector == "app=web"
                && r.field_selector == "metadata.name=p1"),
            "collection metrics list must forward apiVersion and selectors to authorizer: {audit_records:?}"
        );

        // Backing endpoints disappear: `Available=False`, requests `503`.
        let (code, _, body) = raw_https_exchange(
            addr,
            "DELETE",
            &format!("/api/v1/namespaces/{NS}/endpoints/{SVC}"),
            &ca,
            Some(admin),
            &[("accept", "application/json")],
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        let (status, reason) = wait_available(addr, &ca, admin, APISERVICE, "False").await;
        assert_eq!(status, "False");
        assert!(
            reason == "EndpointsNotFound" || reason == "MissingEndpoints",
            "{reason}"
        );
        let (code, _) = get_json(
            addr,
            &ca,
            admin,
            &format!("/apis/{GROUP}/{VERSION}/namespaces/default/flunders"),
        )
        .await;
        assert_eq!(code, 503);
    } else {
        eprintln!("no non-loopback local address: remote APIService proxy part skipped");
    }

    // The front-proxy PKI is persistent across restarts.
    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    assert_eq!(handle.pki().front_proxy_ca_pem(), fp_ca);
    handle.shutdown().await.unwrap();
}

/// Astra R1 P1-3: startup (and `/readyz`) waits for the local aggregation
/// bootstrap — local `APIService`s `Available` and
/// `kube-system/extension-apiserver-authentication` published — and never
/// for remote `APIService` probes: four persisted `APIService`s whose
/// extension accepts TCP but never answers TLS (each probe hangs for the
/// whole discovery timeout) used to push the ConfigMap publication past the
/// readiness budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readyz_waits_for_local_bootstrap_not_remote_probes() {
    let Some(ip) = routable_local_ip() else {
        eprintln!("no non-loopback local address: slow remote APIService part skipped");
        return;
    };
    // A black-hole extension API server.
    let hole = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let hole_addr = hole.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    let holder = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok((s, _)) = hole.accept().await {
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                held.push(s);
            }
        }
    });
    let ext_ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "aggregation-slow-node".to_owned();
    let handle = SingleNodeServer::start(cfg.clone()).await.unwrap();
    let addr = handle.local_addr();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let ca = kc.ca_cert_pem.clone();
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let post = |path: String, body: String| {
        let ca = ca.clone();
        let cert = kc.client_cert_pem.clone();
        let key = kc.client_key_pem.clone();
        async move {
            let (code, out) =
                raw_https_post_json(addr, &path, &ca, Some((&cert, &key)), &body).await;
            assert_eq!(code, 201, "POST {path}: {out}");
        }
    };
    post(
        "/api/v1/namespaces".to_owned(),
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"slow"}}"#.to_owned(),
    )
    .await;
    post(
        "/api/v1/namespaces/slow/services".to_owned(),
        format!(
            r#"{{"apiVersion":"v1","kind":"Service","metadata":{{"name":"api","namespace":"slow"}},"spec":{{"ports":[{{"name":"https","port":443,"targetPort":{}}}]}}}}"#,
            hole_addr.port()
        ),
    )
    .await;
    post(
        "/api/v1/namespaces/slow/endpoints".to_owned(),
        format!(
            r#"{{"apiVersion":"v1","kind":"Endpoints","metadata":{{"name":"api","namespace":"slow"}},"subsets":[{{"addresses":[{{"ip":"{}"}}],"ports":[{{"name":"https","port":{}}}]}}]}}"#,
            hole_addr.ip(),
            hole_addr.port()
        ),
    )
    .await;
    let slow = [
        "slow-a.example.com",
        "slow-b.example.com",
        "slow-c.example.com",
        "slow-d.example.com",
    ];
    for g in slow {
        post(
            "/apis/apiregistration.k8s.io/v1/apiservices".to_owned(),
            format!(
                r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"v1.{g}"}},"spec":{{"group":"{g}","version":"v1","service":{{"namespace":"slow","name":"api","port":443}},"caBundle":"{}","groupPriorityMinimum":1000,"versionPriority":15}}}}"#,
                base64(ext_ca.cert_pem().as_bytes())
            ),
        )
        .await;
    }
    let cm_path = "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication";
    // Wait until the controller is busy probing the black hole, then drop
    // the ConfigMap: only a restart's local bootstrap can bring it back
    // before `/readyz`.
    let deadline = Instant::now() + Duration::from_secs(30);
    while accepted.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the controller never probed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (code, _, body) = raw_https_exchange(
        addr,
        "DELETE",
        cm_path,
        &ca,
        Some(admin),
        &[("accept", "application/json")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    handle.shutdown().await.unwrap();

    let started = Instant::now();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let boot = started.elapsed();
    let addr = handle.local_addr();
    // Ready: the ConfigMap and the local APIServices are there already.
    let (code, _, body) = raw_https_exchange(addr, "GET", "/readyz", &ca, Some(admin), &[])
        .await
        .unwrap();
    assert_eq!((code, String::from_utf8_lossy(&body).trim()), (200, "ok"));
    let (code, cm) = get_json(addr, &ca, admin, cm_path).await;
    assert_eq!(
        code, 200,
        "ConfigMap missing at /readyz=ok ({boot:?}): {cm}"
    );
    assert_eq!(
        cm["data"]["requestheader-client-ca-file"].as_str(),
        Some(handle.pki().front_proxy_ca_pem())
    );
    assert_eq!(
        available(addr, &ca, admin, "v1.apps").await,
        ("True".to_owned(), "Local".to_owned())
    );
    for g in slow {
        let (status, _) = available(addr, &ca, admin, &format!("v1.{g}")).await;
        assert_ne!(status, "True", "v1.{g} cannot be available");
    }
    handle.shutdown().await.unwrap();
    holder.abort();
}

#[test]
fn base64_matches_rfc4648_vectors() {
    for (raw, enc) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(raw.as_bytes()), enc);
    }
}

/// R4 shipped-server proof for aggregation encoded-prefix `503` and escaped
/// `%3F` (`?`) name authz:
/// - `GET /apis/wardle.example.com/v1alpha1%2Fflunders` routes to the
///   registered unavailable `APIService` and returns `503` (`service
///   unavailable`) rather than falling through to a local `404`.
/// - Impersonating a user whose RBAC `Role` allows ONLY `resourceNames: ["foo"]`
///   receives `403` for `.../flunders/foo%3Fbar` (full name `"foo?bar"` is
///   authorized, never truncated at `?`) and `503` for `.../flunders/foo`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r4_shipped_aggregation_encoded_prefix_503_and_escaped_question_authz() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let ca = kc.ca_cert_pem.clone();
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    let (code, out) = raw_https_post_json(
        addr,
        "/apis/apiregistration.k8s.io/v1/apiservices",
        &ca,
        Some(admin),
        r#"{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{"name":"v1alpha1.wardle.example.com"},"spec":{"group":"wardle.example.com","version":"v1alpha1","service":{"namespace":"default","name":"missing-svc","port":443},"groupPriorityMinimum":1000,"versionPriority":15}}"#,
    )
    .await;
    assert_eq!(code, 201, "create APIService: {out}");

    let (code, out) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
        &ca,
        Some(admin),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"only-foo","namespace":"default"},"rules":[{"apiGroups":["wardle.example.com"],"resources":["flunders"],"resourceNames":["foo"],"verbs":["get"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "create Role: {out}");

    let (code, out) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
        &ca,
        Some(admin),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"only-foo","namespace":"default"},"subjects":[{"kind":"User","name":"alice","apiGroup":"rbac.authorization.k8s.io"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"only-foo"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create RoleBinding: {out}");

    // 1. Encoded-prefix `/apis/<g>/<v>%2F<resource>` returns 503 (not 404).
    let (code, _, body) = raw_https_exchange(
        addr,
        "GET",
        "/apis/wardle.example.com/v1alpha1%2Fflunders",
        &ca,
        Some(admin),
        &[("accept", "application/json")],
    )
    .await
    .unwrap();
    let txt = String::from_utf8_lossy(&body);
    assert_eq!(code, 503, "encoded prefix must hit proxy 503: {txt}");
    assert!(txt.contains("service unavailable"), "{txt}");

    // 2. Escaped `?` (`%3F`) in object name must NOT truncate authorized name
    // to `"foo"`: `alice` (allowed only `"foo"`) must be denied with 403.
    let (code, _, body) = raw_https_exchange(
        addr,
        "GET",
        "/apis/wardle.example.com/v1alpha1%2Fnamespaces/default/flunders/foo%3Fbar",
        &ca,
        Some(admin),
        &[
            ("accept", "application/json"),
            ("impersonate-user", "alice"),
        ],
    )
    .await
    .unwrap();
    let txt = String::from_utf8_lossy(&body);
    assert_eq!(code, 403, "escaped ? name must authorize full name: {txt}");
    assert!(txt.contains("foo?bar"), "{txt}");

    // 3. Control: exact `"foo"` IS authorized for `alice` and reaches 503.
    let (code, _, body) = raw_https_exchange(
        addr,
        "GET",
        "/apis/wardle.example.com/v1alpha1%2Fnamespaces/default/flunders/foo",
        &ca,
        Some(admin),
        &[
            ("accept", "application/json"),
            ("impersonate-user", "alice"),
        ],
    )
    .await
    .unwrap();
    let txt = String::from_utf8_lossy(&body);
    assert_eq!(
        code, 503,
        "control allowed name must reach proxy 503: {txt}"
    );

    handle.shutdown().await.unwrap();
}
