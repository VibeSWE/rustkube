//! Self-contained two-apiserver integration test suite for `rk-shadow-mirror`.
//!
//! Spins up two live `rk-apiserver` instances (`with_crds()`):
//! - Source behind a strict HTTP method write-tripwire & `410 Gone` fault-injection proxy
//! - Target receiving all mirrored writes
//!
//! Verifies:
//! 1. 28 distinct realistic CRDs (multi-version, structural schemas, `/status`,
//!    cluster & namespaced) + CR instances for all 28 CRDs + built-in resources.
//! 2. Live create (including new namespace race), update, `/status` update,
//!    finalizer-bearing delete (zero stuck terminating zombies), and runtime
//!    dynamic 29th CRD addition + CR creation.
//! 3. Forced `410 Gone` watch expiry + disconnect orphan pruning.
//! 4. Kubeconfig one-shot `--once` sync, drift injection detection, and healing.
//! 5. Strictly 0 non-GET requests ever hit the source tripwire proxy.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity, clippy::panic)]

use core::convert::Infallible;
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rk_apiserver::{ApiPipeline, ApiServer, ServerHandle};
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionResource, NamespaceScope, ObjectRef, RequestContext, RkClient as _, Subresource,
    UpdateOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rk_informer::BackoffConfig;
use rk_mvcc_cacher::MvccCacher;
use rk_shadow_mirror::{
    DiscoveryFilter, MirrorConfig, MirrorEngine, ObjectDiffKind, ReadOnlySource, TargetClient,
    verify_mirror,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

// ---------------------------------------------------------------------------
// Live ApiServer + Write-Tripwire Proxy Harness
// ---------------------------------------------------------------------------

struct TestCluster {
    _server: ServerHandle,
    url: String,
    admin: RemoteClient,
}

impl TestCluster {
    async fn start() -> Self {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()).with_crds());
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let server = ApiServer::new(pipeline)
            .with_bookmark_interval(Duration::from_millis(250))
            .bind(addr)
            .await
            .expect("bind rk-apiserver");
        let url = format!("http://{}", server.local_addr());
        let cfg = RemoteClientConfig::new(&url)
            .expect("client cfg")
            .with_wire_format(WirePreference::JsonOnly);
        let admin = RemoteClient::from_config(cfg).expect("admin client");
        Self {
            _server: server,
            url,
            admin,
        }
    }

    async fn create_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        body: &Value,
    ) -> Value {
        let scope = match namespace {
            Some(ns) => NamespaceScope::Namespaced(ns.to_owned()),
            None => NamespaceScope::Cluster,
        };
        let col = CollectionRef::new(gvr, scope);
        let bytes = serde_json::to_vec(body).expect("encode json");
        let raw = self
            .admin
            .create(
                &RequestContext::default(),
                &col,
                EncodedBody::new(ContentFormat::Json, bytes),
                &CreateOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("create {body} failed: {e}"));
        serde_json::from_slice(raw.body.as_slice()).expect("decode create response")
    }

    async fn update_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
        body: &Value,
    ) -> Value {
        let target = obj_ref(gvr, namespace, name);
        let bytes = serde_json::to_vec(body).expect("encode json");
        let raw = self
            .admin
            .update(
                &RequestContext::default(),
                &target,
                EncodedBody::new(ContentFormat::Json, bytes),
                &UpdateOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("update {target:?} failed: {e}"));
        serde_json::from_slice(raw.body.as_slice()).expect("decode update response")
    }

    async fn update_status_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
        body: &Value,
    ) -> Value {
        let target = obj_ref(gvr, namespace, name);
        let bytes = serde_json::to_vec(body).expect("encode json");
        let raw = self
            .admin
            .update_subresource(
                &RequestContext::default(),
                &target,
                &Subresource::Status,
                EncodedBody::new(ContentFormat::Json, bytes),
                &UpdateOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("update status {target:?} failed: {e}"));
        serde_json::from_slice(raw.body.as_slice()).expect("decode status response")
    }

    async fn get_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
    ) -> Option<Value> {
        let target = obj_ref(gvr, namespace, name);
        match self
            .admin
            .get(&RequestContext::default(), &target, &GetOptions::default())
            .await
        {
            Ok(raw) => Some(serde_json::from_slice(raw.body.as_slice()).expect("decode get")),
            Err(e) if e.is_not_found() => None,
            Err(e) => panic!("get {target:?} failed: {e}"),
        }
    }

    async fn delete(&self, gvr: GroupVersionResource, namespace: Option<&str>, name: &str) {
        let target = obj_ref(gvr, namespace, name);
        let _ = self
            .admin
            .delete(
                &RequestContext::default(),
                &target,
                &DeleteOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("delete {target:?} failed: {e}"));
    }
}

fn set_field(val: &mut Value, key: &str, new_val: Value) {
    if let Some(map) = val.as_object_mut() {
        map.insert(key.to_owned(), new_val);
    }
}

fn set_nested(val: &mut Value, parent: &str, key: &str, new_val: Value) {
    if let Some(sub) = val.get_mut(parent).and_then(Value::as_object_mut) {
        sub.insert(key.to_owned(), new_val);
    }
}

fn obj_ref(gvr: GroupVersionResource, namespace: Option<&str>, name: &str) -> ObjectRef {
    match namespace {
        Some(ns) => ObjectRef::namespaced(gvr, ns, name),
        None => ObjectRef::cluster(gvr, name),
    }
}

/// Strict HTTP write-tripwire proxy placed in front of the source cluster.
///
/// Any non-GET request increments `non_get_violations` and returns `403`.
/// Also supports one-shot `410 Gone` watch fault injection for a target path
/// substring to exercise `410 Gone` relist + orphan pruning end-to-end.
struct SourceTripwireProxy {
    url: String,
    get_count: Arc<AtomicUsize>,
    non_get_violations: Arc<AtomicUsize>,
    violation_log: Arc<Mutex<Vec<String>>>,
    inject_410_path: Arc<Mutex<Option<String>>>,
    injected_410_count: Arc<AtomicUsize>,
    block_watch_once: Arc<AtomicBool>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl SourceTripwireProxy {
    async fn start(upstream_url: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tripwire proxy");
        let local_addr = listener.local_addr().expect("proxy addr");
        let get_count = Arc::new(AtomicUsize::new(0));
        let non_get_violations = Arc::new(AtomicUsize::new(0));
        let violation_log = Arc::new(Mutex::new(Vec::new()));
        let inject_410_path = Arc::new(Mutex::new(None));
        let injected_410_count = Arc::new(AtomicUsize::new(0));
        let block_watch_once = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let upstream = upstream_url.to_owned();
        let client: HyperClient<HttpConnector, Incoming> =
            HyperClient::builder(TokioExecutor::new()).build_http();

        let gc = Arc::clone(&get_count);
        let ng = Arc::clone(&non_get_violations);
        let vlog = Arc::clone(&violation_log);
        let i410 = Arc::clone(&inject_410_path);
        let i410_cnt = Arc::clone(&injected_410_count);
        let bwo = Arc::clone(&block_watch_once);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let upstream_c = upstream.clone();
                        let client_c = client.clone();
                        let gc_c = Arc::clone(&gc);
                        let ng_c = Arc::clone(&ng);
                        let vlog_c = Arc::clone(&vlog);
                        let i410_c = Arc::clone(&i410);
                        let i410_cnt_c = Arc::clone(&i410_cnt);
                        let bwo_c = Arc::clone(&bwo);

                        drop(tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let up = upstream_c.clone();
                                let cl = client_c.clone();
                                let gc = Arc::clone(&gc_c);
                                let ng = Arc::clone(&ng_c);
                                let vl = Arc::clone(&vlog_c);
                                let i410 = Arc::clone(&i410_c);
                                let i410_cnt = Arc::clone(&i410_cnt_c);
                                let bwo = Arc::clone(&bwo_c);
                                async move {
                                    Ok::<_, Infallible>(
                                        proxy_request(req, &up, &cl, &gc, &ng, &vl, &i410, &i410_cnt, &bwo).await,
                                    )
                                }
                            });
                            drop(
                                AutoBuilder::new(TokioExecutor::new())
                                    .serve_connection(io, svc)
                                    .await,
                            );
                        }));
                    }
                }
            }
        });

        Self {
            url: format!("http://{local_addr}"),
            get_count,
            non_get_violations,
            violation_log,
            inject_410_path,
            injected_410_count,
            block_watch_once,
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }

    fn get_requests(&self) -> usize {
        self.get_count.load(Ordering::SeqCst)
    }

    fn non_get_violations(&self) -> usize {
        self.non_get_violations.load(Ordering::SeqCst)
    }

    fn violations(&self) -> Vec<String> {
        self.violation_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn arm_410_watch(&self, path_substring: &str) {
        *self
            .inject_410_path
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(path_substring.to_owned());
        self.block_watch_once.store(true, Ordering::SeqCst);
    }

    fn injected_410_count(&self) -> usize {
        self.injected_410_count.load(Ordering::SeqCst)
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent = tx.send(());
        }
        drop(self.task.await);
    }
}

#[allow(clippy::too_many_arguments)]
async fn proxy_request(
    mut req: Request<Incoming>,
    upstream_base: &str,
    client: &HyperClient<HttpConnector, Incoming>,
    get_count: &AtomicUsize,
    non_get_violations: &AtomicUsize,
    violation_log: &Mutex<Vec<String>>,
    inject_410_path: &Mutex<Option<String>>,
    injected_410_count: &AtomicUsize,
    block_watch_once: &AtomicBool,
) -> Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>> {
    let method = req.method().clone();
    let pq = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();

    if method != Method::GET {
        non_get_violations.fetch_add(1, Ordering::SeqCst);
        violation_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{method} {pq}"));
        let status_body = json!({
            "apiVersion": "v1",
            "kind": "Status",
            "status": "Failure",
            "message": format!("WRITE TRIPWIRE TRIGGERED: {method} {pq}"),
            "reason": "Forbidden",
            "code": 403
        });
        return boxed_json_response(StatusCode::FORBIDDEN, &status_body);
    }

    get_count.fetch_add(1, Ordering::SeqCst);

    // Optional one-shot 410 Gone watch fault injection.
    if pq.contains("watch=true") && block_watch_once.load(Ordering::SeqCst) {
        let should_inject = {
            let mut guard = inject_410_path
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(needle) = guard.as_deref() {
                if pq.contains(needle) {
                    *guard = None;
                    block_watch_once.store(false, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if should_inject {
            injected_410_count.fetch_add(1, Ordering::SeqCst);
            let gone = json!({
                "apiVersion": "v1",
                "kind": "Status",
                "status": "Failure",
                "message": "too old resource version: injected 410 Gone",
                "reason": "Expired",
                "code": 410
            });
            return boxed_json_response(StatusCode::GONE, &gone);
        }
    }

    let upstream_uri: Uri = format!("{upstream_base}{pq}")
        .parse()
        .expect("valid upstream uri");
    *req.uri_mut() = upstream_uri;
    req.headers_mut().remove(http::header::HOST);

    match client.request(req).await {
        Ok(resp) => resp.map(http_body_util::BodyExt::boxed),
        Err(err) => {
            let body = json!({
                "apiVersion": "v1",
                "kind": "Status",
                "status": "Failure",
                "message": format!("proxy upstream error: {err}"),
                "reason": "InternalError",
                "code": 502
            });
            boxed_json_response(StatusCode::BAD_GATEWAY, &body)
        }
    }
}

fn boxed_json_response(
    status: StatusCode,
    val: &Value,
) -> Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>> {
    let bytes = serde_json::to_vec(val).expect("serialize status");
    let body = Full::new(Bytes::from(bytes))
        .map_err(|never: Infallible| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp
}

// ---------------------------------------------------------------------------
// 28 Realistic CRDs + CR Builders
// ---------------------------------------------------------------------------

struct CrdSpecDef {
    group: &'static str,
    plural: &'static str,
    singular: &'static str,
    kind: &'static str,
    scope: &'static str,
    versions: &'static [(&'static str, bool)], // (version, is_storage)
    has_status: bool,
}

const REALISTIC_28_CRDS: &[CrdSpecDef] = &[
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "certificates",
        singular: "certificate",
        kind: "Certificate",
        scope: "Namespaced",
        versions: &[("v1", true), ("v1beta1", false)],
        has_status: true,
    },
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "certificaterequests",
        singular: "certificaterequest",
        kind: "CertificateRequest",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "issuers",
        singular: "issuer",
        kind: "Issuer",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "clusterissuers",
        singular: "clusterissuer",
        kind: "ClusterIssuer",
        scope: "Cluster",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "acme.cert-manager.io",
        plural: "orders",
        singular: "order",
        kind: "Order",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "acme.cert-manager.io",
        plural: "challenges",
        singular: "challenge",
        kind: "Challenge",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "servicemonitors",
        singular: "servicemonitor",
        kind: "ServiceMonitor",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "podmonitors",
        singular: "podmonitor",
        kind: "PodMonitor",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "prometheusrules",
        singular: "prometheusrule",
        kind: "PrometheusRule",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "alertmanagerconfigs",
        singular: "alertmanagerconfig",
        kind: "AlertmanagerConfig",
        scope: "Namespaced",
        versions: &[("v1beta1", true), ("v1alpha1", false)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "prometheuses",
        singular: "prometheus",
        kind: "Prometheus",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "traefik.io",
        plural: "ingressroutes",
        singular: "ingressroute",
        kind: "IngressRoute",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "traefik.io",
        plural: "middlewares",
        singular: "middleware",
        kind: "Middleware",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "traefik.io",
        plural: "tlsoptions",
        singular: "tlsoption",
        kind: "TLSOption",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "gateway.networking.k8s.io",
        plural: "gateways",
        singular: "gateway",
        kind: "Gateway",
        scope: "Namespaced",
        versions: &[("v1", true), ("v1beta1", false)],
        has_status: true,
    },
    CrdSpecDef {
        group: "gateway.networking.k8s.io",
        plural: "httproutes",
        singular: "httproute",
        kind: "HTTPRoute",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "gateway.networking.k8s.io",
        plural: "gatewayclasses",
        singular: "gatewayclass",
        kind: "GatewayClass",
        scope: "Cluster",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "argoproj.io",
        plural: "applications",
        singular: "application",
        kind: "Application",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "argoproj.io",
        plural: "appprojects",
        singular: "appproject",
        kind: "AppProject",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "source.toolkit.fluxcd.io",
        plural: "gitrepositories",
        singular: "gitrepository",
        kind: "GitRepository",
        scope: "Namespaced",
        versions: &[("v1", true), ("v1beta2", false)],
        has_status: true,
    },
    CrdSpecDef {
        group: "kustomize.toolkit.fluxcd.io",
        plural: "kustomizations",
        singular: "kustomization",
        kind: "Kustomization",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "helm.toolkit.fluxcd.io",
        plural: "helmreleases",
        singular: "helmrelease",
        kind: "HelmRelease",
        scope: "Namespaced",
        versions: &[("v2", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "keda.sh",
        plural: "scaledobjects",
        singular: "scaledobject",
        kind: "ScaledObject",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "keda.sh",
        plural: "triggerauthentications",
        singular: "triggerauthentication",
        kind: "TriggerAuthentication",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "external-secrets.io",
        plural: "externalsecrets",
        singular: "externalsecret",
        kind: "ExternalSecret",
        scope: "Namespaced",
        versions: &[("v1beta1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "external-secrets.io",
        plural: "clustersecretstores",
        singular: "clustersecretstore",
        kind: "ClusterSecretStore",
        scope: "Cluster",
        versions: &[("v1beta1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "bitnami.com",
        plural: "sealedsecrets",
        singular: "sealedsecret",
        kind: "SealedSecret",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "helm.cattle.io",
        plural: "helmcharts",
        singular: "helmchart",
        kind: "HelmChart",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
];

fn build_crd_json(def: &CrdSpecDef) -> Value {
    let versions: Vec<Value> = def
        .versions
        .iter()
        .map(|&(ver, storage)| {
            let mut v = json!({
                "name": ver,
                "served": true,
                "storage": storage,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "target": {"type": "string"},
                                    "replicas": {"type": "integer"},
                                    "enabled": {"type": "boolean"}
                                }
                            },
                            "status": {
                                "type": "object",
                                "properties": {
                                    "ready": {"type": "boolean"},
                                    "observedState": {"type": "string"}
                                }
                            }
                        }
                    }
                }
            });
            if def.has_status {
                if let Some(m) = v.as_object_mut() {
                    m.insert("subresources".to_owned(), json!({"status": {}}));
                }
            }
            v
        })
        .collect();

    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {
            "name": format!("{}.{}", def.plural, def.group),
            "labels": {"suite": "shadow-mirror"}
        },
        "spec": {
            "group": def.group,
            "scope": def.scope,
            "names": {
                "plural": def.plural,
                "singular": def.singular,
                "kind": def.kind
            },
            "versions": versions
        }
    })
}

fn storage_version(def: &CrdSpecDef) -> &'static str {
    def.versions
        .iter()
        .find(|&&(_, s)| s)
        .or_else(|| def.versions.first())
        .map_or("v1", |&(v, _)| v)
}

async fn seed_builtins_and_28_crds(source: &TestCluster) {
    assert_eq!(REALISTIC_28_CRDS.len(), 28);

    // 1. Namespaces
    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    for ns in ["default", "app-prod", "monitoring"] {
        let _ = source
            .create_json(
                ns_gvr.clone(),
                None,
                &json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {"name": ns, "labels": {"tier": "seed"}}
                }),
            )
            .await;
    }

    // 2. Built-in resources
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "app-config",
                    "namespace": "app-prod",
                    "labels": {"app": "web"},
                    "annotations": {"owner": "platform"},
                    "finalizers": ["shadow.rk.io/keep"],
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "name": "app-prod",
                        "uid": "11111111-1111-1111-1111-111111111111"
                    }]
                },
                "data": {"mode": "v1", "region": "us-central"}
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::core_v1("secrets"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "tls-secret", "namespace": "app-prod"},
                "type": "Opaque",
                "data": {"token": "c2VjcmV0LXZhbHVl"}
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::core_v1("services"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web-svc", "namespace": "app-prod"},
                "spec": {
                    "clusterIP": "None",
                    "selector": {"app": "web"},
                    "ports": [{"name": "http", "port": 80, "targetPort": 8080}]
                }
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::core_v1("serviceaccounts"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {"name": "web-sa", "namespace": "app-prod"}
            }),
        )
        .await;

    // Deployment + /status
    let deploy_gvr = GroupVersionResource::new("apps", "v1", "deployments");
    let mut deploy = source
        .create_json(
            deploy_gvr.clone(),
            Some("app-prod"),
            &json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web-deploy", "namespace": "app-prod", "labels": {"app": "web"}},
                "spec": {
                    "replicas": 2,
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {
                        "metadata": {"labels": {"app": "web"}},
                        "spec": {
                            "containers": [{"name": "web", "image": "nginx:1.27"}]
                        }
                    }
                }
            }),
        )
        .await;
    set_field(
        &mut deploy,
        "status",
        json!({"replicas": 2, "readyReplicas": 2, "availableReplicas": 2}),
    );
    let _ = source
        .update_status_json(deploy_gvr, Some("app-prod"), "web-deploy", &deploy)
        .await;

    // StatefulSet + /status
    let sts_gvr = GroupVersionResource::new("apps", "v1", "statefulsets");
    let mut sts = source
        .create_json(
            sts_gvr.clone(),
            Some("app-prod"),
            &json!({
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": "db-sts", "namespace": "app-prod"},
                "spec": {
                    "serviceName": "web-svc",
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "db"}},
                    "template": {
                        "metadata": {"labels": {"app": "db"}},
                        "spec": {
                            "containers": [{"name": "db", "image": "postgres:16"}]
                        }
                    }
                }
            }),
        )
        .await;
    set_field(
        &mut sts,
        "status",
        json!({"replicas": 1, "readyReplicas": 1}),
    );
    let _ = source
        .update_status_json(sts_gvr, Some("app-prod"), "db-sts", &sts)
        .await;

    // Pod + /status
    let pod_gvr = GroupVersionResource::core_v1("pods");
    let mut pod = source
        .create_json(
            pod_gvr.clone(),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web-0", "namespace": "app-prod", "labels": {"app": "web"}},
                "spec": {
                    "containers": [{"name": "web", "image": "nginx:1.27"}]
                }
            }),
        )
        .await;
    set_field(
        &mut pod,
        "status",
        json!({"phase": "Running", "podIP": "10.42.0.12"}),
    );
    let _ = source
        .update_status_json(pod_gvr, Some("app-prod"), "web-0", &pod)
        .await;

    // RBAC built-ins
    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "roles"),
            Some("app-prod"),
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "reader", "namespace": "app-prod"},
                "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "rolebindings"),
            Some("app-prod"),
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "reader-binding", "namespace": "app-prod"},
                "subjects": [{"kind": "ServiceAccount", "name": "web-sa", "namespace": "app-prod"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"}
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterroles"),
            None,
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "cluster-reader"},
                "rules": [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list"]}]
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterrolebindings"),
            None,
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "cluster-reader-binding"},
                "subjects": [{"kind": "ServiceAccount", "name": "web-sa", "namespace": "app-prod"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-reader"}
            }),
        )
        .await;

    // 3. All 28 CRDs + one CR instance per CRD (+ /status where enabled)
    let crd_gvr =
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    for (idx, def) in REALISTIC_28_CRDS.iter().enumerate() {
        let crd_doc = build_crd_json(def);
        let _ = source.create_json(crd_gvr.clone(), None, &crd_doc).await;

        let ver = storage_version(def);
        let cr_gvr = GroupVersionResource::new(def.group, ver, def.plural);
        let ns = (def.scope == "Namespaced").then_some("app-prod");
        let name = format!("sample-{idx}");
        let mut meta = json!({
            "name": name,
            "labels": {"crd-idx": idx.to_string()},
            "annotations": {"source-group": def.group}
        });
        if let Some(n) = ns {
            set_field(&mut meta, "namespace", json!(n));
        }
        if idx % 7 == 0 {
            set_field(&mut meta, "finalizers", json!(["shadow.rk.io/cr-protect"]));
        }

        let cr_doc = json!({
            "apiVersion": format!("{}/{ver}", def.group),
            "kind": def.kind,
            "metadata": meta,
            "spec": {
                "target": format!("svc-{idx}"),
                "replicas": i64::try_from(idx + 1).expect("fits i64"),
                "enabled": true
            }
        });
        let mut created = source.create_json(cr_gvr.clone(), ns, &cr_doc).await;

        if def.has_status {
            set_field(
                &mut created,
                "status",
                json!({
                    "ready": true,
                    "observedState": format!("active-{idx}")
                }),
            );
            let _ = source.update_status_json(cr_gvr, ns, &name, &created).await;
        }
    }
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if pred().await {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for condition");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn http_get_text(url: &str) -> (StatusCode, String) {
    let client: HyperClient<HttpConnector, Full<Bytes>> =
        HyperClient::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = client.request(req).await.expect("http get");
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

// ---------------------------------------------------------------------------
// Test 1: 28 CRDs + Built-ins + Live CRUD/Status/Finalizers + Dynamic CRD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn full_28_crd_phased_bootstrap_live_crud_status_finalizers_dynamic_crd_and_verify() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;

    seed_builtins_and_28_crds(&source).await;

    let src_ro =
        ReadOnlySource::from_config(RemoteClientConfig::new(&proxy.url).expect("proxy cfg"))
            .expect("ro source");
    let tgt_client =
        TargetClient::from_config(RemoteClientConfig::new(&target.url).expect("target cfg"))
            .expect("target client");

    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("status addr")),
        reconcile_interval: None,
        backoff: BackoffConfig {
            initial: Duration::from_millis(25),
            max: Duration::from_millis(200),
            ..BackoffConfig::default()
        },
        ..MirrorConfig::default()
    };

    let engine = MirrorEngine::new(src_ro.clone(), tgt_client.clone(), cfg);
    let handle = engine.start().await.expect("mirror start");

    // Verify /healthz, /readyz, and /metrics observability endpoints.
    let status_addr = handle.status_addr().expect("status addr bound");
    let (h_code, h_body) = http_get_text(&format!("http://{status_addr}/healthz")).await;
    assert_eq!(h_code, StatusCode::OK);
    assert_eq!(h_body.trim(), "ok");
    let (r_code, r_body) = http_get_text(&format!("http://{status_addr}/readyz")).await;
    assert_eq!(r_code, StatusCode::OK);
    assert_eq!(r_body.trim(), "ok");
    let (m_code, m_body) = http_get_text(&format!("http://{status_addr}/metrics")).await;
    assert_eq!(m_code, StatusCode::OK);
    assert!(m_body.contains("rk_shadow_mirror_crds_mirrored 28"));
    assert!(m_body.contains("rk_shadow_mirror_bootstrap_complete 1"));

    // Initial steady-state verification: 0 diffs across all 28 CRDs + CRs + built-ins!
    let report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("initial verify");
    assert!(
        report.is_equal(),
        "initial bootstrap verify drift:\n{report}"
    );
    assert!(report.checked_gvrs >= 30);
    assert!(report.checked_source_objects >= 65);

    // --- Live Create: new namespace + ConfigMap + Certificate CR ---
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("namespaces"),
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "live-ns"}}),
        )
        .await;
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "live-cm",
                    "namespace": "live-ns",
                    "finalizers": ["shadow.rk.io/live-fin"]
                },
                "data": {"step": "created"}
            }),
        )
        .await;

    let cert_gvr = GroupVersionResource::new("cert-manager.io", "v1", "certificates");
    let mut live_cert = source
        .create_json(
            cert_gvr.clone(),
            Some("live-ns"),
            &json!({
                "apiVersion": "cert-manager.io/v1",
                "kind": "Certificate",
                "metadata": {
                    "name": "live-cert",
                    "namespace": "live-ns",
                    "finalizers": ["shadow.rk.io/cert-fin"]
                },
                "spec": {"target": "edge-v1", "replicas": 1, "enabled": true}
            }),
        )
        .await;

    // --- Live Update + /status Update ---
    set_nested(&mut live_cert, "spec", "target", json!("edge-v2"));
    let mut live_cert = source
        .update_json(cert_gvr.clone(), Some("live-ns"), "live-cert", &live_cert)
        .await;
    set_field(
        &mut live_cert,
        "status",
        json!({"ready": true, "observedState": "issued-v2"}),
    );
    let _ = source
        .update_status_json(cert_gvr.clone(), Some("live-ns"), "live-cert", &live_cert)
        .await;

    let deploy_gvr = GroupVersionResource::new("apps", "v1", "deployments");
    let mut deploy = source
        .get_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy")
        .await
        .expect("deploy exists");
    set_nested(&mut deploy, "spec", "replicas", json!(4));
    let mut deploy = source
        .update_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy", &deploy)
        .await;
    set_field(
        &mut deploy,
        "status",
        json!({"replicas": 4, "readyReplicas": 4, "availableReplicas": 4}),
    );
    let _ = source
        .update_status_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy", &deploy)
        .await;

    // Wait for live-cm and live-cert (with finalizers!) to appear on target.
    wait_until(Duration::from_secs(10), || async {
        let cm_ok = target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("live-ns"),
                "live-cm",
            )
            .await
            .is_some();
        let cert_ok = target
            .get_json(cert_gvr.clone(), Some("live-ns"), "live-cert")
            .await
            .is_some_and(|c| c.pointer("/status/observedState") == Some(&json!("issued-v2")));
        let dep_ok = target
            .get_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy")
            .await
            .is_some_and(|d| d.pointer("/status/readyReplicas") == Some(&json!(4)));
        cm_ok && cert_ok && dep_ok
    })
    .await;

    // --- Live Delete of objects that carry finalizers on target ---
    // Strip finalizers on source and delete so source removes them cleanly;
    // target must strip its mirrored finalizers and delete completely (no stuck zombies).
    let mut cm_del = source
        .get_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            "live-cm",
        )
        .await
        .expect("live-cm");
    set_nested(&mut cm_del, "metadata", "finalizers", json!([]));
    let _ = source
        .update_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            "live-cm",
            &cm_del,
        )
        .await;
    source
        .delete(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            "live-cm",
        )
        .await;

    // Delete live-cert while target still holds its finalizer!
    // Mark delete on source then remove finalizer on source.
    source
        .delete(cert_gvr.clone(), Some("live-ns"), "live-cert")
        .await;
    if let Some(mut deleting_cert) = source
        .get_json(cert_gvr.clone(), Some("live-ns"), "live-cert")
        .await
    {
        set_nested(&mut deleting_cert, "metadata", "finalizers", json!([]));
        let _ = source
            .update_json(
                cert_gvr.clone(),
                Some("live-ns"),
                "live-cert",
                &deleting_cert,
            )
            .await;
    }

    // --- Dynamic 29th CRD added at runtime + CR instance + /status ---
    let dynamic_def = CrdSpecDef {
        group: "velero.io",
        plural: "backups",
        singular: "backup",
        kind: "Backup",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    };
    let crd_gvr =
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    let _ = source
        .create_json(crd_gvr, None, &build_crd_json(&dynamic_def))
        .await;

    let backup_gvr = GroupVersionResource::new("velero.io", "v1", "backups");
    let mut backup = source
        .create_json(
            backup_gvr.clone(),
            Some("live-ns"),
            &json!({
                "apiVersion": "velero.io/v1",
                "kind": "Backup",
                "metadata": {"name": "nightly-01", "namespace": "live-ns"},
                "spec": {"target": "s3://bucket", "replicas": 1, "enabled": true}
            }),
        )
        .await;
    set_field(
        &mut backup,
        "status",
        json!({"ready": true, "observedState": "Completed"}),
    );
    let _ = source
        .update_status_json(backup_gvr.clone(), Some("live-ns"), "nightly-01", &backup)
        .await;

    // Wait for deletions & dynamic 29th CRD + Backup CR + /status to converge.
    wait_until(Duration::from_secs(10), || async {
        let cm_gone = target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("live-ns"),
                "live-cm",
            )
            .await
            .is_none();
        let cert_gone = target
            .get_json(cert_gvr.clone(), Some("live-ns"), "live-cert")
            .await
            .is_none();
        let backup_synced = target
            .get_json(backup_gvr.clone(), Some("live-ns"), "nightly-01")
            .await
            .is_some_and(|b| b.pointer("/status/observedState") == Some(&json!("Completed")));
        cm_gone && cert_gone && backup_synced
    })
    .await;

    // Full-cluster equality check before deleting dynamic 29th CRD: 0 diffs!
    let mid_report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("mid verify");
    assert!(
        mid_report.is_equal(),
        "post-live-mutations verify drift:\n{mid_report}"
    );

    // Confirm periodic watch BOOKMARK frames were processed.
    let live_metrics = handle.metrics();
    wait_until(Duration::from_secs(5), || async {
        live_metrics.bookmarks_total.get() >= 1
    })
    .await;

    // Delete the dynamic 29th CRD on source and verify target tears down watcher + removes CRD.
    let crd_gvr =
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    source
        .delete(crd_gvr.clone(), None, "backups.velero.io")
        .await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(crd_gvr.clone(), None, "backups.velero.io")
            .await
            .is_none()
    })
    .await;

    // Final full-cluster equality check: 0 diffs!
    let final_report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("final verify");
    assert!(
        final_report.is_equal(),
        "post-crd-delete verify drift:\n{final_report}"
    );

    // Strict read-only source assertion: ZERO non-GET requests ever hit the tripwire proxy!
    assert_eq!(
        proxy.non_get_violations(),
        0,
        "source write tripwire tripped: {:?}",
        proxy.violations()
    );
    assert!(proxy.get_requests() > 0);

    handle.shutdown().await;
    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 2: Forced 410 Gone Watch Recovery + Disconnect Orphan Pruning
// ---------------------------------------------------------------------------

#[tokio::test]
async fn watch_410_gone_relist_and_orphan_pruning() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;

    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let _ = source
        .create_json(
            ns_gvr,
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
        )
        .await;
    for name in ["keep-1", "keep-2", "drop-during-410"] {
        let _ = source
            .create_json(
                cm_gvr.clone(),
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": name, "namespace": "default"},
                    "data": {"k": name}
                }),
            )
            .await;
    }

    let src_ro =
        ReadOnlySource::from_config(RemoteClientConfig::new(&proxy.url).expect("proxy cfg"))
            .expect("ro source");
    let tgt_client =
        TargetClient::from_config(RemoteClientConfig::new(&target.url).expect("target cfg"))
            .expect("target client");

    let cfg = MirrorConfig {
        // Short 1s watch timeout so the watch reliably reconnects and hits the armed 410 Gone.
        watch_timeout_seconds: Some(1),
        reconcile_interval: None,
        backoff: BackoffConfig {
            initial: Duration::from_millis(20),
            max: Duration::from_millis(100),
            ..BackoffConfig::default()
        },
        ..MirrorConfig::default()
    };

    let engine = MirrorEngine::new(src_ro.clone(), tgt_client.clone(), cfg);
    let handle = engine.start().await.expect("start mirror");
    let metrics = handle.metrics();

    // Confirm all 3 ConfigMaps exist on target.
    assert!(
        target
            .get_json(cm_gvr.clone(), Some("default"), "drop-during-410")
            .await
            .is_some()
    );

    let relists_before = metrics.relists_total.get();

    // Arm 410 Gone on the next configmaps watch AND manually plant an extra orphan on target
    // while deleting `drop-during-410` and adding `added-during-410` on source.
    proxy.arm_410_watch("/api/v1/configmaps");
    let _ = target
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "target-only-orphan",
                    "namespace": "default",
                    "finalizers": ["shadow.rk.io/orphan-fin"]
                },
                "data": {"stale": "yes"}
            }),
        )
        .await;
    source
        .delete(cm_gvr.clone(), Some("default"), "drop-during-410")
        .await;
    let _ = source
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "added-during-410", "namespace": "default"},
                "data": {"fresh": "yes"}
            }),
        )
        .await;

    // Wait for 410 Gone to fire, trigger relist, prune both orphans, and sync new item.
    wait_until(Duration::from_secs(10), || async {
        let got_410 = proxy.injected_410_count() >= 1;
        let relisted = metrics.relists_total.get() > relists_before;
        let pruned = metrics.orphan_prunes_total.get() >= 1;
        let orphan_gone = target
            .get_json(cm_gvr.clone(), Some("default"), "target-only-orphan")
            .await
            .is_none();
        let drop_gone = target
            .get_json(cm_gvr.clone(), Some("default"), "drop-during-410")
            .await
            .is_none();
        let added_present = target
            .get_json(cm_gvr.clone(), Some("default"), "added-during-410")
            .await
            .is_some();
        got_410 && relisted && pruned && orphan_gone && drop_gone && added_present
    })
    .await;

    let report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("verify after 410");
    assert!(report.is_equal(), "drift after 410 relist:\n{report}");
    assert_eq!(proxy.non_get_violations(), 0);

    handle.shutdown().await;
    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 3: Kubeconfig Loading + One-Shot Sync + Verify Drift Detection & Heal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn one_shot_sync_and_verify_drift_detection_via_kubeconfig() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;

    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let _ = source
        .create_json(
            ns_gvr,
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
        )
        .await;
    let _ = source
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cfg-a", "namespace": "default"},
                "data": {"k": "expected"}
            }),
        )
        .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let src_kc_path = tmp.path().join("source.kubeconfig");
    let tgt_kc_path = tmp.path().join("target.kubeconfig");
    std::fs::write(&src_kc_path, make_kubeconfig("src-ctx", &proxy.url)).expect("write src kc");
    std::fs::write(&tgt_kc_path, make_kubeconfig("tgt-ctx", &target.url)).expect("write tgt kc");

    let src_ro = ReadOnlySource::from_kubeconfig_file(&src_kc_path, Some("src-ctx"))
        .expect("source from kubeconfig");
    let tgt_client = TargetClient::from_kubeconfig_file(&tgt_kc_path, Some("tgt-ctx"))
        .expect("target from kubeconfig");

    let engine = MirrorEngine::new(src_ro.clone(), tgt_client.clone(), MirrorConfig::default());
    let summary = engine.sync_once().await.expect("first sync_once");
    assert!(summary.synced_gvrs >= 1);

    let clean = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("clean verify");
    assert!(clean.is_equal(), "expected clean verify:\n{clean}");

    // Inject target drift: mutate cfg-a and add an extra orphan on target.
    let mut drifted = target
        .get_json(cm_gvr.clone(), Some("default"), "cfg-a")
        .await
        .expect("cfg-a on target");
    set_nested(&mut drifted, "data", "k", json!("tampered"));
    let _ = target
        .update_json(cm_gvr.clone(), Some("default"), "cfg-a", &drifted)
        .await;
    let _ = target
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "rogue-cm", "namespace": "default"},
                "data": {"bad": "1"}
            }),
        )
        .await;

    let drift_report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("drift verify");
    assert!(!drift_report.is_equal());
    assert!(drift_report.diffs.iter().any(|d| {
        d.name == "cfg-a"
            && matches!(
                &d.detail,
                ObjectDiffKind::ContentMismatch { paths }
                    if paths.iter().any(|p| p == "data.k")
            )
    }));
    assert!(
        drift_report
            .diffs
            .iter()
            .any(|d| { d.name == "rogue-cm" && matches!(d.detail, ObjectDiffKind::ExtraOnTarget) })
    );

    // Re-running sync_once heals both content drift and extra orphan!
    let _ = engine.sync_once().await.expect("healing sync_once");
    let healed = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("healed verify");
    assert!(healed.is_equal(), "expected healed verify:\n{healed}");

    // Exercise the compiled `rk-shadow-mirror` CLI binary (--verify exit 0, drift exit 1, --once heal).
    let bin = env!("CARGO_BIN_EXE_rk-shadow-mirror");
    let ok_out = tokio::process::Command::new(bin)
        .args([
            "verify",
            "--json",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror verify");
    assert!(
        ok_out.status.success(),
        "expected exit 0 from verify, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let _ = target
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cli-drift-cm", "namespace": "default"},
                "data": {"x": "1"}
            }),
        )
        .await;
    let drift_out = tokio::process::Command::new(bin)
        .args([
            "--verify",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror --verify on drift");
    assert!(
        !drift_out.status.success(),
        "expected non-zero exit on drift"
    );

    let heal_out = tokio::process::Command::new(bin)
        .args([
            "--once",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror --once");
    assert!(
        heal_out.status.success(),
        "expected exit 0 from --once, stderr: {}",
        String::from_utf8_lossy(&heal_out.stderr)
    );

    let reverify_out = tokio::process::Command::new(bin)
        .args([
            "verify",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror verify after heal");
    assert!(
        reverify_out.status.success(),
        "expected exit 0 after CLI --once heal"
    );
    assert_eq!(proxy.non_get_violations(), 0);

    proxy.shutdown().await;
}

fn make_kubeconfig(ctx_name: &str, server_url: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Config
current-context: {ctx_name}
clusters:
- name: cluster-{ctx_name}
  cluster:
    server: {server_url}
contexts:
- name: {ctx_name}
  context:
    cluster: cluster-{ctx_name}
    user: user-{ctx_name}
users:
- name: user-{ctx_name}
  user: {{}}
"#
    )
}
