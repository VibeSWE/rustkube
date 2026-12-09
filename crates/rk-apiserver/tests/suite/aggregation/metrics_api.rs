//! Built-in `metrics.k8s.io/v1beta1` (`rk-metrics-api`) end to end through
//! the real HTTPS server: x509 authentication, `rk-authz` RBAC on
//! `metrics.k8s.io` `nodes` / `pods` (`get` / `list`), APF, legacy and
//! aggregated discovery, OpenAPI v2 / v3, label / field selectors,
//! metrics-server's `404` messages, `405` for writes and watches, Tables,
//! `PartialObjectMetadata(List)`, `406` for protobuf-only clients, and zero
//! storage writes (no transaction, no revision change, no WAL record).
//!
//! With the aggregation layer (this module shares the parent's rig): the
//! automanaged `onstart` `v1beta1.metrics.k8s.io` is `Available=True/Local`;
//! a metrics-server `APIService` takes routing, discovery and OpenAPI over;
//! `spec.service: null` or deleting it falls back to the built-in.
//!
//! Plus [`rk_metrics_api::KubeletHttpsSource`] scraping a real
//! `rk-kubelet-streaming` kubelet's `/metrics/resource` over mutual TLS.

use core::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};
use rk_apiserver::RestRequest;
use rk_authz::{AuthzRequest, RbacObjectCache, RbacSnapshot, ResourceAttrs};
use rk_client_api::Identity;
use rk_kubelet_streaming::stats::{ContainerResourceStats, ResourceSnapshot, ResourceStatsSource};
use rk_kubelet_streaming::{
    BackendError, ConfinedLogTarget, ContainerRef, KubeletServer, PodRef, ProcessIo, StreamRequest,
    StreamingBackend, TlsMaterial,
};
use rk_metrics_api::{
    KubeletHttpsSource, ManualClock, MetricsApi, MetricsConfig, MetricsSource, TextSource,
};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};

use super::*;

const GV: &str = "/apis/metrics.k8s.io/v1beta1";
const NODES: &str = "/apis/metrics.k8s.io/v1beta1/nodes";
const PODS: &str = "/apis/metrics.k8s.io/v1beta1/pods";
const DEFAULT_PODS: &str = "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods";
const APISERVICE: &str = "v1beta1.metrics.k8s.io";
const TABLE: &str = "application/json;as=Table;v=v1;g=meta.k8s.io";
const NS: u64 = 1_000_000_000;
/// `2026-12-05T10:00:00Z`.
const T0: u64 = 1_796_464_800 * NS;
/// The second warm-up reading: `T0 + 1s`.
const STAMP: &str = "2026-12-05T10:00:01Z";

// ---------------------------------------------------------------------------
// Deterministic kubelets
// ---------------------------------------------------------------------------

/// `(node, node millicores, node working set)`; `ghost` has no `Node`.
const KUBELETS: [(&str, u64, u64); 3] = [
    ("n1", 500, 1 << 30),
    ("n2", 250, 512 << 20),
    ("ghost", 100, 1 << 20),
];

/// `(node, namespace, pod, container, millicores, working set)`.
const CONTAINERS: [(&str, &str, &str, &str, u64, u64); 4] = [
    ("n1", "default", "web-1", "app", 100, 64 << 20),
    ("n1", "default", "web-1", "sidecar", 50, 16 << 20),
    ("n2", "default", "web-2", "app", 200, 128 << 20),
    ("n1", "kube-system", "dns-1", "coredns", 10, 32 << 20),
];

/// One kubelet's `/metrics/resource` at the clock's time: every counter
/// grows at its constant rate from `T0` (10 core-seconds already used).
fn exposition(clock: &ManualClock, node: &str) -> String {
    use rk_metrics_api::Clock as _;
    let elapsed = clock.now_unix_ns() - T0;
    let secs = |millicores: u64| {
        let ns = 10 * NS + millicores * elapsed / 1000;
        format!("{}.{:09}", ns / NS, ns % NS)
    };
    let mut out = String::new();
    for (n, m, bytes) in KUBELETS {
        if n == node {
            writeln!(out, "node_cpu_usage_seconds_total {}", secs(m)).unwrap();
            writeln!(out, "node_memory_working_set_bytes {bytes}").unwrap();
        }
    }
    for (n, ns, pod, c, m, bytes) in CONTAINERS {
        if n == node {
            let l = format!("container=\"{c}\",namespace=\"{ns}\",pod=\"{pod}\"");
            writeln!(out, "container_cpu_usage_seconds_total{{{l}}} {}", secs(m)).unwrap();
            writeln!(out, "container_memory_working_set_bytes{{{l}}} {bytes}").unwrap();
            writeln!(out, "container_start_time_seconds{{{l}}} 1796464000").unwrap();
        }
    }
    out.push_str("scrape_error 0\n");
    out
}

/// The engine over the three fake kubelets on a manual clock, warmed by two
/// rounds one second apart (`T0`, then [`STAMP`]); the clock is never
/// advanced again, so every request is answered from those rounds.
async fn engine() -> (Arc<MetricsApi>, Arc<AtomicUsize>) {
    let clock = ManualClock::at(T0);
    let scrapes = Arc::new(AtomicUsize::new(0));
    let api = MetricsApi::new(MetricsConfig::default()).with_clock(clock.clone());
    let sources: Vec<Arc<dyn MetricsSource>> = KUBELETS
        .iter()
        .map(|&(node, ..)| {
            let (c, s) = (Arc::clone(&clock), Arc::clone(&scrapes));
            Arc::new(TextSource::new(node, move || {
                s.fetch_add(1, Ordering::SeqCst);
                exposition(&c, node)
            })) as Arc<dyn MetricsSource>
        })
        .collect();
    api.set_sources(sources);
    api.scrape_now().await;
    clock.advance(Duration::from_secs(1));
    api.scrape_now().await;
    (Arc::new(api), scrapes)
}

// ---------------------------------------------------------------------------
// A write-counting store + RBAC
// ---------------------------------------------------------------------------

/// [`MvccCacher`] counting every write-path call (`txn`, `batch_txn`,
/// `compact`) — the only entry points to the revisioned log / WAL.
struct WriteCounting {
    inner: MvccCacher,
    writes: AtomicUsize,
}

impl WriteCounting {
    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

impl KvStore for WriteCounting {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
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

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.batch_txn(req).await
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.compact(rev).await
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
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

/// `system:masters` short-circuit, non-resource paths open, resources via
/// the compiled `rk-authz` snapshot; every resource decision is logged as
/// `user:verb:group:resource:namespace:name`.
struct Rbac {
    snap: RbacSnapshot,
    log: Arc<Mutex<Vec<String>>>,
}

impl rk_apiserver::Authorizer for Rbac {
    fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
        if !a.resource_request {
            return rk_apiserver::Decision::Allow;
        }
        self.log.lock().unwrap().push(format!(
            "{}:{}:{}:{}:{}:{}",
            a.identity.username, a.verb, a.api_group, a.resource, a.namespace, a.name
        ));
        if a.identity.groups.iter().any(|g| g == "system:masters") {
            return rk_apiserver::Decision::Allow;
        }
        let res = ResourceAttrs::new(a.api_group, a.resource)
            .subresource(a.subresource)
            .name(a.name);
        let req = AuthzRequest::resource(rk_authz::user_info(a.identity), a.verb, a.namespace, res);
        if self.snap.authorize(&req) == rk_authz::Decision::Allow {
            rk_apiserver::Decision::Allow
        } else {
            rk_apiserver::Decision::Deny(String::new())
        }
    }
}

/// `alice` may `get` / `list` metrics (metrics-server's
/// `system:aggregated-metrics-reader`); `bob` may not.
fn metrics_rbac() -> RbacSnapshot {
    let mut cache = RbacObjectCache::new();
    let name = "metrics-reader";
    cache.upsert_cluster_role(ClusterRole {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![PolicyRule {
            verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
            api_groups: vec!["metrics.k8s.io".to_owned()],
            resources: vec!["nodes".to_owned(), "pods".to_owned()],
            ..PolicyRule::default()
        }]),
        ..ClusterRole::default()
    });
    cache.upsert_cluster_role_binding(ClusterRoleBinding {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "alice".to_owned(),
            ..Subject::default()
        }],
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: name.to_owned(),
        },
        ..ClusterRoleBinding::default()
    });
    cache.compile()
}

// ---------------------------------------------------------------------------
// The standalone HTTPS server (no aggregation layer)
// ---------------------------------------------------------------------------

struct Server {
    cluster: ClusterCa,
    users: BTreeMap<&'static str, SignedCertificate>,
    pipeline: Arc<ApiPipeline<WriteCounting>>,
    apf: Arc<rk_apf::ApfController>,
    api: ServerHandle,
    log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    async fn start(metrics: Arc<MetricsApi>) -> Self {
        let cluster = new_ca("cluster-ca");
        let log = Arc::new(Mutex::new(Vec::new()));
        let pipeline = Arc::new(
            ApiPipeline::new(WriteCounting {
                inner: MvccCacher::new(),
                writes: AtomicUsize::new(0),
            })
            .with_authorizer(Rbac {
                snap: metrics_rbac(),
                log: Arc::clone(&log),
            })
            .with_metrics_api(metrics),
        );
        let bundle = rk_authn::CaBundle::from_single_der(cluster.cert_der()).unwrap();
        let authn = ChainAuthenticator::new(
            rk_authn::AuthenticatorChain::new()
                .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle))),
            pipeline.clone(),
        );
        let apf = Arc::new(rk_apf::ApfController::with_bootstrap(
            rk_apf::ApfConfig::default(),
        ));
        let serving = server_cert(&cluster, &["localhost"]);
        let api = ApiServer::new(Arc::clone(&pipeline))
            .with_authenticator(authn)
            .with_apf(Arc::clone(&apf))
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
        users.insert("bob", client_cert(&cluster, "bob", &["dev"]));
        Self {
            cluster,
            users,
            pipeline,
            apf,
            api,
            log,
        }
    }

    /// One HTTP/1.1 request (`user: None` = no client certificate).
    async fn raw(
        &self,
        user: Option<&str>,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap, Bytes) {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.cluster.cert_der().to_vec()))
            .unwrap();
        let b = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let cfg = match user {
            Some(u) => {
                let c = &self.users[u];
                b.with_client_auth_cert(vec![cert_of(c)], key_of(c))
                    .unwrap()
            }
            None => b.with_no_client_auth(),
        };
        let tcp = TcpStream::connect(self.api.local_addr()).await.unwrap();
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut r = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost");
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let req = r.body(Full::new(Bytes::copy_from_slice(body))).unwrap();
        let resp = timeout(T, s.send_request(req)).await.unwrap().unwrap();
        let (parts, b) = resp.into_parts();
        let b = timeout(T, b.collect()).await.unwrap().unwrap().to_bytes();
        (parts.status, parts.headers, b)
    }

    async fn call_h(&self, user: &str, path: &str, accept: &str) -> (StatusCode, HeaderMap, Value) {
        let (code, h, b) = self
            .raw(Some(user), "GET", path, &[("accept", accept)], &[])
            .await;
        let v = serde_json::from_slice(&b).unwrap_or_else(|_| json!(String::from_utf8_lossy(&b)));
        (code, h, v)
    }

    async fn get(&self, user: &str, path: &str) -> (StatusCode, Value) {
        let (code, _, v) = self.call_h(user, path, "application/json").await;
        (code, v)
    }

    async fn ok(&self, path: &str) -> Value {
        let (code, v) = self.get("admin", path).await;
        assert_eq!(code, StatusCode::OK, "{path}: {v}");
        v
    }

    async fn post(&self, path: &str, body: &Value) {
        let raw = serde_json::to_vec(body).unwrap();
        let (code, _, b) = self
            .raw(
                Some("admin"),
                "POST",
                path,
                &[("content-type", "application/json")],
                &raw,
            )
            .await;
        assert!(
            code.is_success() || code == StatusCode::CONFLICT,
            "{path}: {code} {}",
            String::from_utf8_lossy(&b)
        );
    }

    /// Namespaces, three nodes (`n3` without metrics) and four pods
    /// (`default/idle` without metrics).
    async fn seed(&self) {
        for ns in ["default", "kube-system"] {
            self.post("/api/v1/namespaces", &json!({"metadata": {"name": ns}}))
                .await;
        }
        for (name, labels) in [
            (
                "n1",
                json!({"kubernetes.io/hostname": "n1", "node-role.kubernetes.io/control-plane": ""}),
            ),
            (
                "n2",
                json!({"kubernetes.io/hostname": "n2", "tier": "worker"}),
            ),
            ("n3", json!({"tier": "worker"})),
        ] {
            self.post(
                "/api/v1/nodes",
                &json!({"metadata": {"name": name, "labels": labels}}),
            )
            .await;
        }
        for (ns, name, labels) in [
            ("default", "web-1", json!({"app": "web", "track": "stable"})),
            ("default", "web-2", json!({"app": "web", "track": "canary"})),
            ("kube-system", "dns-1", json!({"k8s-app": "kube-dns"})),
            ("default", "idle", json!({"app": "idle"})),
        ] {
            self.post(
                &format!("/api/v1/namespaces/{ns}/pods"),
                &json!({"metadata": {"name": name, "namespace": ns, "labels": labels},
                        "spec": {"containers": [{"name": "app", "image": "busybox"}]}}),
            )
            .await;
        }
    }
}

fn names(list: &Value) -> Vec<String> {
    list["items"]
        .as_array()
        .unwrap_or_else(|| panic!("not a list: {list}"))
        .iter()
        .map(|i| {
            let m = &i["metadata"];
            match m["namespace"].as_str() {
                Some(ns) => format!("{ns}/{}", m["name"].as_str().unwrap()),
                None => m["name"].as_str().unwrap().to_owned(),
            }
        })
        .collect()
}

fn expected_n1() -> Value {
    json!({
        "kind": "NodeMetrics", "apiVersion": "metrics.k8s.io/v1beta1",
        "metadata": {"name": "n1", "creationTimestamp": STAMP,
            "labels": {"kubernetes.io/hostname": "n1", "node-role.kubernetes.io/control-plane": ""}},
        "timestamp": STAMP, "window": "1s",
        "usage": {"cpu": "500m", "memory": "1Gi"}
    })
}

fn expected_web_1() -> Value {
    json!({
        "kind": "PodMetrics", "apiVersion": "metrics.k8s.io/v1beta1",
        "metadata": {"name": "web-1", "namespace": "default", "creationTimestamp": STAMP,
            "labels": {"app": "web", "track": "stable"}},
        "timestamp": STAMP, "window": "1s",
        "containers": [
            {"name": "app", "usage": {"cpu": "100m", "memory": "64Mi"}},
            {"name": "sidecar", "usage": {"cpu": "50m", "memory": "16Mi"}}
        ]
    })
}

fn assert_status(code: StatusCode, v: &Value, want: StatusCode, reason: &str, msg: &str) {
    assert_eq!(code, want, "{v}");
    assert_eq!(v["kind"], "Status", "{v}");
    assert_eq!(v["reason"], reason, "{v}");
    if !msg.is_empty() {
        assert_eq!(v["message"], msg, "{v}");
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builtin_metrics_api_over_https() {
    let (metrics, scrapes) = engine().await;
    let srv = Server::start(Arc::clone(&metrics)).await;
    srv.seed().await;
    let writes = srv.pipeline.store().writes();
    let revision = srv.pipeline.store().current_revision();
    assert!(writes > 0, "the seed wrote");

    // --- Discovery -------------------------------------------------------
    let groups = srv.ok("/apis").await;
    let g = groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "metrics.k8s.io")
        .unwrap_or_else(|| panic!("{groups}"));
    assert_eq!(
        g["preferredVersion"]["groupVersion"],
        "metrics.k8s.io/v1beta1"
    );
    let g = srv.ok("/apis/metrics.k8s.io").await;
    assert_eq!(g["versions"][0]["version"], "v1beta1");
    let rl = srv.ok(GV).await;
    assert_eq!(rl["groupVersion"], "metrics.k8s.io/v1beta1");
    let res = rl["resources"].as_array().unwrap();
    let find = |n: &str| res.iter().find(|r| r["name"] == n).unwrap().clone();
    let (nodes, pods) = (find("nodes"), find("pods"));
    // `singularName` is empty like metrics-server's (`GetSingularName()
    // == ""`), so clients derive `nodemetrics` / `podmetrics` from the kind
    // (`kubectl get podmetrics`; `tools/kubectl-top` regression).
    assert_eq!(
        (&nodes["kind"], &nodes["namespaced"], &nodes["singularName"]),
        (&json!("NodeMetrics"), &json!(false), &json!(""))
    );
    assert_eq!(nodes["verbs"], json!(["get", "list"]));
    assert_eq!(
        (
            &pods["kind"],
            &pods["namespaced"],
            &pods["verbs"],
            &pods["singularName"]
        ),
        (
            &json!("PodMetrics"),
            &json!(true),
            &json!(["get", "list"]),
            &json!("")
        )
    );
    let (code, _, agg) = srv
        .call_h(
            "alice",
            "/apis",
            "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let m = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == "metrics.k8s.io")
        .unwrap_or_else(|| panic!("{agg}"));
    let v = &m["versions"][0];
    assert_eq!(v["version"], "v1beta1");
    let scopes: Vec<(String, String, String, String)> = v["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["resource"].as_str().unwrap().to_owned(),
                r["scope"].as_str().unwrap().to_owned(),
                r["responseKind"]["kind"].as_str().unwrap().to_owned(),
                r["singularResource"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        scopes,
        [
            (
                "nodes".into(),
                "Cluster".into(),
                "NodeMetrics".into(),
                String::new()
            ),
            (
                "pods".into(),
                "Namespaced".into(),
                "PodMetrics".into(),
                String::new()
            )
        ]
    );

    // --- OpenAPI v2 / v3 -------------------------------------------------
    let v2 = srv.ok("/openapi/v2").await;
    let paths = &v2["paths"];
    for p in [
        NODES.to_owned(),
        format!("{NODES}/{{name}}"),
        PODS.to_owned(),
        format!("{GV}/namespaces/{{namespace}}/pods"),
        format!("{GV}/namespaces/{{namespace}}/pods/{{name}}"),
    ] {
        let item = &paths[p.as_str()];
        assert!(item["get"].is_object(), "{p}: {item}");
        for w in ["post", "put", "patch", "delete"] {
            assert!(item.get(w).is_none(), "{p} must not offer {w}");
        }
    }
    let defs = v2["definitions"].as_object().unwrap();
    assert!(
        defs.keys().any(|k| k.ends_with(".NodeMetrics")),
        "NodeMetrics definition"
    );
    assert!(
        defs.keys().any(|k| k.ends_with(".PodMetrics")),
        "PodMetrics definition"
    );
    let idx = srv.ok("/openapi/v3").await;
    let url = idx["paths"]["apis/metrics.k8s.io/v1beta1"]["serverRelativeURL"]
        .as_str()
        .unwrap_or_else(|| panic!("{idx}"))
        .to_owned();
    let v3 = srv.ok(&url).await;
    assert!(v3["paths"][NODES]["get"].is_object(), "{v3}");
    assert!(v3["paths"][NODES].get("post").is_none());
    // JSON-only GET / LIST operations without watch parameters or paths:
    // the built-in serves neither protobuf / YAML nor watches.
    let watch_params = ["watch", "allowWatchBookmarks", "sendInitialEvents"];
    let param_names = |op: &Value| -> Vec<String> {
        op["parameters"]
            .as_array()
            .map(|ps| {
                ps.iter()
                    .filter_map(|p| p["name"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    for p in [
        NODES.to_owned(),
        format!("{NODES}/{{name}}"),
        PODS.to_owned(),
        format!("{GV}/namespaces/{{namespace}}/pods"),
        format!("{GV}/namespaces/{{namespace}}/pods/{{name}}"),
    ] {
        let op = &paths[p.as_str()]["get"];
        assert_eq!(op["produces"], json!(["application/json"]), "{p}: {op}");
        let names = param_names(op);
        for w in watch_params {
            assert!(
                !names.iter().any(|n| n == w),
                "{p} must not take {w}: {names:?}"
            );
        }
        let op3 = &v3["paths"][p.as_str()]["get"];
        let media: Vec<&String> = op3["responses"]["200"]["content"]
            .as_object()
            .unwrap_or_else(|| panic!("{p}: {op3}"))
            .keys()
            .collect();
        assert_eq!(media, ["application/json"], "{p}");
        let names = param_names(op3);
        for w in watch_params {
            assert!(!names.iter().any(|n| n == w), "{p} (v3) must not take {w}");
        }
    }
    let list_params = param_names(&paths[NODES]["get"]);
    assert!(
        list_params.iter().any(|n| n == "labelSelector"),
        "{list_params:?}"
    );
    assert!(
        list_params.iter().any(|n| n == "fieldSelector"),
        "{list_params:?}"
    );
    assert_eq!(
        paths[NODES]["get"]["description"],
        "list objects of kind NodeMetrics"
    );
    for doc in [&v2["paths"], &v3["paths"]] {
        let watch_paths: Vec<&String> = doc
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(&format!("{GV}/watch")))
            .collect();
        assert!(watch_paths.is_empty(), "{watch_paths:?}");
    }

    // --- get / list ------------------------------------------------------
    assert_eq!(srv.ok(&format!("{NODES}/n1")).await, expected_n1());
    let list = srv.ok(NODES).await;
    assert_eq!(
        (&list["kind"], &list["apiVersion"], &list["metadata"]),
        (
            &json!("NodeMetricsList"),
            &json!("metrics.k8s.io/v1beta1"),
            &json!({})
        )
    );
    // `ghost` has no Node object, `n3` has no metrics.
    assert_eq!(names(&list), ["n1", "n2"]);
    assert_eq!(list["items"][0], expected_n1());
    assert_eq!(
        list["items"][1]["usage"],
        json!({"cpu": "250m", "memory": "512Mi"})
    );
    assert_eq!(
        names(
            &srv.ok(&format!("{NODES}?labelSelector=tier%3Dworker"))
                .await
        ),
        ["n2"]
    );
    assert_eq!(
        names(
            &srv.ok(&format!(
                "{NODES}?labelSelector=node-role.kubernetes.io%2Fcontrol-plane"
            ))
            .await
        ),
        ["n1"]
    );
    assert_eq!(
        names(
            &srv.ok(&format!("{NODES}?fieldSelector=metadata.name%3Dn2"))
                .await
        ),
        ["n2"]
    );
    assert_eq!(
        names(
            &srv.ok(&format!("{NODES}?fieldSelector=metadata.name!%3Dn2"))
                .await
        ),
        ["n1"]
    );
    let (code, v) = srv
        .get(
            "admin",
            &format!("{NODES}?fieldSelector=spec.unschedulable%3Dtrue"),
        )
        .await;
    assert_status(
        code,
        &v,
        StatusCode::BAD_REQUEST,
        "BadRequest",
        "\"spec.unschedulable\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\"",
    );
    let (code, v) = srv
        .get("admin", &format!("{NODES}?labelSelector=a%20in%20(b"))
        .await;
    assert_status(code, &v, StatusCode::BAD_REQUEST, "BadRequest", "");
    let (code, v) = srv.get("admin", &format!("{NODES}/n3")).await;
    assert_status(
        code,
        &v,
        StatusCode::NOT_FOUND,
        "NotFound",
        "nodemetrics.metrics.k8s.io \"n3\" not found",
    );
    let (code, v) = srv.get("admin", &format!("{NODES}/nope")).await;
    assert_status(
        code,
        &v,
        StatusCode::NOT_FOUND,
        "NotFound",
        "node \"nope\" not found",
    );
    let (code, v) = srv
        .get("admin", &format!("{GV}/namespaces/default/nodes"))
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND, "{v}");
    let (code, v) = srv.get("admin", &format!("{GV}/flunders")).await;
    assert_eq!(code, StatusCode::NOT_FOUND, "{v}");

    let all = srv.ok(PODS).await;
    assert_eq!(all["kind"], "PodMetricsList");
    assert_eq!(
        names(&all),
        ["default/web-1", "default/web-2", "kube-system/dns-1"]
    );
    assert_eq!(
        names(&srv.ok(DEFAULT_PODS).await),
        ["default/web-1", "default/web-2"]
    );
    assert_eq!(
        names(
            &srv.ok(&format!(
                "{DEFAULT_PODS}?labelSelector=app%3Dweb,track%3Dcanary"
            ))
            .await
        ),
        ["default/web-2"]
    );
    assert_eq!(
        names(
            &srv.ok(&format!(
                "{PODS}?fieldSelector=metadata.namespace%3Dkube-system"
            ))
            .await
        ),
        ["kube-system/dns-1"]
    );
    assert_eq!(
        names(&srv.ok(&format!("{PODS}?labelSelector=k8s-app")).await),
        ["kube-system/dns-1"]
    );
    assert_eq!(
        srv.ok(&format!("{DEFAULT_PODS}/web-1")).await,
        expected_web_1()
    );
    let (code, v) = srv.get("admin", &format!("{DEFAULT_PODS}/idle")).await;
    assert_status(
        code,
        &v,
        StatusCode::NOT_FOUND,
        "NotFound",
        "podmetrics.metrics.k8s.io \"default/idle\" not found",
    );
    let (code, v) = srv.get("admin", &format!("{DEFAULT_PODS}/nope")).await;
    assert_status(
        code,
        &v,
        StatusCode::NOT_FOUND,
        "NotFound",
        "pod \"nope\" not found",
    );

    // --- 405: writes and watches ----------------------------------------
    let patch = [("content-type", "application/merge-patch+json")];
    let json_ct = [("content-type", "application/json")];
    for (method, path, headers) in [
        ("POST", NODES.to_owned(), &json_ct[..]),
        ("PUT", format!("{NODES}/n1"), &json_ct[..]),
        ("PATCH", format!("{NODES}/n1"), &patch[..]),
        ("DELETE", format!("{NODES}/n1"), &[][..]),
        ("DELETE", DEFAULT_PODS.to_owned(), &[][..]),
        ("POST", DEFAULT_PODS.to_owned(), &json_ct[..]),
        ("GET", format!("{NODES}?watch=true"), &[][..]),
        ("GET", format!("{DEFAULT_PODS}?watch=1"), &[][..]),
    ] {
        let body: &[u8] = if method == "GET" || method == "DELETE" {
            b""
        } else {
            b"{}"
        };
        let (code, _, b) = srv.raw(Some("admin"), method, &path, headers, body).await;
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        assert_status(
            code,
            &v,
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "",
        );
    }
    // Upstream `requestinfo.go:222`: named `GET ?watch=true` keeps verb `get`
    // and returns `200 NodeMetrics`, never `405` watch.
    let (code, _, b) = srv
        .raw(
            Some("admin"),
            "GET",
            &format!("{NODES}/n1?watch=true"),
            &[],
            b"",
        )
        .await;
    let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
    assert_eq!(
        code,
        StatusCode::OK,
        "named metrics ?watch=true must return 200: {v}"
    );
    assert_eq!(v["kind"], "NodeMetrics", "{v}");

    // --- Table / PartialObjectMetadata / 406 -----------------------------
    let (code, _, t) = srv.call_h("admin", NODES, TABLE).await;
    assert_eq!(code, StatusCode::OK, "{t}");
    assert_eq!(
        (&t["kind"], &t["apiVersion"]),
        (&json!("Table"), &json!("meta.k8s.io/v1"))
    );
    let cols: Vec<&str> = t["columnDefinitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(cols, ["Name", "cpu", "memory", "Window"]);
    assert_eq!(t["rows"][0]["cells"], json!(["n1", "500m", "1Gi", "1s"]));
    assert_eq!(t["rows"][1]["cells"], json!(["n2", "250m", "512Mi", "1s"]));
    assert_eq!(t["rows"][0]["object"]["kind"], "PartialObjectMetadata");
    assert_eq!(t["rows"][0]["object"]["metadata"]["name"], "n1");
    let (_, _, t) = srv
        .call_h("admin", &format!("{NODES}/n1?includeObject=Object"), TABLE)
        .await;
    assert_eq!(t["rows"][0]["object"], expected_n1());
    let (_, _, t) = srv
        .call_h("admin", &format!("{DEFAULT_PODS}/web-1"), TABLE)
        .await;
    assert_eq!(
        t["rows"][0]["cells"],
        json!(["web-1", "150m", "80Mi", "1s"])
    );
    let (_, _, t) = srv
        .call_h("admin", &format!("{PODS}?includeObject=None"), TABLE)
        .await;
    assert_eq!(t["rows"].as_array().unwrap().len(), 3);
    // An invalid `includeObject` with Table output is a 400 (validated after
    // negotiation, before any scrape or read), for gets and lists alike.
    for path in [format!("{NODES}/n1"), NODES.to_owned(), PODS.to_owned()] {
        let (code, _, v) = srv
            .call_h("admin", &format!("{path}?includeObject=Bogus"), TABLE)
            .await;
        assert_status(
            code,
            &v,
            StatusCode::BAD_REQUEST,
            "BadRequest",
            "Unable to convert to Table as requested: includeObject: Invalid value: \"Bogus\": must be 'Metadata', 'Object', 'None', or empty",
        );
    }
    // Without Table output the parameter is ignored (like upstream).
    let (code, _, _) = srv
        .call_h(
            "admin",
            &format!("{NODES}/n1?includeObject=Bogus"),
            "application/json",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(t["rows"][0].get("object").is_none(), "{t}");
    let (code, _, p) = srv
        .call_h(
            "admin",
            DEFAULT_PODS,
            "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{p}");
    assert_eq!(p["kind"], "PartialObjectMetadataList");
    assert_eq!(names(&p), ["default/web-1", "default/web-2"]);
    let (code, _, p) = srv
        .call_h(
            "admin",
            &format!("{NODES}/n2"),
            "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io",
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{p}");
    assert_eq!(p["kind"], "PartialObjectMetadata");
    assert_eq!(p["metadata"]["labels"]["tier"], "worker");
    let (code, _, _) = srv
        .call_h("admin", NODES, "application/vnd.kubernetes.protobuf")
        .await;
    assert_eq!(code, StatusCode::NOT_ACCEPTABLE);
    // `kubectl`'s usual Accept falls back to JSON.
    let (code, h, _) = srv
        .call_h(
            "admin",
            NODES,
            "application/vnd.kubernetes.protobuf, application/json",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "no-cache, private");

    // --- Authentication, RBAC and APF -----------------------------------
    let dispatched = srv.apf.metrics().dispatched_total;
    let (code, h, v) = srv.call_h("alice", NODES, "application/json").await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(
        h.contains_key("x-kubernetes-pf-flowschema-uid"),
        "APF classified"
    );
    assert!(h.contains_key("x-kubernetes-pf-prioritylevel-uid"));
    assert!(srv.apf.metrics().dispatched_total > dispatched);
    let (code, v) = srv.get("alice", &format!("{DEFAULT_PODS}/web-1")).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    let (code, v) = srv.get("bob", NODES).await;
    assert_status(code, &v, StatusCode::FORBIDDEN, "Forbidden", "");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("cannot list resource \"nodes\" in API group \"metrics.k8s.io\""),
        "{v}"
    );
    let (code, v) = srv.get("bob", &format!("{DEFAULT_PODS}/web-1")).await;
    assert_status(code, &v, StatusCode::FORBIDDEN, "Forbidden", "");
    // Authorization precedes the verb check (upstream filter order).
    let (code, _, b) = srv.raw(Some("alice"), "POST", NODES, &json_ct, b"{}").await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "{}",
        String::from_utf8_lossy(&b)
    );
    let (code, _, _) = srv.raw(None, "GET", NODES, &[], &[]).await;
    assert!(
        matches!(code, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        "anonymous: {code}"
    );
    let log = srv.log.lock().unwrap().clone();
    for want in [
        "alice:list:metrics.k8s.io:nodes::",
        "alice:get:metrics.k8s.io:pods:default:web-1",
        "bob:list:metrics.k8s.io:nodes::",
        "alice:create:metrics.k8s.io:nodes::",
        "admin:watch:metrics.k8s.io:nodes::",
        "admin:get:metrics.k8s.io:nodes::n1",
        "admin:deletecollection:metrics.k8s.io:pods:default:",
        "admin:list:metrics.k8s.io:pods::",
    ] {
        assert!(log.iter().any(|l| l == want), "{want} not in {log:#?}");
    }
    assert!(
        !log.iter()
            .any(|l| l == "admin:watch:metrics.k8s.io:nodes::n1"),
        "named metrics ?watch=true must never authorize watch: {log:#?}"
    );

    // --- Zero writes -----------------------------------------------------
    assert_eq!(
        srv.pipeline.store().writes(),
        writes,
        "metrics requests never write"
    );
    assert_eq!(srv.pipeline.store().current_revision(), revision);
    // The two warm-up readings per kubelet, reused since: a warm store
    // within the cache interval never scrapes again.
    assert_eq!(scrapes.load(Ordering::SeqCst), 2 * KUBELETS.len());
    assert_eq!(metrics.scrape_rounds(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_server_apiservice_takes_over_and_falls_back() {
    let (metrics, _) = engine().await;
    let mut rig = Rig::start_full(|c| c, |p| p.with_metrics_api(Arc::clone(&metrics))).await;
    // The built-in is a local, automanaged `onstart` APIService with
    // metrics-server's priorities.
    let (st, reason, _) = rig.available(APISERVICE).await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Local"));
    let a = rig.get_api_service(APISERVICE).await;
    assert_eq!(
        a["metadata"]["labels"]["kube-aggregator.kubernetes.io/automanaged"],
        "onstart"
    );
    assert_eq!(a["spec"]["groupPriorityMinimum"], 100);
    assert_eq!(a["spec"]["versionPriority"], 100);
    assert!(a["spec"].get("service").is_none_or(Value::is_null), "{a}");
    rig.admin(
        "POST",
        "/api/v1/nodes",
        &json!({"metadata": {"name": "n1"}}),
    )
    .await;
    let local = |v: &Value| names(v) == ["n1"];
    let v = rig.admin("GET", NODES, &Value::Null).await;
    assert!(local(&v), "{v}");
    let local_op =
        rig.admin("GET", "/openapi/v2", &Value::Null).await["paths"][NODES]["get"]["operationId"]
            .clone();
    assert!(local_op.is_string());

    // metrics-server's manifest is applied over it (kubectl merges the
    // labels: the `onstart` one stays — the takeover still sticks).
    let ext = rig.start_metrics_server().await;
    rig.service("kube-system", "metrics-server").await;
    let take_over = |mut a: Value, ca: String| {
        a["metadata"]["labels"]["k8s-app"] = json!("metrics-server");
        a["spec"]["service"] =
            json!({"namespace": "kube-system", "name": "metrics-server", "port": 443});
        a["spec"]["caBundle"] = json!(ca);
        a
    };
    let a = take_over(rig.get_api_service(APISERVICE).await, rig.ext_ca_bundle());
    rig.admin("PUT", &format!("{APISERVICES}/{APISERVICE}"), &a)
        .await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available(APISERVICE).await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");
    assert!(rig.get_api_service(APISERVICE).await["spec"]["service"].is_object());
    assert_remote(&rig, &ext).await;
    // A restart (a second server over the same storage) re-registers its
    // `onstart` APIServices but never takes the user's takeover back.
    let restarted = ApiPipeline::new(rig.pipeline.store().clone())
        .with_aggregation(
            AggregationConfig::generate(rig.cluster.cert_pem())
                .unwrap()
                .with_resync_interval(Duration::from_secs(3600)),
        )
        .with_metrics_api(Arc::clone(&metrics));
    timeout(T, restarted.reconcile_aggregation())
        .await
        .unwrap()
        .unwrap();
    let a = restarted
        .get::<rk_api_apiregistration::APIService>("", APISERVICE, "")
        .await
        .unwrap();
    let svc = a.spec.service.expect("still taken over after a restart");
    assert_eq!(
        (svc.namespace.as_str(), svc.name.as_str()),
        ("kube-system", "metrics-server")
    );
    drop(restarted);
    // In-process callers never get local data for a remote group-version.
    let id = Identity::new("admin").with_group("system:masters");
    let reply = rig
        .pipeline
        .handle(&RestRequest {
            method: rk_wire::Method::Get,
            target: NODES,
            accept: "application/json",
            content_type: "",
            body: &[],
            identity: &id,
            user_agent: "test",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    assert_eq!(reply.into_response().map(|r| r.code), Some(503));

    // `spec.service: null` hands it back to the built-in.
    let mut a = rig.get_api_service(APISERVICE).await;
    a["spec"]["service"] = Value::Null;
    a["spec"]["caBundle"] = Value::Null;
    rig.admin("PUT", &format!("{APISERVICES}/{APISERVICE}"), &a)
        .await;
    rig.reconcile().await;
    assert_eq!(rig.available(APISERVICE).await.1, "Local");
    assert_local(&rig, &local_op).await;

    // Taken over again, then deleted: the built-in serves again, and its
    // local `onstart` APIService is registered again (a reconcile loop,
    // not a once-per-process seed).
    let a = take_over(rig.get_api_service(APISERVICE).await, rig.ext_ca_bundle());
    rig.admin("PUT", &format!("{APISERVICES}/{APISERVICE}"), &a)
        .await;
    rig.reconcile().await;
    assert_remote(&rig, &ext).await;
    rig.admin(
        "DELETE",
        &format!("{APISERVICES}/{APISERVICE}"),
        &Value::Null,
    )
    .await;
    rig.reconcile().await;
    assert_local(&rig, &local_op).await;
    let back = rig.get_api_service(APISERVICE).await;
    assert_eq!(
        back["metadata"]["labels"]["kube-aggregator.kubernetes.io/automanaged"], "onstart",
        "{back}"
    );
    assert!(
        back["spec"].get("service").is_none_or(Value::is_null),
        "{back}"
    );
    assert_eq!(rig.available(APISERVICE).await.1, "Local");

    // A stock metrics-server CREATE (Helm / `kubectl create`) over the
    // local one: `201`, never `409 AlreadyExists`, and it is proxied.
    let mut created = take_over(back, rig.ext_ca_bundle());
    let obj = created.as_object_mut().unwrap();
    obj["metadata"] = json!({
        "name": APISERVICE,
        "labels": {"k8s-app": "metrics-server"},
    });
    obj.remove("status");
    rig.admin("POST", APISERVICES, &created).await;
    rig.reconcile().await;
    let (st, reason, msg) = rig.available(APISERVICE).await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");
    assert_remote(&rig, &ext).await;
}

/// Whether `a` (an `APIService` JSON) carries an `Available` condition with
/// the `Local` reason.
fn has_local_available(a: &Value) -> bool {
    a["status"]["conditions"].as_array().is_some_and(|cs| {
        cs.iter()
            .any(|c| c["type"] == "Available" && c["reason"] == "Local")
    })
}

/// A local → Service takeover, by PATCH (`kubectl apply` of metrics-server's
/// `components.yaml`) or PUT, drops the stale `Available=True` / `Local` in
/// the write itself: neither the write's response nor a GET right after it
/// reads the Service-backed `APIService` as available before the first
/// discovery probe, which then writes the real `Passed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn takeover_drops_the_stale_local_available_before_the_probe() {
    let (metrics, _) = engine().await;
    let mut rig = Rig::start_full(|c| c, |p| p.with_metrics_api(Arc::clone(&metrics))).await;
    let (st, reason, _) = rig.available(APISERVICE).await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Local"));
    let _ext = rig.start_metrics_server().await;
    rig.service("kube-system", "metrics-server").await;
    let path = format!("{APISERVICES}/{APISERVICE}");
    let service = json!({"namespace": "kube-system", "name": "metrics-server", "port": 443});

    // PATCH (merge patch, in process: the HTTPS rig always sends JSON).
    let id = Identity::new("admin").with_group("system:masters");
    let patch = json!({"spec": {"service": service.clone(), "caBundle": rig.ext_ca_bundle()}});
    let body = serde_json::to_vec(&patch).unwrap();
    let reply = rig
        .pipeline
        .handle(&RestRequest {
            method: rk_wire::Method::Patch,
            target: &path,
            accept: "application/json",
            content_type: "application/merge-patch+json",
            body: &body,
            identity: &id,
            user_agent: "test",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await
        .into_response()
        .expect("a PATCH answers with a complete response");
    let patched: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(reply.code, 200, "{patched}");
    assert!(patched["spec"]["service"].is_object(), "{patched}");
    assert!(!has_local_available(&patched), "PATCH response: {patched}");
    let got = rig.get_api_service(APISERVICE).await;
    assert!(!has_local_available(&got), "GET after PATCH: {got}");
    rig.reconcile().await;
    let (st, reason, msg) = rig.available(APISERVICE).await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");

    // Back to local: `Local` again once reconciled (and kept on a no-op PUT).
    let mut a = rig.get_api_service(APISERVICE).await;
    a["spec"]["service"] = Value::Null;
    a["spec"]["caBundle"] = Value::Null;
    rig.admin("PUT", &path, &a).await;
    rig.reconcile().await;
    assert_eq!(rig.available(APISERVICE).await.1, "Local");
    let same = rig.get_api_service(APISERVICE).await;
    let put = rig.admin("PUT", &path, &same).await;
    assert!(
        has_local_available(&put),
        "a local APIService stays Local: {put}"
    );

    // PUT takeover: same guarantee.
    let mut a = put;
    a["spec"]["service"] = service;
    a["spec"]["caBundle"] = json!(rig.ext_ca_bundle());
    let put = rig.admin("PUT", &path, &a).await;
    assert!(put["spec"]["service"].is_object(), "{put}");
    assert!(!has_local_available(&put), "PUT response: {put}");
    let got = rig.get_api_service(APISERVICE).await;
    assert!(!has_local_available(&got), "GET after PUT: {got}");
    rig.reconcile().await;
    let (st, reason, msg) = rig.available(APISERVICE).await;
    assert_eq!((st.as_str(), reason.as_str()), ("True", "Passed"), "{msg}");
}

/// Routing, discovery and OpenAPI all come from the remote metrics-server.
async fn assert_remote(rig: &Rig, ext: &Ext) {
    let (code, v) = rig.call("alice", "GET", NODES, &Value::Null).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert_eq!(names(&v), ["remote-node"]);
    assert!(
        ext.seen_path(NODES)
            .iter()
            .any(|s| s.user.as_deref() == Some("alice")),
        "proxied as alice"
    );
    let rl = rig.admin("GET", GV, &Value::Null).await;
    assert_eq!(rl["resources"][0]["categories"], json!(["remote"]), "{rl}");
    let agg = rig.aggregated_discovery().await;
    let g = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == "metrics.k8s.io")
        .unwrap_or_else(|| panic!("{agg}"));
    assert_eq!(g["versions"][0]["freshness"], "Current");
    assert_eq!(
        g["versions"][0]["resources"][0]["categories"],
        json!(["remote"]),
        "{g}"
    );
    let v2 = rig.admin("GET", "/openapi/v2", &Value::Null).await;
    assert_eq!(
        v2["paths"][NODES]["get"]["operationId"],
        "remoteListNodeMetrics"
    );
    let idx = rig.admin("GET", "/openapi/v3", &Value::Null).await;
    let url = idx["paths"]["apis/metrics.k8s.io/v1beta1"]["serverRelativeURL"]
        .as_str()
        .unwrap()
        .to_owned();
    let v3 = rig.admin("GET", &url, &Value::Null).await;
    assert_eq!(v3, remote_openapi_v3());
}

/// Routing, discovery and OpenAPI all come from the built-in again.
async fn assert_local(rig: &Rig, local_op: &Value) {
    let (code, v) = rig.call("alice", "GET", NODES, &Value::Null).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert_eq!(names(&v), ["n1"]);
    let rl = rig.admin("GET", GV, &Value::Null).await;
    let nodes = rl["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "nodes")
        .unwrap()
        .clone();
    assert!(
        nodes
            .get("categories")
            .is_none_or(|c| c != &json!(["remote"])),
        "{rl}"
    );
    assert_eq!(nodes["kind"], "NodeMetrics");
    let agg = rig.aggregated_discovery().await;
    let g = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == "metrics.k8s.io")
        .unwrap_or_else(|| panic!("{agg}"));
    assert_eq!(g["versions"][0]["freshness"], "Current");
    let v2 = rig.admin("GET", "/openapi/v2", &Value::Null).await;
    assert_eq!(&v2["paths"][NODES]["get"]["operationId"], local_op);
    let idx = rig.admin("GET", "/openapi/v3", &Value::Null).await;
    let url = idx["paths"]["apis/metrics.k8s.io/v1beta1"]["serverRelativeURL"]
        .as_str()
        .unwrap()
        .to_owned();
    let v3 = rig.admin("GET", &url, &Value::Null).await;
    assert_ne!(v3, remote_openapi_v3());
    assert!(v3["paths"][NODES]["get"].is_object());
}

// ---------------------------------------------------------------------------
// The remote metrics-server (served by the parent's mock extension)
// ---------------------------------------------------------------------------

fn remote_openapi_v3() -> Value {
    json!({
        "openapi": "3.0.0",
        "info": {"title": "metrics-server", "version": "v0.7"},
        "paths": {NODES: {"get": {"operationId": "remoteListNodeMetrics",
            "responses": {"200": {"description": "OK"}}}}},
        "components": {"schemas": {}}
    })
}

/// metrics-server's endpoints (`GET` only).
pub(super) fn remote_metrics_server(path: &str) -> Response<ExtBody> {
    let resource = |name: &str, kind: &str, namespaced: bool| {
        json!({"name": name, "singularName": "", "namespaced": namespaced, "kind": kind,
               "verbs": ["get", "list"], "categories": ["remote"]})
    };
    match path {
        GV => json_resp(
            200,
            &json!({"kind": "APIResourceList", "apiVersion": "v1",
                "groupVersion": "metrics.k8s.io/v1beta1",
                "resources": [resource("nodes", "NodeMetrics", false),
                              resource("pods", "PodMetrics", true)]}),
        ),
        NODES => json_resp(
            200,
            &json!({"kind": "NodeMetricsList", "apiVersion": "metrics.k8s.io/v1beta1",
                "metadata": {},
                "items": [{"metadata": {"name": "remote-node",
                                        "creationTimestamp": "2026-12-05T00:00:00Z"},
                           "timestamp": "2026-12-05T00:00:00Z", "window": "20s",
                           "usage": {"cpu": "7m", "memory": "7Mi"}}]}),
        ),
        "/openapi/v2" => json_resp(
            200,
            &json!({"swagger": "2.0", "info": {"title": "metrics-server", "version": "v0.7"},
                "paths": {NODES: {"get": {"operationId": "remoteListNodeMetrics",
                    "responses": {"200": {"description": "OK"}}}}},
                "definitions": {}}),
        ),
        "/openapi/v3" => json_resp(
            200,
            &json!({"paths": {"apis/metrics.k8s.io/v1beta1": {
                "serverRelativeURL": "/openapi/v3/apis/metrics.k8s.io/v1beta1?hash=REMOTE"}}}),
        ),
        "/openapi/v3/apis/metrics.k8s.io/v1beta1" => json_resp(200, &remote_openapi_v3()),
        _ => status(
            404,
            "NotFound",
            "the server could not find the requested resource",
        ),
    }
}

// ---------------------------------------------------------------------------
// KubeletHttpsSource against a real mTLS kubelet
// ---------------------------------------------------------------------------

/// No streaming (only `/metrics/resource` is exercised).
struct NoStreams;

impl StreamingBackend for NoStreams {
    fn exec<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> rk_kubelet_streaming::backend::BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async { Err(BackendError::not_found("unused")) })
    }

    fn attach<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> rk_kubelet_streaming::backend::BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async { Err(BackendError::not_found("unused")) })
    }

    fn dial<'a>(
        &'a self,
        _pod: &'a PodRef,
        _port: u16,
    ) -> rk_kubelet_streaming::backend::BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(async { Err(BackendError::not_found("unused")) })
    }

    fn log_target(
        &self,
        _target: &ContainerRef,
        _previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        Err(BackendError::not_found("unused"))
    }

    fn log_path(&self, _target: &ContainerRef, _previous: bool) -> Result<PathBuf, BackendError> {
        Err(BackendError::not_found("unused"))
    }
}

/// Every snapshot adds half a core-second (node) / 0.2 (container).
struct Counting(AtomicU64);

impl ResourceStatsSource for Counting {
    fn snapshot(&self) -> ResourceSnapshot {
        let n = self.0.fetch_add(1, Ordering::SeqCst) as f64;
        ResourceSnapshot {
            node_cpu_usage_seconds: Some(100.0 + 0.5 * n),
            node_memory_working_set_bytes: Some(256 << 20),
            pods: Vec::new(),
            containers: vec![ContainerResourceStats {
                namespace: "default".to_owned(),
                pod: "web-1".to_owned(),
                container: "app".to_owned(),
                cpu_usage_seconds: Some(3.0 + 0.25 * n),
                memory_working_set_bytes: Some(48 << 20),
                start_time_seconds: 1_796_464_000.0,
            }],
            scrape_error: false,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kubelet_https_source_scrapes_a_real_kubelet_over_mtls() {
    let ca = new_ca("kubelet-ca");
    let serving = server_cert(&ca, &["localhost"]);
    let bundle = rk_authn::CaBundle::from_single_der(ca.cert_der()).unwrap();
    let chain = rk_authn::AuthenticatorChain::new()
        .with_x509(Arc::new(rk_authn::X509Authenticator::new(bundle)));
    let lookup: Arc<dyn rk_authn::BoundObjectLookup> =
        Arc::new(rk_authn::InMemoryBoundObjectStore::new());
    let authn = Arc::new(rk_kubelet_streaming::auth::ChainAuthenticator::new(
        Arc::new(chain),
        lookup,
    ));
    // Only `system:masters` (the apiserver's kubelet client) is allowed.
    let authz = Arc::new(rk_kubelet_streaming::auth::AuthzAdapter::new(Arc::new(
        rk_authz::PrivilegedGroups::new(vec!["system:masters".to_owned()]),
    )));
    let kubelet = KubeletServer::new(
        "node-a",
        TlsMaterial {
            cert_chain: vec![cert_of(&serving)],
            key: key_of(&serving),
            client_ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
        },
        authn,
        authz,
        Arc::new(NoStreams),
    )
    .unwrap()
    .with_stats(Arc::new(Counting(AtomicU64::new(0))))
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();
    let addr = kubelet.local_addr();

    let client_cfg = |user: &str, groups: &[&str], trust: &ClusterCa| {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(trust.cert_der().to_vec()))
            .unwrap();
        let c = client_cert(&ca, user, groups);
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(vec![cert_of(&c)], key_of(&c))
                .unwrap(),
        )
    };
    let name = ServerName::try_from("localhost").unwrap();
    let source = |node: &str, cfg| -> Arc<dyn MetricsSource> {
        Arc::new(KubeletHttpsSource::new(node, addr, name.clone(), cfg))
    };
    let clock = ManualClock::at(T0);
    let metrics = MetricsApi::new(MetricsConfig::default()).with_clock(clock.clone());
    let other_ca = new_ca("not-the-kubelet-ca");
    metrics.set_sources(vec![
        source(
            "node-a",
            client_cfg("system:kube-apiserver", &["system:masters"], &ca),
        ),
        // Unauthorized client: the kubelet answers 403.
        source("node-forbidden", client_cfg("mallory", &[], &ca)),
        // Untrusted kubelet serving certificate: the TLS handshake fails.
        source(
            "node-untrusted",
            client_cfg("system:kube-apiserver", &["system:masters"], &other_ca),
        ),
    ]);
    timeout(T, metrics.ensure_fresh()).await.unwrap();
    let node = metrics.node("node-a").expect("node-a scraped twice");
    assert_eq!(node.usage.cpu_nanocores, 500_000_000);
    assert_eq!(node.usage.memory_bytes, 256 << 20);
    assert_eq!(node.usage.window_ns, NS);
    let pods = metrics.pods(None);
    assert_eq!(pods.len(), 1);
    assert_eq!(
        (pods[0].namespace.as_str(), pods[0].name.as_str()),
        ("default", "web-1")
    );
    assert_eq!(pods[0].containers[0].usage.cpu_nanocores, 250_000_000);
    assert_eq!(pods[0].containers[0].usage.memory_bytes, 48 << 20);
    assert!(metrics.node("node-forbidden").is_none());
    assert!(metrics.node("node-untrusted").is_none());
    let errors = metrics.scrape_errors();
    assert!(!errors.contains_key("node-a"), "{errors:?}");
    assert!(errors["node-forbidden"].contains("403"), "{errors:?}");
    assert!(errors.contains_key("node-untrusted"), "{errors:?}");
    kubelet.shutdown().await;
}

/// P1-4: other resources of `metrics.k8s.io/v1beta1` are CRDs, routed and
/// discovered next to the built-in `nodes` / `pods`; a CRD claiming the
/// built-in names is never established and changes neither routing nor
/// discovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_group_crds_coexist_but_never_shadow_nodes_or_pods() {
    use crate::common::{call, json_of};
    use rk_wire::Method;

    const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    let crd = |plural: &str, singular: &str, kind: &str, scope: &str| {
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": format!("{plural}.metrics.k8s.io")},
            "spec": {
                "group": "metrics.k8s.io",
                "scope": scope,
                "names": {"plural": plural, "singular": singular, "kind": kind},
                "versions": [{
                    "name": "v1beta1", "served": true, "storage": true,
                    "schema": {"openAPIV3Schema": {
                        "type": "object",
                        "properties": {"spec": {"type": "object", "properties": {
                            "size": {"type": "integer"}
                        }}}
                    }}
                }]
            }
        })
    };
    let condition = |c: &Value, t: &str| -> Value {
        c["status"]["conditions"]
            .as_array()
            .and_then(|cs| cs.iter().find(|x| x["type"] == t).cloned())
            .unwrap_or(Value::Null)
    };
    let discovered = |api: &ApiPipeline<MvccCacher>| -> Vec<(String, String)> {
        let (code, rl) = json_of(call(api, Method::Get, GV, &Value::Null));
        assert_eq!(code, 200, "{rl}");
        rl["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().to_owned(),
                    r["kind"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };

    let (metrics, _) = engine().await;
    let api = ApiPipeline::new(MvccCacher::new())
        .with_crds()
        .with_metrics_api(Arc::clone(&metrics));
    let (code, n) = json_of(call(
        &api,
        Method::Post,
        "/api/v1/nodes",
        &json!({"metadata": {"name": "n1"}}),
    ));
    assert_eq!(code, 201, "{n}");

    // (a) `widgets.metrics.k8s.io` is fully served next to the built-ins.
    let (code, c) = json_of(call(
        &api,
        Method::Post,
        CRDS,
        &crd("widgets", "widget", "Widget", "Namespaced"),
    ));
    assert_eq!(code, 201, "{c}");
    let (code, c) = json_of(call(
        &api,
        Method::Get,
        &format!("{CRDS}/widgets.metrics.k8s.io"),
        &Value::Null,
    ));
    assert_eq!(code, 200, "{c}");
    assert_eq!(condition(&c, "Established")["status"], "True", "{c}");
    let widgets = format!("{GV}/namespaces/default/widgets");
    let w = json!({
        "apiVersion": "metrics.k8s.io/v1beta1", "kind": "Widget",
        "metadata": {"name": "w1"}, "spec": {"size": 1}
    });
    let (code, created) = json_of(call(&api, Method::Post, &widgets, &w));
    assert_eq!(code, 201, "{created}");
    assert_eq!(created["kind"], "Widget");
    let (code, got) = json_of(call(
        &api,
        Method::Get,
        &format!("{widgets}/w1"),
        &Value::Null,
    ));
    assert_eq!((code, &got["spec"]["size"]), (200, &json!(1)), "{got}");
    let mut upd = got.clone();
    upd["spec"]["size"] = json!(2);
    let (code, put) = json_of(call(&api, Method::Put, &format!("{widgets}/w1"), &upd));
    assert_eq!((code, &put["spec"]["size"]), (200, &json!(2)), "{put}");
    let (code, list) = json_of(call(&api, Method::Get, &widgets, &Value::Null));
    assert_eq!((code, &list["kind"]), (200, &json!("WidgetList")), "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let (code, all) = json_of(call(
        &api,
        Method::Get,
        &format!("{GV}/widgets"),
        &Value::Null,
    ));
    assert_eq!((code, &all["kind"]), (200, &json!("WidgetList")), "{all}");
    let (code, del) = json_of(call(
        &api,
        Method::Delete,
        &format!("{widgets}/w1"),
        &Value::Null,
    ));
    assert_eq!(code, 200, "{del}");
    let (code, _) = json_of(call(
        &api,
        Method::Get,
        &format!("{widgets}/w1"),
        &Value::Null,
    ));
    assert_eq!(code, 404);
    let before = discovered(&api);
    assert_eq!(
        before,
        [
            ("nodes".to_owned(), "NodeMetrics".to_owned()),
            ("pods".to_owned(), "PodMetrics".to_owned()),
            ("widgets".to_owned(), "Widget".to_owned()),
        ]
    );
    // The built-in still answers its own resources.
    let (code, nm) = json_of(call(
        &api,
        Method::Get,
        &format!("{NODES}/n1"),
        &Value::Null,
    ));
    assert_eq!((code, &nm["kind"]), (200, &json!("NodeMetrics")), "{nm}");

    // (b) CRDs claiming `nodes` / `pods` of the group are never established.
    for (plural, singular, kind, scope) in [
        ("nodes", "node", "Node", "Cluster"),
        ("pods", "pod", "Pod", "Namespaced"),
    ] {
        let (code, c) = json_of(call(
            &api,
            Method::Post,
            CRDS,
            &crd(plural, singular, kind, scope),
        ));
        assert_eq!(code, 201, "{c}");
        let (_, c) = json_of(call(
            &api,
            Method::Get,
            &format!("{CRDS}/{plural}.metrics.k8s.io"),
            &Value::Null,
        ));
        assert_eq!(condition(&c, "NamesAccepted")["status"], "False", "{c}");
        assert_eq!(condition(&c, "Established")["status"], "False", "{c}");
    }
    timeout(T, api.reconcile_crds()).await.unwrap().unwrap();
    assert_eq!(discovered(&api), before, "discovery is unchanged");
    let (code, nm) = json_of(call(
        &api,
        Method::Get,
        &format!("{NODES}/n1"),
        &Value::Null,
    ));
    assert_eq!((code, &nm["kind"]), (200, &json!("NodeMetrics")), "{nm}");
    let (code, list) = json_of(call(&api, Method::Get, NODES, &Value::Null));
    assert_eq!(
        (code, &list["kind"]),
        (200, &json!("NodeMetricsList")),
        "{list}"
    );
    // Writes stay the built-in's 405, never a custom-resource create.
    let (code, v) = json_of(call(
        &api,
        Method::Post,
        NODES,
        &json!({"apiVersion": "metrics.k8s.io/v1beta1", "kind": "Node", "metadata": {"name": "x"}}),
    ));
    assert_eq!(code, 405, "{v}");
    // Without the built-in metrics API the same names are ordinary CRDs.
    let plain = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (code, _) = json_of(call(
        &plain,
        Method::Post,
        CRDS,
        &crd("nodes", "node", "Node", "Cluster"),
    ));
    assert_eq!(code, 201);
    let (_, c) = json_of(call(
        &plain,
        Method::Get,
        &format!("{CRDS}/nodes.metrics.k8s.io"),
        &Value::Null,
    ));
    assert_eq!(condition(&c, "Established")["status"], "True", "{c}");
}

/// Astra R3 P1-3: `default/web` is cached on `node-a`, but the current Pod
/// is bound to `node-b` (`spec.nodeName`). The named GET waits for and
/// returns node B's container metrics, never node A's stale reading.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_pod_get_reads_its_current_node_not_a_stale_one() {
    use rk_metrics_api::Clock as _;
    let clock = ManualClock::at(T0);
    let api = MetricsApi::new(MetricsConfig {
        max_concurrent_scrapes: 1,
        ..MetricsConfig::default()
    })
    .with_clock(clock.clone());
    let kubelet = |node: &'static str, container: &'static str, millicores: u64, bytes: u64| {
        let c = Arc::clone(&clock);
        Arc::new(TextSource::new(node, move || {
            if node == "node-b" {
                std::thread::sleep(Duration::from_millis(100));
            }
            let ns = 10 * NS + millicores * (c.now_unix_ns() - T0) / 1000;
            let cpu = format!("{}.{:09}", ns / NS, ns % NS);
            let l = format!("container=\"{container}\",namespace=\"default\",pod=\"web\"");
            format!(
                "node_cpu_usage_seconds_total {cpu}\nnode_memory_working_set_bytes 1048576\n\
                 container_cpu_usage_seconds_total{{{l}}} {cpu}\n\
                 container_memory_working_set_bytes{{{l}}} {bytes}\nscrape_error 0\n"
            )
        })) as Arc<dyn MetricsSource>
    };
    let node_a = kubelet("node-a", "old", 100, 64 << 20);
    api.set_sources(vec![Arc::clone(&node_a)]);
    api.scrape_now().await;
    clock.advance(Duration::from_secs(1));
    api.scrape_now().await;
    assert_eq!(api.pod("default", "web").unwrap().containers[0].name, "old");
    // The replacement pod runs on node B (a slower kubelet).
    api.set_sources(vec![node_a, kubelet("node-b", "new", 300, 96 << 20)]);
    clock.advance(Duration::from_secs(6));

    let srv = Server::start(Arc::new(api)).await;
    srv.post(
        "/api/v1/namespaces",
        &json!({"metadata": {"name": "default"}}),
    )
    .await;
    srv.post(
        "/api/v1/namespaces/default/pods",
        &json!({"metadata": {"name": "web", "namespace": "default"},
                "spec": {"nodeName": "node-b",
                         "containers": [{"name": "new", "image": "busybox"}]}}),
    )
    .await;
    let pm = srv.ok(&format!("{DEFAULT_PODS}/web")).await;
    assert_eq!(pm["kind"], "PodMetrics", "{pm}");
    assert_eq!(
        pm["containers"],
        json!([{"name": "new", "usage": {"cpu": "300m", "memory": "96Mi"}}]),
        "node A's stale container served: {pm}"
    );
    assert_eq!(pm["window"], "1s", "{pm}");
}

/// P1-1: `metrics.k8s.io` named `GET ?watch=true` keeps verb `get` (returns 200
/// PodMetrics for a get-only reader, never 403/405 watch), and collection
/// requests forward `fieldSelector` and `labelSelector` to the authorizer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn metrics_named_watch_keeps_get_and_collection_forwards_selectors() {
    type SeenMetricsAttrs = (String, String, String, String);
    struct MetricsAttrAuthz {
        seen: Arc<Mutex<Vec<SeenMetricsAttrs>>>,
    }
    impl rk_apiserver::Authorizer for MetricsAttrAuthz {
        fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
            if a.identity.groups.iter().any(|g| g == "system:masters") {
                return rk_apiserver::Decision::Allow;
            }
            self.seen.lock().unwrap().push((
                a.verb.to_owned(),
                a.name.to_owned(),
                a.field_selector.to_owned(),
                a.label_selector.to_owned(),
            ));
            // Only allow `get` and `list` (NOT `watch`!).
            if a.api_group == "metrics.k8s.io"
                && a.resource == "pods"
                && matches!(a.verb, "get" | "list")
            {
                rk_apiserver::Decision::Allow
            } else {
                rk_apiserver::Decision::Deny("verb not granted".to_owned())
            }
        }
    }

    let api = Arc::new(MetricsApi::new(MetricsConfig::default()));
    let src = Arc::new(TextSource::new("n1", || {
        "node_cpu_usage_seconds_total 10.0\n\
         node_memory_working_set_bytes 1048576\n\
         container_cpu_usage_seconds_total{container=\"c\",namespace=\"default\",pod=\"p1\"} 1.0\n\
         container_memory_working_set_bytes{container=\"c\",namespace=\"default\",pod=\"p1\"} 1048576\n\
         scrape_error 0\n"
            .to_owned()
    }));
    api.set_sources(vec![src]);
    api.scrape_now().await;
    api.scrape_now().await;

    let seen = Arc::new(Mutex::new(Vec::new()));
    let pipe = ApiPipeline::new(MvccCacher::new())
        .with_metrics_api(api)
        .with_authorizer(MetricsAttrAuthz {
            seen: Arc::clone(&seen),
        });
    let admin = Identity::new("admin").with_group("system:masters");
    let _ = pipe
        .handle(&RestRequest {
            method: rk_wire::Method::Post,
            target: "/api/v1/namespaces",
            accept: "application/json",
            content_type: "application/json",
            body: br#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}"#,
            identity: &admin,
            user_agent: "test",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    let _ = pipe
        .handle(&RestRequest {
            method: rk_wire::Method::Post,
            target: "/api/v1/namespaces/default/pods",
            accept: "application/json",
            content_type: "application/json",
            body: br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"default"},"spec":{"nodeName":"n1","containers":[{"name":"c","image":"busybox"}]}}"#,
            identity: &admin,
            user_agent: "test",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;

    let reader = Identity::new("metrics-reader");
    // Named GET with `?watch=true` must authorize `get` and return 200 PodMetrics.
    let reply = pipe
        .handle(&RestRequest {
            method: rk_wire::Method::Get,
            target: "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods/p1?watch=true",
            accept: "application/json",
            content_type: "",
            body: &[],
            identity: &reader,
            user_agent: "test",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    let resp = reply.into_response().expect("PodMetrics response");
    let body: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        resp.code, 200,
        "named metrics ?watch=true must return 200 PodMetrics: {body}"
    );
    assert_eq!(body["kind"], "PodMetrics", "{body}");

    // Collection list forwards both fieldSelector and labelSelector.
    let reply = pipe
        .handle(&RestRequest {
            method: rk_wire::Method::Get,
            target: "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods?labelSelector=app%3Dweb&fieldSelector=metadata.name%3Dp1",
            accept: "application/json",
            content_type: "",
            body: &[],
            identity: &reader,
            user_agent: "test",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    let resp = reply.into_response().expect("PodMetricsList response");
    let body: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        resp.code, 200,
        "collection metrics list must succeed: {body}"
    );

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.as_slice(),
        &[
            (
                "get".to_owned(),
                "p1".to_owned(),
                String::new(),
                String::new()
            ),
            (
                "list".to_owned(),
                "p1".to_owned(),
                "metadata.name=p1".to_owned(),
                "app=web".to_owned(),
            ),
        ]
    );
}
