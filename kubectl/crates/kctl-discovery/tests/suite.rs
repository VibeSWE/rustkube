//! End-to-end tests for `kctl-discovery` discovery fetching, binary cache, and RESTMapper.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    clippy::items_after_statements
)]

use std::convert::Infallible;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use kctl_client::{ClientOptions, KubeClient};
use kctl_discovery::{
    ACCEPT_AGGREGATED_DISCOVERY_V2, ApiResource, CACHE_MAGIC, DiscoveryErrorKind,
    DiscoverySnapshot, ResourceScope, RestMapper, cache_path_for_server, fetch_discovery,
    fetch_fresh_and_save, invalidate_cache, load_cache, load_or_fetch, save_cache,
};
use kctl_dyndoc::ScratchBuf;
use kctl_kubeconfig::ResolvedClientConfig;
use kctl_openapi::GvkRef;
use tokio::net::TcpListener;

const CORE_AGGREGATED_JSON: &str = r#"{
  "apiVersion": "apidiscovery.k8s.io/v2",
  "kind": "APIGroupDiscoveryList",
  "metadata": {},
  "items": [
    {
      "metadata": {"name": ""},
      "versions": [
        {
          "version": "v1",
          "resources": [
            {
              "resource": "pods",
              "responseKind": {"group": "", "version": "v1", "kind": "Pod"},
              "scope": "Namespaced",
              "singularResource": "pod",
              "shortNames": ["po"],
              "categories": ["all"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"],
              "subresources": [
                {"subresource": "status", "responseKind": {"group": "", "version": "v1", "kind": "Pod"}, "verbs": ["get", "patch", "update"]},
                {"subresource": "log", "verbs": ["get"]}
              ]
            },
            {
              "resource": "services",
              "responseKind": {"group": "", "version": "v1", "kind": "Service"},
              "scope": "Namespaced",
              "singularResource": "service",
              "shortNames": ["svc"],
              "categories": ["all"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
              "subresources": [{"subresource": "status", "verbs": ["get", "patch", "update"]}]
            },
            {
              "resource": "configmaps",
              "responseKind": {"group": "", "version": "v1", "kind": "ConfigMap"},
              "scope": "Namespaced",
              "singularResource": "configmap",
              "shortNames": ["cm"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
            },
            {
              "resource": "namespaces",
              "responseKind": {"group": "", "version": "v1", "kind": "Namespace"},
              "scope": "Cluster",
              "singularResource": "namespace",
              "shortNames": ["ns"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
            },
            {
              "resource": "nodes",
              "responseKind": {"group": "", "version": "v1", "kind": "Node"},
              "scope": "Cluster",
              "singularResource": "node",
              "shortNames": ["no"],
              "verbs": ["get", "list", "watch", "patch", "delete"]
            }
          ]
        }
      ]
    }
  ]
}"#;

const APIS_AGGREGATED_JSON: &str = r#"{
  "apiVersion": "apidiscovery.k8s.io/v2",
  "kind": "APIGroupDiscoveryList",
  "metadata": {},
  "items": [
    {
      "metadata": {"name": "apps"},
      "versions": [
        {
          "version": "v1",
          "resources": [
            {
              "resource": "deployments",
              "responseKind": {"group": "apps", "version": "v1", "kind": "Deployment"},
              "scope": "Namespaced",
              "singularResource": "deployment",
              "shortNames": ["deploy"],
              "categories": ["all"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
              "subresources": [
                {"subresource": "scale", "verbs": ["get", "patch", "update"]},
                {"subresource": "status", "verbs": ["get", "patch", "update"]}
              ]
            }
          ]
        },
        {
          "version": "v1beta1",
          "resources": [
            {
              "resource": "deployments",
              "responseKind": {"group": "apps", "version": "v1beta1", "kind": "Deployment"},
              "scope": "Namespaced",
              "singularResource": "deployment",
              "shortNames": ["deploy"],
              "categories": ["all"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
            }
          ]
        }
      ]
    },
    {
      "metadata": {"name": "example.com"},
      "versions": [
        {
          "version": "v1",
          "resources": [
            {
              "resource": "widgets",
              "responseKind": {"group": "example.com", "version": "v1", "kind": "Widget"},
              "scope": "Namespaced",
              "singularResource": "widget",
              "shortNames": ["wdg"],
              "categories": ["all"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
              "subresources": [{"subresource": "status", "verbs": ["get", "patch", "update"]}]
            }
          ]
        }
      ]
    }
  ]
}"#;

const LEGACY_API_JSON: &str = r#"{
  "kind": "APIVersions",
  "apiVersion": "v1",
  "versions": ["v1"],
  "serverAddressByClientCIDRs": []
}"#;

const LEGACY_CORE_V1_JSON: &str = r#"{
  "kind": "APIResourceList",
  "apiVersion": "v1",
  "groupVersion": "v1",
  "resources": [
    {
      "name": "pods",
      "singularName": "pod",
      "namespaced": true,
      "kind": "Pod",
      "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
      "shortNames": ["po"],
      "categories": ["all"]
    },
    {
      "name": "pods/status",
      "singularName": "",
      "namespaced": true,
      "kind": "Pod",
      "verbs": ["get", "patch", "update"]
    },
    {
      "name": "namespaces",
      "singularName": "namespace",
      "namespaced": false,
      "kind": "Namespace",
      "verbs": ["get", "list", "watch"],
      "shortNames": ["ns"]
    }
  ]
}"#;

const LEGACY_APIS_JSON: &str = r#"{
  "kind": "APIGroupList",
  "apiVersion": "v1",
  "groups": [
    {
      "name": "apps",
      "versions": [{"groupVersion": "apps/v1", "version": "v1"}],
      "preferredVersion": {"groupVersion": "apps/v1", "version": "v1"}
    }
  ]
}"#;

const LEGACY_APPS_V1_JSON: &str = r#"{
  "kind": "APIResourceList",
  "apiVersion": "v1",
  "groupVersion": "apps/v1",
  "resources": [
    {
      "name": "deployments",
      "singularName": "deployment",
      "namespaced": true,
      "kind": "Deployment",
      "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
      "shortNames": ["deploy"],
      "categories": ["all"]
    }
  ]
}"#;

#[derive(Clone, Debug)]
struct TestRequest {
    method: Method,
    uri: String,
    headers: HeaderMap,
}

impl TestRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

type Handler = Arc<dyn Fn(&TestRequest) -> MockResponse + Send + Sync>;

struct MockResponse {
    status: StatusCode,
    headers: Vec<(&'static str, String)>,
    body: Bytes,
}

impl MockResponse {
    fn json(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status: StatusCode::from_u16(status).expect("status"),
            headers: vec![("content-type", "application/json".to_owned())],
            body: body.into(),
        }
    }

    fn raw(status: u16) -> Self {
        Self {
            status: StatusCode::from_u16(status).expect("status"),
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn into_response(self) -> Response<Full<Bytes>> {
        let mut builder = Response::builder().status(self.status);
        for (name, value) in self.headers {
            builder = builder.header(name, value);
        }
        builder.body(Full::new(self.body)).expect("response body")
    }
}

#[derive(Clone)]
struct TestServer {
    base_url: String,
    requests: Arc<Mutex<Vec<TestRequest>>>,
}

impl TestServer {
    async fn start(handler: impl Fn(&TestRequest) -> MockResponse + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let handler: Handler = Arc::new(handler);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: http::Request<Incoming>| {
                        let handler = Arc::clone(&handler);
                        let recorded = Arc::clone(&recorded);
                        async move {
                            let (parts, _body) = req.into_parts();
                            let uri = parts
                                .uri
                                .path_and_query()
                                .map_or_else(|| parts.uri.to_string(), |pq| pq.as_str().to_owned());
                            let test_request = TestRequest {
                                method: parts.method,
                                uri,
                                headers: parts.headers,
                            };
                            recorded
                                .lock()
                                .expect("recorded lock")
                                .push(test_request.clone());
                            let response = handler(&test_request).into_response();
                            Ok::<_, Infallible>(response)
                        }
                    });
                    let _serve = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            requests,
        }
    }

    fn requests(&self) -> Vec<TestRequest> {
        self.requests.lock().expect("requests lock").clone()
    }
}

fn test_client(server: &str) -> KubeClient {
    let config = ResolvedClientConfig {
        server: server.to_owned(),
        namespace: "default".to_owned(),
        ..ResolvedClientConfig::default()
    };
    KubeClient::from_config(config, ClientOptions::default()).expect("client")
}

fn aggregated_handler(req: &TestRequest) -> MockResponse {
    match req.uri.as_str() {
        "/api" => MockResponse::json(200, CORE_AGGREGATED_JSON).header("etag", "core-etag-1"),
        "/apis" => MockResponse::json(200, APIS_AGGREGATED_JSON).header("etag", "apis-etag-1"),
        _ => MockResponse::json(404, r#"{"kind":"Status","status":"Failure","code":404}"#),
    }
}

fn etag_handler(req: &TestRequest) -> MockResponse {
    match req.uri.as_str() {
        "/api" => {
            if req.header("if-none-match") == Some("core-etag-1") {
                MockResponse::raw(304)
            } else {
                MockResponse::json(200, CORE_AGGREGATED_JSON).header("etag", "core-etag-1")
            }
        }
        "/apis" => {
            if req.header("if-none-match") == Some("apis-etag-1") {
                MockResponse::raw(304)
            } else {
                MockResponse::json(200, APIS_AGGREGATED_JSON).header("etag", "apis-etag-1")
            }
        }
        _ => MockResponse::json(404, r#"{"kind":"Status","status":"Failure","code":404}"#),
    }
}

fn legacy_handler(req: &TestRequest) -> MockResponse {
    match req.uri.as_str() {
        "/api" => MockResponse::json(200, LEGACY_API_JSON),
        "/apis" => MockResponse::json(200, LEGACY_APIS_JSON),
        "/api/v1" => MockResponse::json(200, LEGACY_CORE_V1_JSON),
        "/apis/apps/v1" => MockResponse::json(200, LEGACY_APPS_V1_JSON),
        _ => MockResponse::json(404, r#"{"kind":"Status","status":"Failure","code":404}"#),
    }
}

#[tokio::test]
async fn aggregated_discovery_v2_fetches_core_groups_and_crd() {
    let server = TestServer::start(aggregated_handler).await;
    let client = test_client(&server.base_url);
    let snapshot = fetch_discovery(&client, None)
        .await
        .expect("aggregated discovery");

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.method.as_str(), "GET");
        assert_eq!(
            request.header("accept"),
            Some(ACCEPT_AGGREGATED_DISCOVERY_V2)
        );
        assert!(request.header("if-none-match").is_none());
    }
    assert_eq!(requests[0].uri, "/api");
    assert_eq!(requests[1].uri, "/apis");

    assert_eq!(snapshot.etag_api.as_deref(), Some("core-etag-1"));
    assert_eq!(snapshot.etag_apis.as_deref(), Some("apis-etag-1"));
    assert_eq!(
        snapshot.api_versions,
        vec![
            "apps/v1".to_owned(),
            "apps/v1beta1".to_owned(),
            "example.com/v1".to_owned(),
            "v1".to_owned()
        ]
    );

    let pods = snapshot
        .resources
        .iter()
        .find(|resource| resource.resource == "pods")
        .expect("pods");
    assert_eq!(pods.group, "");
    assert_eq!(pods.version, "v1");
    assert_eq!(pods.singular_name, "pod");
    assert_eq!(pods.kind, "Pod");
    assert_eq!(pods.scope, ResourceScope::Namespaced);
    assert_eq!(pods.short_names, vec!["po".to_owned()]);
    assert_eq!(pods.categories, vec!["all".to_owned()]);
    assert_eq!(
        pods.subresources,
        vec!["status".to_owned(), "log".to_owned()]
    );
    assert!(pods.preferred);

    let namespaces = snapshot
        .resources
        .iter()
        .find(|resource| resource.resource == "namespaces")
        .expect("namespaces");
    assert_eq!(namespaces.scope, ResourceScope::Cluster);
    assert!(!namespaces.is_namespaced());
    assert_eq!(namespaces.gvr().resource, "namespaces");

    let widget = snapshot
        .resources
        .iter()
        .find(|resource| resource.resource == "widgets")
        .expect("widget CRD");
    assert_eq!(widget.group, "example.com");
    assert_eq!(widget.version, "v1");
    assert_eq!(widget.singular_name, "widget");
    assert_eq!(widget.kind, "Widget");
    assert_eq!(widget.short_names, vec!["wdg".to_owned()]);
    assert_eq!(widget.subresources, vec!["status".to_owned()]);
    assert_eq!(widget.api_version(), "example.com/v1");

    let mapper = RestMapper::from_snapshot(&snapshot);
    assert_eq!(mapper.resolve("pods").expect("pods").resource, "pods");
    assert_eq!(mapper.resolve("pod").expect("pod").resource, "pods");
    assert_eq!(mapper.resolve("Pod").expect("Pod").resource, "pods");
    assert_eq!(mapper.resolve("po").expect("po").resource, "pods");
    assert_eq!(
        mapper.resolve("deploy").expect("deploy").resource,
        "deployments"
    );
    assert_eq!(
        mapper.resolve("deployments.apps").expect("deploy").version,
        "v1"
    );
    assert_eq!(
        mapper
            .resolve("deployments.v1.apps")
            .expect("deploy v1")
            .group,
        "apps"
    );
    assert_eq!(
        mapper
            .resolve("deployments.v1beta1.apps")
            .expect("deploy v1beta1")
            .version,
        "v1beta1"
    );
    assert_eq!(
        mapper
            .resolve("widgets.example.com")
            .expect("widget group")
            .group,
        "example.com"
    );
    assert_eq!(
        mapper
            .resolve("widgets.v1.example.com")
            .expect("widget version group")
            .version,
        "v1"
    );
    assert_eq!(mapper.resolve("widget").expect("singular").kind, "Widget");
    assert_eq!(mapper.resolve("Widget").expect("kind").kind, "Widget");
    assert_eq!(
        mapper.resolve("wdg").expect("shortname").resource,
        "widgets"
    );
    assert_eq!(
        mapper
            .resolve("not-a-resource")
            .expect_err("unknown")
            .kind(),
        DiscoveryErrorKind::UnknownResource
    );

    let gvk = mapper
        .resolve_gvk(GvkRef::new("", "v1", "Pod"))
        .expect("core pod gvk");
    assert_eq!(gvk.gvr().resource, "pods");
    let widget_gvk = mapper
        .resolve_gvk(GvkRef::new("example.com", "v1", "Widget"))
        .expect("widget gvk");
    assert_eq!(widget_gvk.gvr().resource, "widgets");
    assert_eq!(widget_gvk.scope, ResourceScope::Namespaced);
    assert!(
        mapper
            .resolve_gvk(GvkRef::new("example.com", "v2", "Widget"))
            .is_none()
    );

    let all = mapper.expand_category("all");
    let mut names: Vec<&str> = all
        .iter()
        .map(|resource| resource.resource.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, vec!["deployments", "pods", "services", "widgets"]);
    let deployment = all
        .iter()
        .find(|resource| resource.resource == "deployments")
        .expect("deployment in all");
    assert_eq!(deployment.version, "v1");
}

#[tokio::test]
async fn etag_304_revalidation_refreshes_snapshot() {
    let server = TestServer::start(etag_handler).await;
    let client = test_client(&server.base_url);
    let first = fetch_discovery(&client, None).await.expect("first fetch");
    assert_eq!(first.etag_api.as_deref(), Some("core-etag-1"));
    assert_eq!(first.etag_apis.as_deref(), Some("apis-etag-1"));

    let mut previous = first.clone();
    previous.fetched_unix_secs = 1;
    let second = fetch_discovery(&client, Some(&previous))
        .await
        .expect("revalidated fetch");
    assert_eq!(second.resources, first.resources);
    assert_eq!(second.etag_api, first.etag_api);
    assert_eq!(second.etag_apis, first.etag_apis);
    assert!(second.fetched_unix_secs > 1);

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    let conditional: Vec<&TestRequest> = requests
        .iter()
        .filter(|request| request.header("if-none-match").is_some())
        .collect();
    assert_eq!(conditional.len(), 2);
    assert!(conditional.iter().any(|request| {
        request.uri == "/api" && request.header("if-none-match") == Some("core-etag-1")
    }));
    assert!(conditional.iter().any(|request| {
        request.uri == "/apis" && request.header("if-none-match") == Some("apis-etag-1")
    }));
}

#[tokio::test]
async fn legacy_discovery_fallback_fetches_per_group_versions() {
    let server = TestServer::start(legacy_handler).await;
    let client = test_client(&server.base_url);
    let snapshot = fetch_discovery(&client, None)
        .await
        .expect("legacy discovery");

    let requests = server.requests();
    let paths: Vec<&str> = requests
        .iter()
        .map(|request| request.uri.as_str())
        .collect();
    assert_eq!(paths, vec!["/api", "/apis", "/api/v1", "/apis/apps/v1"]);
    assert_eq!(
        requests[0].header("accept"),
        Some(ACCEPT_AGGREGATED_DISCOVERY_V2)
    );
    assert_eq!(
        requests[1].header("accept"),
        Some(ACCEPT_AGGREGATED_DISCOVERY_V2)
    );

    assert_eq!(
        snapshot.api_versions,
        vec!["apps/v1".to_owned(), "v1".to_owned()]
    );
    let pods = snapshot
        .resources
        .iter()
        .find(|resource| resource.resource == "pods")
        .expect("pods");
    assert_eq!(pods.group, "");
    assert_eq!(pods.version, "v1");
    assert_eq!(pods.singular_name, "pod");
    assert_eq!(pods.kind, "Pod");
    assert_eq!(pods.scope, ResourceScope::Namespaced);
    assert_eq!(pods.short_names, vec!["po".to_owned()]);
    assert_eq!(pods.categories, vec!["all".to_owned()]);
    assert_eq!(pods.subresources, vec!["status".to_owned()]);
    assert!(pods.preferred);

    let namespaces = snapshot
        .resources
        .iter()
        .find(|resource| resource.resource == "namespaces")
        .expect("namespaces");
    assert_eq!(namespaces.scope, ResourceScope::Cluster);
    assert_eq!(namespaces.short_names, vec!["ns".to_owned()]);

    let deployments = snapshot
        .resources
        .iter()
        .find(|resource| resource.resource == "deployments")
        .expect("deployments");
    assert_eq!(deployments.group, "apps");
    assert_eq!(deployments.version, "v1");
    assert_eq!(deployments.singular_name, "deployment");
    assert_eq!(deployments.kind, "Deployment");
    assert_eq!(deployments.short_names, vec!["deploy".to_owned()]);
    assert_eq!(deployments.scope, ResourceScope::Namespaced);
    assert!(deployments.preferred);

    let mapper = RestMapper::from_snapshot(&snapshot);
    assert_eq!(mapper.resolve("po").expect("po").resource, "pods");
    assert_eq!(mapper.resolve("deploy").expect("deploy").group, "apps");
    assert_eq!(
        mapper
            .resolve_gvk(GvkRef::new("", "v1", "Namespace"))
            .expect("namespace gvk")
            .scope,
        ResourceScope::Cluster
    );
}

fn sample_snapshot() -> DiscoverySnapshot {
    DiscoverySnapshot {
        resources: vec![
            ApiResource {
                group: String::new(),
                version: "v1".to_owned(),
                resource: "pods".to_owned(),
                singular_name: "pod".to_owned(),
                kind: "Pod".to_owned(),
                scope: ResourceScope::Namespaced,
                short_names: vec!["po".to_owned()],
                categories: vec!["all".to_owned()],
                verbs: vec![
                    "get".to_owned(),
                    "list".to_owned(),
                    "watch".to_owned(),
                    "delete".to_owned(),
                ],
                subresources: vec!["status".to_owned(), "log".to_owned()],
                preferred: true,
            },
            ApiResource {
                group: "example.com".to_owned(),
                version: "v1alpha1".to_owned(),
                resource: "widgets".to_owned(),
                singular_name: "widget".to_owned(),
                kind: "Widget".to_owned(),
                scope: ResourceScope::Cluster,
                short_names: vec!["wdg".to_owned(), "w".to_owned()],
                categories: Vec::new(),
                verbs: vec!["get".to_owned(), "list".to_owned()],
                subresources: Vec::new(),
                preferred: false,
            },
        ],
        api_versions: vec!["example.com/v1alpha1".to_owned(), "v1".to_owned()],
        etag_api: Some("core-etag".to_owned()),
        etag_apis: None,
        fetched_unix_secs: 1_700_000_000,
    }
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let sequence = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "kctl-discovery-test-{}-{label}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.path).is_err() {
            // Test cleanup is best-effort.
        }
    }
}

#[test]
fn binary_cache_round_trip_atomic_io_and_corruption_handling() {
    let temp = TempDir::new("cache");
    let path_a = cache_path_for_server(&temp.path, "https://cluster-a.example.com:6443");
    let path_a_again = cache_path_for_server(&temp.path, "https://cluster-a.example.com:6443/");
    let path_b = cache_path_for_server(&temp.path, "https://cluster-b.example.com:6443");
    assert_eq!(path_a, path_a_again);
    assert_ne!(path_a, path_b);
    assert_eq!(path_a.parent(), Some(temp.path.as_path()));
    let file_name = path_a
        .file_name()
        .and_then(|value| value.to_str())
        .expect("name");
    assert!(!file_name.contains('/'));
    assert!(file_name.ends_with(".kdsc"));

    let snapshot = sample_snapshot();
    save_cache(&path_a, &snapshot).expect("save cache");
    let mut encoded = ScratchBuf::new();
    kctl_discovery::encode_cache(&snapshot, &mut encoded);
    assert!(encoded.as_slice().starts_with(CACHE_MAGIC));
    let raw = fs::read(&path_a).expect("read cache file");
    assert_eq!(raw, encoded.as_slice());
    let decoded = kctl_discovery::decode_cache(&raw).expect("decode cache");
    assert_eq!(decoded, snapshot);

    let loaded = load_cache(&path_a, 3600, 1_700_000_100)
        .expect("load cache")
        .expect("fresh cache");
    assert_eq!(loaded, snapshot);
    assert!(
        load_cache(&path_a, 10, 1_700_000_100)
            .expect("load expired")
            .is_none()
    );

    let missing = temp.path.join("missing.kdsc");
    assert!(
        load_cache(&missing, 3600, 1_700_000_100)
            .expect("missing")
            .is_none()
    );

    let corrupt = temp.path.join("corrupt.kdsc");
    fs::write(&corrupt, b"not a valid discovery cache").expect("write corrupt");
    assert!(
        load_cache(&corrupt, 3600, 1_700_000_100)
            .expect("corrupt")
            .is_none()
    );
    fs::write(&corrupt, raw.get(..12).unwrap_or(&[])).expect("write truncated");
    assert!(
        load_cache(&corrupt, 3600, 1_700_000_100)
            .expect("truncated")
            .is_none()
    );
    let mut flipped = raw;
    if let Some(byte) = flipped.last_mut() {
        *byte ^= 0xff;
    }
    fs::write(&corrupt, &flipped).expect("write checksum mismatch");
    assert!(
        load_cache(&corrupt, 3600, 1_700_000_100)
            .expect("checksum mismatch")
            .is_none()
    );

    let atomic_path = temp.path.join("atomic.kdsc");
    let mut snapshot_b = snapshot.clone();
    snapshot_b.fetched_unix_secs = snapshot.fetched_unix_secs.saturating_add(1);
    std::thread::scope(|scope| {
        for index in 0..8u64 {
            let path = atomic_path.clone();
            let mut current = if index % 2 == 0 {
                snapshot.clone()
            } else {
                snapshot_b.clone()
            };
            current.fetched_unix_secs = current.fetched_unix_secs.saturating_add(index);
            scope.spawn(move || {
                save_cache(&path, &current).expect("atomic save");
            });
        }
    });
    let loaded = load_cache(&atomic_path, u64::MAX, 1_700_000_000)
        .expect("load atomic")
        .expect("atomic cache present");
    assert_eq!(loaded.resources, snapshot.resources);
    for entry in fs::read_dir(&temp.path).expect("read temp dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(!name.ends_with(".tmp"), "temporary file leaked: {name}");
    }
}

#[test]
fn warm_binary_cache_load_is_fast() {
    let temp = TempDir::new("latency");
    let path = temp.path.join("warm.kdsc");
    let template = sample_snapshot()
        .resources
        .first()
        .expect("template resource")
        .clone();
    let mut resources = Vec::with_capacity(256);
    for index in 0..256usize {
        let mut resource = template.clone();
        resource.resource = format!("resources{index}");
        resource.singular_name = format!("resource{index}");
        resource.kind = format!("Resource{index}");
        resource.short_names = vec![format!("r{index}")];
        resources.push(resource);
    }
    let snapshot = DiscoverySnapshot {
        resources,
        api_versions: vec!["v1".to_owned()],
        etag_api: Some("core-etag".to_owned()),
        etag_apis: Some("apis-etag".to_owned()),
        fetched_unix_secs: 1_700_000_000,
    };
    save_cache(&path, &snapshot).expect("save large cache");
    let warm = load_cache(&path, u64::MAX, 1_700_000_000).expect("warm load");
    assert!(warm.is_some());

    // Take the fastest of 5 warm loads to absorb debug-build scheduling jitter
    // under 20 concurrent test binaries.
    let best = (0..5)
        .map(|_| {
            let started = Instant::now();
            let loaded = load_cache(&path, u64::MAX, 1_700_000_000).expect("timed load");
            let elapsed = started.elapsed();
            assert_eq!(loaded.expect("loaded").resources.len(), 256);
            elapsed
        })
        .min()
        .expect("at least one warm load sample");
    assert!(
        best < Duration::from_millis(25),
        "best warm cache load took {best:?}"
    );
}

#[test]
fn rest_mapper_resolves_tokens_gvks_and_categories() {
    let mapper = RestMapper::builtin_offline();
    assert!(mapper.list_resources().len() >= 40);

    let shortname_cases = [
        ("po", "pods"),
        ("deploy", "deployments"),
        ("svc", "services"),
        ("cm", "configmaps"),
        ("ns", "namespaces"),
        ("sts", "statefulsets"),
        ("ds", "daemonsets"),
        ("ing", "ingresses"),
        ("no", "nodes"),
        ("sa", "serviceaccounts"),
        ("pvc", "persistentvolumeclaims"),
        ("pv", "persistentvolumes"),
        ("cj", "cronjobs"),
        ("hpa", "horizontalpodautoscalers"),
        ("pdb", "poddisruptionbudgets"),
        ("netpol", "networkpolicies"),
        ("cr", "clusterroles"),
        ("crb", "clusterrolebindings"),
        ("rb", "rolebindings"),
    ];
    for (token, expected) in shortname_cases {
        let resource = mapper.resolve(token).expect("shortname");
        assert_eq!(resource.resource, expected, "token {token}");
    }

    assert_eq!(mapper.resolve("pods").expect("plural").resource, "pods");
    assert_eq!(mapper.resolve("pod").expect("singular").resource, "pods");
    assert_eq!(mapper.resolve("Pod").expect("kind").resource, "pods");
    assert_eq!(
        mapper.resolve("ConfigMap").expect("configmap kind").kind,
        "ConfigMap"
    );
    assert_eq!(
        mapper.resolve("deployments.apps").expect("group").group,
        "apps"
    );
    let qualified = mapper
        .resolve("deployments.v1.apps")
        .expect("version group");
    assert_eq!(qualified.group, "apps");
    assert_eq!(qualified.version, "v1");
    assert_eq!(qualified.kind, "Deployment");
    let prefixed = mapper.resolve("hpa.autoscal").expect("group prefix match");
    assert_eq!(prefixed.resource, "horizontalpodautoscalers");
    assert_eq!(prefixed.group, "autoscaling");
    let prefixed_warnings = mapper
        .resolve_with_warnings("hpa.autoscal")
        .expect("group prefix match with warnings");
    assert_eq!(prefixed_warnings.0.resource, "horizontalpodautoscalers");
    assert!(prefixed_warnings.1.is_empty());
    assert_eq!(
        mapper.resolve("namespaces").expect("namespaces").scope,
        ResourceScope::Cluster
    );
    assert_eq!(
        mapper
            .resolve("bogus-resource")
            .expect_err("unknown")
            .kind(),
        DiscoveryErrorKind::UnknownResource
    );

    let pod = mapper
        .resolve_gvk(GvkRef::new("", "v1", "Pod"))
        .expect("pod gvk");
    assert_eq!(pod.gvr().resource, "pods");
    assert_eq!(pod.scope, ResourceScope::Namespaced);
    let deployment = mapper
        .resolve_gvk(GvkRef::new("apps", "v1", "Deployment"))
        .expect("deployment gvk");
    assert_eq!(deployment.gvr().group, "apps");
    assert_eq!(deployment.gvr().version, "v1");
    let cronjob = mapper
        .resolve_gvk(GvkRef::new("batch", "v1", "CronJob"))
        .expect("cronjob gvk");
    assert_eq!(cronjob.resource, "cronjobs");
    assert!(
        mapper
            .resolve_gvk(GvkRef::new("apps", "v1", "Widget"))
            .is_none()
    );

    let all = mapper.expand_category("all");
    let mut names: Vec<&str> = all
        .iter()
        .map(|resource| resource.resource.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![
            "cronjobs",
            "daemonsets",
            "deployments",
            "horizontalpodautoscalers",
            "jobs",
            "pods",
            "replicasets",
            "services",
            "statefulsets",
        ]
    );

    let versions = mapper.list_api_versions();
    for expected in [
        "v1",
        "apps/v1",
        "batch/v1",
        "autoscaling/v2",
        "networking.k8s.io/v1",
        "policy/v1",
        "rbac.authorization.k8s.io/v1",
        "storage.k8s.io/v1",
        "coordination.k8s.io/v1",
    ] {
        assert!(
            versions.iter().any(|version| version == expected),
            "missing api version {expected}"
        );
    }
    assert_eq!(mapper.api_versions(), versions.as_slice());
}

const FOO_GROUP_ITEM: &str = r#"{
      "metadata": {"name": "foo.example.com"},
      "versions": [
        {
          "version": "v1",
          "resources": [
            {
              "resource": "foos",
              "responseKind": {"group": "foo.example.com", "version": "v1", "kind": "Foo"},
              "scope": "Namespaced",
              "singularResource": "foo",
              "shortNames": ["f"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
            }
          ]
        }
      ]
    },"#;

#[test]
fn invalidate_cache_removes_target_cache_file() {
    let temp = TempDir::new("invalidate");
    let path_a = cache_path_for_server(&temp.path, "https://cluster-a.example.com:6443");
    let path_b = cache_path_for_server(&temp.path, "https://cluster-b.example.com:6443");
    let snapshot = sample_snapshot();
    save_cache(&path_a, &snapshot).expect("save cache a");
    save_cache(&path_b, &snapshot).expect("save cache b");
    assert!(path_a.exists());
    assert!(path_b.exists());

    invalidate_cache(&temp.path, "https://cluster-a.example.com:6443/");
    assert!(!path_a.exists());
    assert!(path_b.exists());

    // Invalidating a missing cache entry is a no-op.
    invalidate_cache(&temp.path, "https://cluster-a.example.com:6443");
}

#[tokio::test]
async fn fetch_fresh_and_save_bypasses_fresh_cache_and_picks_up_new_crd() {
    let has_foo = Arc::new(AtomicBool::new(false));
    let handler_has_foo = Arc::clone(&has_foo);
    let server = TestServer::start(move |req| match req.uri.as_str() {
        "/api" => MockResponse::json(200, CORE_AGGREGATED_JSON).header("etag", "core-etag-1"),
        "/apis" => {
            if handler_has_foo.load(Ordering::SeqCst) {
                let mut body = String::from(APIS_AGGREGATED_JSON);
                body = body.replacen(
                    "\"items\": [",
                    &format!("\"items\": [\n    {FOO_GROUP_ITEM}"),
                    1,
                );
                MockResponse::json(200, body).header("etag", "apis-etag-2")
            } else {
                MockResponse::json(200, APIS_AGGREGATED_JSON).header("etag", "apis-etag-1")
            }
        }
        _ => MockResponse::json(404, r#"{"kind":"Status","status":"Failure","code":404}"#),
    })
    .await;
    let temp = TempDir::new("fresh-save");
    let path = cache_path_for_server(&temp.path, &server.base_url);
    let client = test_client(&server.base_url);

    let first = load_or_fetch(&client, Some(&path), 3600)
        .await
        .expect("initial load_or_fetch");
    assert!(
        first
            .resources
            .iter()
            .all(|resource| resource.resource != "foos")
    );
    let cached = load_cache(&path, 3600, first.fetched_unix_secs)
        .expect("load fresh cache")
        .expect("fresh cache present");
    assert!(
        cached
            .resources
            .iter()
            .all(|resource| resource.resource != "foos")
    );
    assert_eq!(server.requests().len(), 2);

    has_foo.store(true, Ordering::SeqCst);
    let fresh = fetch_fresh_and_save(&client, &temp.path, &server.base_url)
        .await
        .expect("fresh fetch");
    let foos = fresh
        .resources
        .iter()
        .find(|resource| resource.resource == "foos")
        .expect("foos resource");
    assert_eq!(foos.group, "foo.example.com");
    assert_eq!(foos.version, "v1");
    assert_eq!(foos.singular_name, "foo");
    assert_eq!(foos.kind, "Foo");
    assert_eq!(fresh.etag_apis.as_deref(), Some("apis-etag-2"));

    let mapper = RestMapper::from_snapshot(&fresh);
    assert_eq!(
        mapper.resolve("foos").expect("foos plural").group,
        "foo.example.com"
    );
    assert_eq!(
        mapper
            .resolve("foos.foo.example.com")
            .expect("foos qualified")
            .group,
        "foo.example.com"
    );
    assert_eq!(mapper.resolve("foo").expect("foo singular").kind, "Foo");
    assert_eq!(mapper.resolve("f").expect("foo shortname").resource, "foos");

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    for request in requests.iter().skip(2) {
        assert!(request.uri == "/api" || request.uri == "/apis");
        assert!(request.header("if-none-match").is_none());
    }

    let saved = load_cache(&path, 3600, fresh.fetched_unix_secs)
        .expect("load saved cache")
        .expect("saved cache present");
    assert!(
        saved
            .resources
            .iter()
            .any(|resource| resource.resource == "foos")
    );
}

#[tokio::test]
async fn load_or_fetch_serves_fresh_cache_and_revalidates_stale_cache() {
    let server = TestServer::start(etag_handler).await;
    let temp = TempDir::new("load-or-fetch");
    let path = cache_path_for_server(&temp.path, &server.base_url);
    let client = test_client(&server.base_url);

    let first = load_or_fetch(&client, Some(&path), 3600)
        .await
        .expect("first load_or_fetch");
    assert_eq!(server.requests().len(), 2);
    assert_eq!(first.etag_api.as_deref(), Some("core-etag-1"));

    let cached = load_or_fetch(&client, Some(&path), 3600)
        .await
        .expect("cached load_or_fetch");
    assert_eq!(cached, first);
    assert_eq!(server.requests().len(), 2);

    let mut stale = first.clone();
    stale.fetched_unix_secs = 1;
    save_cache(&path, &stale).expect("save stale");
    let refreshed = load_or_fetch(&client, Some(&path), 60)
        .await
        .expect("refreshed load_or_fetch");
    assert_eq!(refreshed.resources, first.resources);
    assert!(refreshed.fetched_unix_secs > 1);
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.header("if-none-match").is_some())
            .count(),
        2
    );
}

fn test_resource(
    group: &str,
    version: &str,
    resource: &str,
    singular: &str,
    kind: &str,
    short_names: &[&str],
    preferred: bool,
) -> ApiResource {
    ApiResource {
        group: group.to_owned(),
        version: version.to_owned(),
        resource: resource.to_owned(),
        singular_name: singular.to_owned(),
        kind: kind.to_owned(),
        scope: ResourceScope::Namespaced,
        short_names: short_names
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        categories: Vec::new(),
        verbs: Vec::new(),
        subresources: Vec::new(),
        preferred,
    }
}

#[test]
fn resolve_with_warnings_reports_ambiguous_short_names() {
    let mapper = RestMapper::from_resources(vec![
        test_resource(
            "test.com",
            "v1",
            "examples",
            "example",
            "Example",
            &["exmp"],
            true,
        ),
        test_resource("bar.com", "v1", "foos", "foo", "Foo", &["exmp"], true),
    ]);
    let (resource, warnings) = mapper
        .resolve_with_warnings("exmp")
        .expect("ambiguous shortname");
    assert_eq!(resource.group, "bar.com");
    assert_eq!(resource.resource, "foos");
    assert_eq!(
        warnings,
        vec![
            "short name \"exmp\" could also match lower priority resource examples.test.com"
                .to_owned()
        ]
    );
    assert_eq!(mapper.resolve("exmp").expect("resolve").resource, "foos");

    let (plural, warnings) = mapper
        .resolve_with_warnings("examples")
        .expect("exact plural");
    assert_eq!(plural.resource, "examples");
    assert!(warnings.is_empty());
}

#[test]
fn resolve_with_warnings_prefers_core_group_and_preferred_version() {
    let mapper = RestMapper::from_resources(vec![
        test_resource("", "v1", "widgets", "widget", "Widget", &["wdg"], true),
        test_resource(
            "example.com",
            "v1",
            "widgets",
            "widget",
            "Widget",
            &["wdg"],
            true,
        ),
        test_resource("apps", "v1beta1", "foos", "foo", "Foo", &["f"], false),
        test_resource("apps", "v1", "foos", "foo", "Foo", &["f"], true),
    ]);
    let (resource, warnings) = mapper.resolve_with_warnings("wdg").expect("core wins");
    assert_eq!(resource.group, "");
    assert_eq!(resource.resource, "widgets");
    assert_eq!(
        warnings,
        vec![
            "short name \"wdg\" could also match lower priority resource widgets.example.com"
                .to_owned()
        ]
    );

    let (foo, warnings) = mapper.resolve_with_warnings("f").expect("dedup versions");
    assert_eq!(foo.group, "apps");
    assert_eq!(foo.version, "v1");
    assert!(warnings.is_empty());
}
