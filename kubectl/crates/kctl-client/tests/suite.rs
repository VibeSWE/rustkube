//! End-to-end integration tests for `kctl-client` against a local mock Kubernetes API server.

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
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, Method, Response};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use kctl_client::{
    ACCEPT_PROTOBUF_OR_JSON, ACCEPT_TABLE_OR_JSON, ApplyBatchOptions, BatchObject, ClientError,
    ClientErrorKind, ClientOptions, CreateOptions, DeleteBatchOptions, DeleteCollectionOptions,
    DeleteOptions, GetOptions, Gvr, KubeClient, ListOptions, PatchOptions, PatchType,
    ResolvedClientConfig, UpdateOptions, WatchOptions, WireFormat, WirePreference, encode_query,
    join_path_query, percent_encode_path_segment, percent_encode_query_component, resource_path,
};
use kctl_dyndoc::ScratchBuf;
use kctl_kubeconfig::{ExecConfig, SecretString, encode_base64};
use kctl_wire::{K8S_MAGIC, MIME_JSON, ProtoWriter, encode_k8s_envelope};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Clone, Debug)]
struct TestRequest {
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Bytes,
}

impl TestRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    fn headers_all(&self, name: &str) -> Vec<String> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect()
    }
}

type Handler = Arc<dyn Fn(&TestRequest) -> MockResponse + Send + Sync>;

struct MockResponse {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Bytes,
    chunks: Option<Vec<(Duration, Bytes)>>,
}

impl MockResponse {
    fn json(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: vec![("content-type", "application/json".to_owned())],
            body: body.into(),
            chunks: None,
        }
    }

    fn protobuf(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: vec![(
                "content-type",
                "application/vnd.kubernetes.protobuf".to_owned(),
            )],
            body: body.into(),
            chunks: None,
        }
    }

    fn raw(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            chunks: None,
        }
    }

    fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn with_chunks(mut self, chunks: Vec<(Duration, Bytes)>) -> Self {
        self.chunks = Some(chunks);
        self
    }

    fn into_response(self) -> Response<TestBody> {
        let mut builder = Response::builder().status(self.status);
        for (name, value) in self.headers {
            builder = builder.header(name, value);
        }
        let body = if let Some(chunks) = self.chunks {
            let (tx, rx) = mpsc::channel(8);
            tokio::spawn(async move {
                for (delay, chunk) in chunks {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                        break;
                    }
                }
            });
            TestBody::Channel(rx)
        } else {
            TestBody::Bytes(Some(self.body))
        };
        builder.body(body).expect("response body")
    }
}

enum TestBody {
    Bytes(Option<Bytes>),
    Channel(mpsc::Receiver<Result<Frame<Bytes>, Infallible>>),
}

impl Body for TestBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            TestBody::Bytes(data) => Poll::Ready(data.take().map(|value| Ok(Frame::data(value)))),
            TestBody::Channel(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(error))) => match error {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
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
                            let method = req.method().clone();
                            let uri = req
                                .uri()
                                .path_and_query()
                                .map_or_else(|| req.uri().to_string(), |pq| pq.as_str().to_owned());
                            let headers = req.headers().clone();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let test_request = TestRequest {
                                method,
                                uri,
                                headers,
                                body,
                            };
                            recorded
                                .lock()
                                .expect("recorded lock")
                                .push(test_request.clone());
                            let response = handler(&test_request).into_response();
                            Ok::<_, Infallible>(response)
                        }
                    });
                    let _serve_result = AutoServerBuilder::new(TokioExecutor::new())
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

    fn requests_matching(&self, method: &str, prefix: &str) -> Vec<TestRequest> {
        self.requests()
            .into_iter()
            .filter(|req| req.method.as_str() == method && req.uri.starts_with(prefix))
            .collect()
    }
}

fn test_config(server: &str) -> ResolvedClientConfig {
    ResolvedClientConfig {
        server: server.to_owned(),
        namespace: "default".to_owned(),
        ..ResolvedClientConfig::default()
    }
}

fn test_client(server: &str) -> KubeClient {
    KubeClient::from_config(test_config(server), ClientOptions::default()).expect("client")
}

fn status_body(code: u16, reason: &str, message: &str) -> String {
    format!(
        "{{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"{message}\",\"reason\":\"{reason}\",\"code\":{code}}}"
    )
}

fn gzip_bytes(input: &[u8]) -> Bytes {
    use std::io::Write as _;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input).expect("gzip write");
    Bytes::from(encoder.finish().expect("gzip finish"))
}

#[test]
fn url_and_query_construction_is_rfc3986_exact() {
    let core = Gvr::core("pods");
    assert_eq!(
        resource_path(&core, None, None, None).expect("path"),
        "/api/v1/pods"
    );
    assert_eq!(
        resource_path(&core, Some("team a"), Some("pod:1"), Some("status")).expect("path"),
        "/api/v1/namespaces/team%20a/pods/pod%3A1/status"
    );
    let named = Gvr::new("example.com", "v1alpha1", "widgets");
    assert_eq!(
        resource_path(&named, Some("demo"), Some("w1"), None).expect("path"),
        "/apis/example.com/v1alpha1/namespaces/demo/widgets/w1"
    );
    assert_eq!(
        resource_path(&named, None, None, None).expect("path"),
        "/apis/example.com/v1alpha1/widgets"
    );
    assert_eq!(
        kctl_client::item_path(&core, Some("demo"), "p1").expect("item path"),
        "/api/v1/namespaces/demo/pods/p1"
    );
    assert_eq!(
        kctl_client::subresource_path(&core, None, "p1", "status").expect("subresource path"),
        "/api/v1/pods/p1/status"
    );
    // A name or namespace must stay one path segment. An empty name would address the collection.
    for (namespace, name, detail) in [
        ("demo", "", "resource name may not be empty"),
        ("demo", ".", "invalid resource name \".\": [may not be '.']"),
        (
            "demo",
            "..",
            "invalid resource name \"..\": [may not be '..']",
        ),
        (
            "demo",
            "a/b",
            "invalid resource name \"a/b\": [may not contain '/']",
        ),
        (
            "demo",
            "a/b%",
            "invalid resource name \"a/b%\": [may not contain '/' may not contain '%']",
        ),
        ("..", "p1", "invalid namespace \"..\": [may not be '..']"),
        (
            "a%b",
            "p1",
            "invalid namespace \"a%b\": [may not contain '%']",
        ),
    ] {
        for path in [
            resource_path(&core, Some(namespace), Some(name), None),
            kctl_client::item_path(&core, Some(namespace), name),
            kctl_client::subresource_path(&core, Some(namespace), name, "status"),
        ] {
            let error = path.expect_err("not one path segment");
            assert_eq!(error.kind(), ClientErrorKind::InvalidPathSegment);
            assert_eq!(error.detail(), detail);
        }
    }
    kctl_client::collection_path(&core, Some("..")).expect_err("bad namespace");
    assert_eq!(kctl_client::api_root(), "/api");
    assert_eq!(kctl_client::apis_root(), "/apis");
    assert_eq!(kctl_client::openapi_v3_path(), "/openapi/v3");
    assert_eq!(kctl_client::version_path(), "/version");
    assert_eq!(kctl_client::healthz_path(), "/healthz");
    assert_eq!(kctl_client::livez_path(), "/livez");
    assert_eq!(kctl_client::readyz_path(), "/readyz");
    assert_eq!(
        kctl_client::openapi_v3_api_path("example.com", "v1"),
        "/openapi/v3/apis/example.com/v1"
    );

    assert_eq!(
        percent_encode_path_segment("a b/c?d=e&f"),
        "a%20b%2Fc%3Fd%3De%26f"
    );
    assert_eq!(percent_encode_query_component("x+y=z"), "x%2By%3Dz");
    let pairs = vec![
        ("labelSelector", "app=web tier-1".to_owned()),
        ("continue", "tok+/=".to_owned()),
    ];
    assert_eq!(
        encode_query(&pairs),
        "labelSelector=app%3Dweb%20tier-1&continue=tok%2B%2F%3D"
    );
    assert_eq!(join_path_query("/api/v1/pods", ""), "/api/v1/pods");
    assert_eq!(
        join_path_query("/api/v1/pods", "limit=2"),
        "/api/v1/pods?limit=2"
    );
}

#[tokio::test]
async fn create_options_accept_override_sends_json_accept_header() {
    let server = TestServer::start(|req| {
        if req.method.as_str() == "POST" {
            return MockResponse::json(
                201,
                "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"cm-json\"}}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    let configmaps = Gvr::core("configmaps");
    let created = client
        .create(
            &configmaps,
            Some("demo"),
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-json"}}"#,
            &CreateOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            },
        )
        .await
        .expect("create with JSON accept");
    assert_eq!(created.status_code(), 201);
    assert_eq!(created.format, WireFormat::Json);
    let request = server
        .requests_matching("POST", "/api/v1/namespaces/demo/configmaps")
        .into_iter()
        .next()
        .expect("create request");
    assert_eq!(request.header("accept"), Some("application/json"));
}

#[tokio::test]
async fn crud_patch_pagination_and_selectors_work() {
    let server = TestServer::start(|req| {
        let method = req.method.as_str();
        let uri = req.uri.as_str();
        if method == "GET" && uri == "/api/v1/namespaces/demo/pods/pod-a?pretty=true" {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"pod-a\",\"namespace\":\"demo\"}}",
            );
        }
        if method == "GET" && uri.starts_with("/api/v1/namespaces/demo/pods?") {
            if uri.contains("continue=tok2") {
                return MockResponse::json(
                    200,
                    "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{},\"items\":[{\"metadata\":{\"name\":\"p3\"}}]}",
                );
            }
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{\"continue\":\"tok2\"},\"items\":[{\"metadata\":{\"name\":\"p1\"}},{\"metadata\":{\"name\":\"p2\"}}]}",
            );
        }
        if method == "POST" && uri.starts_with("/api/v1/namespaces/demo/configmaps?") {
            return MockResponse::json(
                201,
                "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"cm-new\"}}",
            );
        }
        if method == "PUT" && uri.starts_with("/api/v1/namespaces/demo/configmaps/cm-a") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"cm-a\"}}",
            );
        }
        if method == "PATCH" && uri.starts_with("/api/v1/namespaces/demo/configmaps/cm-a") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"cm-a\"}}",
            );
        }
        if method == "DELETE" && uri.starts_with("/api/v1/namespaces/demo/configmaps/cm-a") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Success\",\"code\":200}",
            );
        }
        if method == "DELETE" && uri.starts_with("/api/v1/namespaces/demo/pods?") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Success\",\"code\":200}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    let pods = Gvr::core("pods");
    let configmaps = Gvr::core("configmaps");

    let got = client
        .get(
            &pods,
            Some("demo"),
            "pod-a",
            &GetOptions {
                pretty: true,
                ..GetOptions::default()
            },
        )
        .await
        .expect("get pod");
    assert_eq!(got.status_code(), 200);
    assert_eq!(got.format, WireFormat::Json);
    let doc = got.json_doc().expect("pod json");
    assert_eq!(
        doc.as_str(doc.get_field(doc.root(), "kind").expect("kind")),
        Some("Pod")
    );

    let pages = client
        .list_all_pages(
            &pods,
            Some("demo"),
            &ListOptions {
                label_selector: Some("app=web tier-1".to_owned()),
                limit: Some(2),
                ..ListOptions::default()
            },
        )
        .await
        .expect("list pages");
    assert_eq!(pages.len(), 3);
    let names: Vec<String> = pages
        .iter()
        .map(|page| {
            let metadata = page.get_field(page.root(), "metadata").expect("metadata");
            let name = page.get_field(metadata, "name").expect("name");
            page.as_str(name).expect("str").to_owned()
        })
        .collect();
    assert_eq!(names, vec!["p1", "p2", "p3"]);

    let list_requests = server.requests_matching("GET", "/api/v1/namespaces/demo/pods?");
    assert_eq!(list_requests.len(), 2);
    assert_eq!(
        list_requests[0].uri,
        "/api/v1/namespaces/demo/pods?labelSelector=app%3Dweb%20tier-1&limit=2"
    );
    assert_eq!(
        list_requests[1].uri,
        "/api/v1/namespaces/demo/pods?continue=tok2&labelSelector=app%3Dweb%20tier-1&limit=2"
    );

    let created = client
        .create(
            &configmaps,
            Some("demo"),
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-new"}}"#,
            &CreateOptions {
                dry_run: Some("All".to_owned()),
                field_manager: Some("creator".to_owned()),
                field_validation: Some("Strict".to_owned()),
                ..CreateOptions::default()
            },
        )
        .await
        .expect("create");
    assert_eq!(created.status_code(), 201);
    let create_request = server
        .requests_matching("POST", "/api/v1/namespaces/demo/configmaps?")
        .into_iter()
        .next()
        .expect("create request");
    assert_eq!(
        create_request.uri,
        "/api/v1/namespaces/demo/configmaps?dryRun=All&fieldManager=creator&fieldValidation=Strict"
    );
    assert_eq!(
        create_request.header("content-type"),
        Some("application/json")
    );

    let updated = client
        .update(
            &configmaps,
            Some("demo"),
            "cm-a",
            br#"{"apiVersion":"v1","kind":"ConfigMap","data":{"k":"v"}}"#,
            &UpdateOptions {
                pretty: true,
                ..UpdateOptions::default()
            },
        )
        .await
        .expect("update");
    assert_eq!(updated.status_code(), 200);
    let update_request = server
        .requests_matching("PUT", "/api/v1/namespaces/demo/configmaps/cm-a")
        .into_iter()
        .next()
        .expect("update request");
    assert_eq!(
        update_request.uri,
        "/api/v1/namespaces/demo/configmaps/cm-a?pretty=true"
    );
    assert_eq!(
        update_request.header("content-type"),
        Some("application/json")
    );

    let ssa = client
        .patch(
            &configmaps,
            Some("demo"),
            "cm-a",
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-a"}}"#,
            &PatchOptions {
                patch_type: PatchType::Apply,
                dry_run: Some("All".to_owned()),
                field_manager: Some("kctl".to_owned()),
                field_validation: Some("Strict".to_owned()),
                force: true,
                ..PatchOptions::default()
            },
        )
        .await
        .expect("ssa patch");
    assert_eq!(ssa.status_code(), 200);
    let smp = client
        .patch(
            &configmaps,
            Some("demo"),
            "cm-a",
            br#"{"data":{"k":"v"}}"#,
            &PatchOptions {
                patch_type: PatchType::StrategicMerge,
                ..PatchOptions::default()
            },
        )
        .await
        .expect("smp patch");
    assert_eq!(smp.status_code(), 200);
    let json_patch = client
        .patch(
            &configmaps,
            Some("demo"),
            "cm-a",
            br#"[{"op":"replace","path":"/data/x","value":"y"}]"#,
            &PatchOptions {
                patch_type: PatchType::Json,
                ..PatchOptions::default()
            },
        )
        .await
        .expect("json patch");
    assert_eq!(json_patch.status_code(), 200);

    let patch_requests =
        server.requests_matching("PATCH", "/api/v1/namespaces/demo/configmaps/cm-a");
    assert_eq!(patch_requests.len(), 3);
    assert_eq!(
        patch_requests[0].uri,
        "/api/v1/namespaces/demo/configmaps/cm-a?dryRun=All&fieldManager=kctl&fieldValidation=Strict&force=true"
    );
    assert_eq!(
        patch_requests[0].header("content-type"),
        Some("application/apply-patch+yaml")
    );
    assert_eq!(
        patch_requests[1].header("content-type"),
        Some("application/strategic-merge-patch+json")
    );
    assert_eq!(
        patch_requests[2].header("content-type"),
        Some("application/json-patch+json")
    );
    assert_eq!(
        patch_requests[0].body.as_ref(),
        br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-a"}}"#.as_slice()
    );

    let deleted = client
        .delete(
            &configmaps,
            Some("demo"),
            "cm-a",
            &DeleteOptions {
                grace_period_seconds: Some(5),
                propagation_policy: Some("Background".to_owned()),
                field_validation: Some("Strict".to_owned()),
                ..DeleteOptions::default()
            },
        )
        .await
        .expect("delete");
    assert_eq!(deleted.status_code(), 200);
    let status = deleted.decode_status().expect("status");
    assert_eq!(status.status, "Success");
    let delete_request = server
        .requests_matching("DELETE", "/api/v1/namespaces/demo/configmaps/cm-a")
        .into_iter()
        .next()
        .expect("delete request");
    assert_eq!(
        delete_request.uri,
        "/api/v1/namespaces/demo/configmaps/cm-a?gracePeriodSeconds=5&propagationPolicy=Background&fieldValidation=Strict"
    );

    let collection = client
        .delete_collection(
            &pods,
            Some("demo"),
            &DeleteCollectionOptions {
                label_selector: Some("app=web".to_owned()),
                dry_run: Some("All".to_owned()),
                ..DeleteCollectionOptions::default()
            },
        )
        .await
        .expect("delete collection");
    assert_eq!(collection.status_code(), 200);
    let collection_request = server
        .requests_matching("DELETE", "/api/v1/namespaces/demo/pods?")
        .into_iter()
        .next()
        .expect("delete collection request");
    assert_eq!(
        collection_request.uri,
        "/api/v1/namespaces/demo/pods?labelSelector=app%3Dweb&dryRun=All"
    );
}

#[tokio::test]
async fn subresource_get_update_patch_paths_route_to_item_subresource() {
    let server = TestServer::start(|req| {
        let method = req.method.as_str();
        let uri = req.uri.as_str();
        if (method == "GET" && uri.starts_with("/api/v1/namespaces/demo/pods/pod-a/status"))
            || (method == "PUT" && uri.starts_with("/api/v1/namespaces/demo/pods/pod-a/status"))
            || (method == "PATCH"
                && uri.starts_with("/api/v1/namespaces/demo/pods/pod-a/status"))
        {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"pod-a\",\"namespace\":\"demo\"},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    let pods = Gvr::core("pods");

    let got = client
        .get(
            &pods,
            Some("demo"),
            "pod-a",
            &GetOptions {
                subresource: Some("status".to_owned()),
                ..GetOptions::default()
            },
        )
        .await
        .expect("get subresource");
    assert_eq!(got.status_code(), 200);

    let updated = client
        .update(
            &pods,
            Some("demo"),
            "pod-a",
            br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a"},"status":{"phase":"Running"}}"#,
            &UpdateOptions {
                subresource: Some("status".to_owned()),
                pretty: true,
                ..UpdateOptions::default()
            },
        )
        .await
        .expect("update subresource");
    assert_eq!(updated.status_code(), 200);

    let patched = client
        .patch(
            &pods,
            Some("demo"),
            "pod-a",
            br#"{"status":{"phase":"Running"}}"#,
            &PatchOptions {
                subresource: Some("status".to_owned()),
                patch_type: PatchType::Merge,
                ..PatchOptions::default()
            },
        )
        .await
        .expect("patch subresource");
    assert_eq!(patched.status_code(), 200);

    let get_requests = server.requests_matching("GET", "/api/v1/namespaces/demo/pods/pod-a/status");
    assert_eq!(get_requests.len(), 1);
    assert_eq!(
        get_requests[0].uri,
        "/api/v1/namespaces/demo/pods/pod-a/status"
    );
    let put_requests = server.requests_matching("PUT", "/api/v1/namespaces/demo/pods/pod-a/status");
    assert_eq!(put_requests.len(), 1);
    assert_eq!(
        put_requests[0].uri,
        "/api/v1/namespaces/demo/pods/pod-a/status?pretty=true"
    );
    let patch_requests =
        server.requests_matching("PATCH", "/api/v1/namespaces/demo/pods/pod-a/status");
    assert_eq!(patch_requests.len(), 1);
    assert_eq!(
        patch_requests[0].uri,
        "/api/v1/namespaces/demo/pods/pod-a/status"
    );
}

#[tokio::test]
async fn protobuf_negotiation_chunked_envelope_and_crd_406_fallback() {
    let server = TestServer::start(|req| {
        let accept = req.header("accept").unwrap_or("");
        if req.uri.starts_with("/apis/example.com/v1/things/thing1") {
            if accept != ACCEPT_PROTOBUF_OR_JSON {
                return MockResponse::json(406, status_body(406, "NotAcceptable", "proto required"));
            }
            let mut buf = ScratchBuf::new();
            encode_k8s_envelope(
                "example.com/v1",
                "Thing",
                br#"{"apiVersion":"example.com/v1","kind":"Thing","metadata":{"name":"thing1"}}"#,
                "application/json",
                &mut buf,
            )
            .expect("envelope");
            return MockResponse::protobuf(200, Bytes::copy_from_slice(buf.as_slice()));
        }
        if req.uri.starts_with("/apis/example.com/v1/widgets/item1") {
            if accept != "application/json" {
                return MockResponse::json(
                    406,
                    status_body(406, "NotAcceptable", "CRDs do not support protobuf"),
                );
            }
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"example.com/v1\",\"kind\":\"Widget\",\"metadata\":{\"name\":\"item1\"}}",
            );
        }
        if req.uri == "/apis/example.com/v1/widgets"
            || req.uri.starts_with("/apis/example.com/v1/widgets?")
        {
            if accept != ACCEPT_TABLE_OR_JSON {
                return MockResponse::json(406, status_body(406, "NotAcceptable", "table expected"));
            }
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"meta.k8s.io/v1beta1\",\"kind\":\"Table\",\"metadata\":{\"resourceVersion\":\"7\"},\"columnDefinitions\":[{\"name\":\"Name\",\"type\":\"string\",\"format\":\"name\",\"description\":\"Name\",\"priority\":0}],\"rows\":[{\"cells\":[\"w1\"],\"object\":{\"apiVersion\":\"example.com/v1\",\"kind\":\"Widget\",\"metadata\":{\"name\":\"w1\",\"resourceVersion\":\"7\"}}}]}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    let things = Gvr::new("example.com", "v1", "things");
    let response = client
        .get(&things, None, "thing1", &GetOptions::default())
        .await
        .expect("protobuf get");
    assert_eq!(response.status, 200);
    assert_eq!(response.format, WireFormat::Protobuf);
    assert!(response.body().starts_with(K8S_MAGIC));
    let envelope = response.envelope().expect("envelope");
    assert_eq!(envelope.api_version(), "example.com/v1");
    assert_eq!(envelope.kind(), "Thing");
    let doc = response.json_doc().expect("envelope json payload");
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert_eq!(
        doc.as_str(doc.get_field(metadata, "name").expect("name")),
        Some("thing1")
    );
    assert_eq!(
        server.requests_matching("GET", "/apis/example.com/v1/things/thing1")[0].header("accept"),
        Some(ACCEPT_PROTOBUF_OR_JSON)
    );

    let widgets = Gvr::new("example.com", "v1", "widgets");
    let fallback = client
        .get(&widgets, None, "item1", &GetOptions::default())
        .await
        .expect("406 fallback get");
    assert_eq!(fallback.status_code(), 200);
    assert_eq!(fallback.format, WireFormat::Json);
    let widget_requests = server.requests_matching("GET", "/apis/example.com/v1/widgets/item1");
    assert_eq!(widget_requests.len(), 2);
    assert_eq!(
        widget_requests[0].header("accept"),
        Some(ACCEPT_PROTOBUF_OR_JSON)
    );
    assert_eq!(
        widget_requests[1].header("accept"),
        Some("application/json")
    );

    let table_response = client
        .list(
            &widgets,
            None,
            &ListOptions {
                as_table: true,
                ..ListOptions::default()
            },
        )
        .await
        .expect("table list");
    assert_eq!(table_response.status_code(), 200);
    let table = table_response.decode_table().expect("decode table");
    assert_eq!(table.kind, "Table");
    assert_eq!(table.resource_version, "7");
    assert_eq!(table.rows.len(), 1);
    assert_eq!(table.rows[0].cells[0].as_str(), Some("w1"));
    let list_request = server
        .requests_matching("GET", "/apis/example.com/v1/widgets")
        .into_iter()
        .find(|request| request.uri == "/apis/example.com/v1/widgets")
        .expect("table request");
    assert_eq!(list_request.header("accept"), Some(ACCEPT_TABLE_OR_JSON));
}

#[tokio::test]
async fn gzip_decompression_and_etag_304_caching_work() {
    let server = TestServer::start(|req| {
        if req.uri.starts_with("/api/v1/namespaces/demo/secrets/s1") {
            if req.header("if-none-match") == Some("\"etag-v1\"") {
                return MockResponse::raw(304, Bytes::new()).header("etag", "\"etag-v1\"");
            }
            let compressed = gzip_bytes(
                br#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s1"}}"#,
            );
            return MockResponse::raw(200, compressed)
                .header("content-type", "application/json")
                .header("content-encoding", "gzip")
                .header("etag", "\"etag-v1\"");
        }
        if req.uri.starts_with("/api/v1/namespaces/demo/pods/big") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"big\"},\"data\":\"abcdefghijklmnopqrstuvwxyz\"}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = KubeClient::from_config(
        test_config(&server.base_url),
        ClientOptions {
            wire_preference: WirePreference::JsonOnly,
            ..ClientOptions::default()
        },
    )
    .expect("client");
    let secrets = Gvr::core("secrets");
    let first = client
        .get(&secrets, Some("demo"), "s1", &GetOptions::default())
        .await
        .expect("gzip get");
    assert_eq!(first.status_code(), 200);
    assert_eq!(first.etag(), Some("\"etag-v1\""));
    assert_eq!(first.header("content-encoding"), Some("gzip"));
    let doc = first.json_doc().expect("decompressed json");
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert_eq!(
        doc.as_str(doc.get_field(metadata, "name").expect("name")),
        Some("s1")
    );
    let first_request = server
        .requests_matching("GET", "/api/v1/namespaces/demo/secrets/s1")
        .into_iter()
        .next()
        .expect("first request");
    assert_eq!(first_request.header("accept-encoding"), Some("gzip"));

    let cached = client
        .raw_get(
            "/api/v1/namespaces/demo/secrets/s1",
            "application/json",
            Some("\"etag-v1\""),
        )
        .await
        .expect("304 response");
    assert!(cached.is_not_modified());
    assert_eq!(cached.status_code(), 304);
    assert!(cached.body().is_empty());
    assert_eq!(cached.etag(), Some("\"etag-v1\""));
    let second_request =
        server.requests_matching("GET", "/api/v1/namespaces/demo/secrets/s1")[1].clone();
    assert_eq!(second_request.header("if-none-match"), Some("\"etag-v1\""));

    let small_client = KubeClient::from_config(
        test_config(&server.base_url),
        ClientOptions {
            wire_preference: WirePreference::JsonOnly,
            max_response_bytes: 32,
            ..ClientOptions::default()
        },
    )
    .expect("small client");
    let too_large = small_client
        .get(
            &Gvr::core("pods"),
            Some("demo"),
            "big",
            &GetOptions::default(),
        )
        .await
        .expect_err("body too large");
    assert_eq!(too_large.kind(), ClientErrorKind::BodyTooLarge);
}

#[tokio::test]
async fn status_errors_retry_after_auth_headers_and_secret_redaction() {
    let server = TestServer::start(|req| {
        let uri = req.uri.as_str();
        if uri.starts_with("/api/v1/namespaces/demo/pods/missing") {
            return MockResponse::json(
                404,
                status_body(404, "NotFound", "pods &quot;missing&quot; not found"),
            );
        }
        if uri.starts_with("/api/v1/namespaces/demo/configmaps/dup") {
            return MockResponse::json(
                409,
                status_body(409, "AlreadyExists", "configmaps &quot;dup&quot; already exists"),
            );
        }
        if uri.starts_with("/api/v1/namespaces/demo/pods/gone") {
            return MockResponse::json(410, status_body(410, "Gone", "resource expired"));
        }
        if uri.starts_with("/api/v1/namespaces/demo/pods/limited") {
            let body = "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"slow down\",\"reason\":\"TooManyRequests\",\"code\":429,\"retryAfterSeconds\":9}";
            return MockResponse::json(429, body).header("retry-after", "5");
        }
        if uri.starts_with("/api/v1/namespaces/demo/pods/busy") {
            let body = "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"try later\",\"reason\":\"ServiceUnavailable\",\"code\":503,\"details\":{\"retryAfterSeconds\":9}}";
            return MockResponse::json(503, body);
        }
        if uri.starts_with("/api/v1/namespaces/demo/pods/secret") {
            let body = status_body(401, "Unauthorized", "bad token super-secret-token");
            return MockResponse::json(401, body);
        }
        if uri.starts_with("/api/v1/namespaces/demo/pods/auth") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"auth\"}}",
            );
        }
        if uri.starts_with("/basic-check") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Success\",\"code\":200}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;

    let mut config = test_config(&server.base_url);
    config.token = Some(SecretString::new("super-secret-token"));
    config.impersonate = Some("alice".to_owned());
    config.impersonate_uid = Some("uid-1".to_owned());
    config.impersonate_groups = vec!["dev".to_owned(), "ops".to_owned()];
    config.impersonate_user_extra = vec![
        (
            "scopes.authorization.openshift.io".to_owned(),
            "user:full".to_owned(),
        ),
        ("foo".to_owned(), "bar".to_owned()),
        ("foo".to_owned(), "baz".to_owned()),
        ("with space".to_owned(), "encoded".to_owned()),
    ];
    let client = KubeClient::from_config(config, ClientOptions::default()).expect("auth client");
    let pods = Gvr::core("pods");

    let not_found = client
        .get(&pods, Some("demo"), "missing", &GetOptions::default())
        .await
        .expect_err("404");
    assert_eq!(not_found.kind(), ClientErrorKind::NotFound);
    assert_eq!(not_found.status_code(), Some(404));
    assert_eq!(not_found.reason(), Some("NotFound"));
    assert!(not_found.status().is_some_and(|status| status.code == 404));

    let conflict = client
        .get(
            &Gvr::core("configmaps"),
            Some("demo"),
            "dup",
            &GetOptions::default(),
        )
        .await
        .expect_err("409");
    assert_eq!(conflict.kind(), ClientErrorKind::Conflict);
    assert_eq!(conflict.status_code(), Some(409));

    let gone = client
        .get(&pods, Some("demo"), "gone", &GetOptions::default())
        .await
        .expect_err("410");
    assert_eq!(gone.kind(), ClientErrorKind::Gone);
    assert_eq!(gone.status_code(), Some(410));
    assert!(gone.is_gone());

    let limited = client
        .get(&pods, Some("demo"), "limited", &GetOptions::default())
        .await
        .expect_err("429");
    assert_eq!(limited.kind(), ClientErrorKind::TooManyRequests);
    assert_eq!(limited.status_code(), Some(429));
    assert_eq!(limited.retry_after_secs(), Some(5));

    let busy = client
        .get(&pods, Some("demo"), "busy", &GetOptions::default())
        .await
        .expect_err("503");
    assert_eq!(busy.kind(), ClientErrorKind::Server);
    assert_eq!(busy.status_code(), Some(503));
    assert_eq!(busy.retry_after_secs(), Some(9));

    let secret_err = client
        .get(&pods, Some("demo"), "secret", &GetOptions::default())
        .await
        .expect_err("401");
    assert_eq!(secret_err.kind(), ClientErrorKind::Unauthorized);
    let rendered = secret_err.to_string();
    assert!(!rendered.contains("super-secret-token"));
    assert!(rendered.contains("[REDACTED]"));
    assert!(!secret_err.detail().contains("super-secret-token"));
    assert!(
        !secret_err
            .status()
            .expect("status")
            .message
            .contains("super-secret-token")
    );

    let ok = client
        .get(&pods, Some("demo"), "auth", &GetOptions::default())
        .await
        .expect("auth ok");
    assert_eq!(ok.status_code(), 200);
    let auth_request =
        server.requests_matching("GET", "/api/v1/namespaces/demo/pods/auth")[0].clone();
    assert_eq!(
        auth_request.header("authorization"),
        Some("Bearer super-secret-token")
    );
    assert_eq!(auth_request.header("impersonate-user"), Some("alice"));
    assert_eq!(auth_request.header("impersonate-uid"), Some("uid-1"));
    assert_eq!(
        auth_request.headers_all("impersonate-group"),
        vec!["dev".to_owned(), "ops".to_owned()]
    );
    assert_eq!(
        auth_request.header("impersonate-extra-scopes.authorization.openshift.io"),
        Some("user:full")
    );
    assert_eq!(
        auth_request.headers_all("impersonate-extra-foo"),
        vec!["bar".to_owned(), "baz".to_owned()]
    );
    assert_eq!(
        auth_request.header("impersonate-extra-with%20space"),
        Some("encoded")
    );

    let mut basic_config = test_config(&server.base_url);
    basic_config.username = Some("user".to_owned());
    basic_config.password = Some(SecretString::new("pass"));
    let basic_client = KubeClient::from_config(
        basic_config,
        ClientOptions {
            wire_preference: WirePreference::JsonOnly,
            ..ClientOptions::default()
        },
    )
    .expect("basic client");
    basic_client
        .raw_get("/basic-check", "application/json", None)
        .await
        .expect("basic ok");
    let basic_request = server.requests_matching("GET", "/basic-check")[0].clone();
    let expected_basic = format!("Basic {}", encode_base64(b"user:pass"));
    assert_eq!(
        basic_request.header("authorization"),
        Some(expected_basic.as_str())
    );
}

#[tokio::test]
async fn watch_streams_ndjson_and_protobuf_with_bookmarks_and_gone() {
    let server = TestServer::start(|req| {
        let uri = req.uri.as_str();
        if uri.starts_with("/api/v1/namespaces/demo/pods?") {
            if uri.contains("resourceVersion=1") {
                let line1 = "{\"type\":\"ADDED\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"p1\",\"resourceVersion\":\"10\"}}}\n";
                let line2 = "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"p1\",\"resourceVersion\":\"11\",\"annotations\":{\"k8s.io/initial-events-end\":\"true\"}}}}\n";
                let line3 = "{\"type\":\"MODIFIED\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"p1\",\"resourceVersion\":\"12\"}}}\n";
                let combined = format!("{line1}{line2}{line3}");
                let combined_bytes = combined.as_bytes();
                let split1 = 25usize.min(combined_bytes.len());
                let split2 = (split1 + line2.len() / 2).min(combined_bytes.len());
                let chunks = vec![
                    (
                        Duration::from_millis(1),
                        Bytes::copy_from_slice(&combined_bytes[..split1]),
                    ),
                    (
                        Duration::from_millis(1),
                        Bytes::copy_from_slice(&combined_bytes[split1..split2]),
                    ),
                    (
                        Duration::from_millis(1),
                        Bytes::copy_from_slice(&combined_bytes[split2..]),
                    ),
                ];
                return MockResponse::raw(200, Bytes::new())
                    .header("content-type", "application/json")
                    .with_chunks(chunks);
            }
            if uri.contains("resourceVersion=2") {
                let obj1 = br#"{"metadata":{"resourceVersion":"20"}}"#.as_slice();
                let obj2 = br#"{"metadata":{"resourceVersion":"21","annotations":{"k8s.io/initial-events-end":"true"}}}"#.as_slice();
                let mut frames = proto_watch_frame("ADDED", obj1);
                frames.extend_from_slice(&proto_watch_frame("BOOKMARK", obj2));
                let split = proto_watch_frame("ADDED", obj1).len() + 5;
                let split = split.min(frames.len());
                let chunks = vec![
                    (
                        Duration::from_millis(1),
                        Bytes::copy_from_slice(&frames[..split]),
                    ),
                    (
                        Duration::from_millis(1),
                        Bytes::copy_from_slice(&frames[split..]),
                    ),
                ];
                return MockResponse::raw(200, Bytes::new())
                    .header("content-type", "application/vnd.kubernetes.protobuf")
                    .with_chunks(chunks);
            }
            if uri.contains("resourceVersion=3") {
                return MockResponse::json(410, status_body(410, "Gone", "too old resource version"));
            }
            if uri.contains("resourceVersion=4") {
                let error_line = "{\"type\":\"ERROR\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"expired\",\"reason\":\"Expired\",\"code\":410}}\n";
                return MockResponse::raw(200, Bytes::new())
                    .header("content-type", "application/json")
                    .with_chunks(vec![(
                        Duration::from_millis(1),
                        Bytes::from_static(error_line.as_bytes()),
                    )]);
            }
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    let pods = Gvr::core("pods");

    let mut ndjson = client
        .watch(
            &pods,
            Some("demo"),
            &WatchOptions {
                resource_version: Some("1".to_owned()),
                send_initial_events: true,
                ..WatchOptions::default()
            },
        )
        .await
        .expect("ndjson watch");
    assert_eq!(ndjson.format(), WireFormat::Json);
    let first = ndjson.next_event().await.expect("first").expect("event");
    assert_eq!(first.event_type, kctl_wire::WatchEventType::Added);
    assert!(!first.is_bookmark());
    let second = ndjson.next_event().await.expect("second").expect("event");
    assert!(second.is_bookmark());
    assert!(second.is_initial_events_end());
    assert!(ndjson.initial_events_completed());
    let third = ndjson.next_event().await.expect("third").expect("event");
    assert_eq!(third.event_type, kctl_wire::WatchEventType::Modified);
    assert_eq!(ndjson.last_resource_version(), Some("12"));
    assert!(ndjson.next_event().await.expect("clean eof").is_none());
    let watch_request = server
        .requests_matching("GET", "/api/v1/namespaces/demo/pods?watch=true")
        .into_iter()
        .next()
        .expect("watch request");
    assert_eq!(
        watch_request.uri,
        "/api/v1/namespaces/demo/pods?watch=true&resourceVersion=1&allowWatchBookmarks=true&sendInitialEvents=true"
    );
    assert_eq!(watch_request.header("accept"), Some(MIME_JSON));

    let mut proto = client
        .watch(
            &pods,
            Some("demo"),
            &WatchOptions {
                resource_version: Some("2".to_owned()),
                ..WatchOptions::default()
            },
        )
        .await
        .expect("proto watch");
    assert_eq!(proto.format(), WireFormat::Protobuf);
    let proto_first = proto
        .next_event()
        .await
        .expect("proto first")
        .expect("event");
    assert_eq!(proto_first.event_type, kctl_wire::WatchEventType::Added);
    assert_eq!(
        proto_first.object.as_ref(),
        br#"{"metadata":{"resourceVersion":"20"}}"#.as_slice()
    );
    let proto_bookmark = proto
        .next_event()
        .await
        .expect("proto bookmark")
        .expect("event");
    assert!(proto_bookmark.is_bookmark());
    assert!(proto_bookmark.is_initial_events_end());
    assert!(proto.initial_events_completed());
    assert!(proto.next_event().await.expect("proto eof").is_none());

    let gone = client
        .watch(
            &pods,
            Some("demo"),
            &WatchOptions {
                resource_version: Some("3".to_owned()),
                ..WatchOptions::default()
            },
        )
        .await
        .expect_err("410 watch");
    assert_eq!(gone.kind(), ClientErrorKind::Gone);
    assert_eq!(gone.status_code(), Some(410));
    assert!(gone.is_gone());

    let mut error_stream = client
        .watch(
            &pods,
            Some("demo"),
            &WatchOptions {
                resource_version: Some("4".to_owned()),
                ..WatchOptions::default()
            },
        )
        .await
        .expect("error event stream");
    let stream_error = error_stream.next_event().await.expect_err("in-stream 410");
    assert_eq!(stream_error.kind(), ClientErrorKind::Gone);
    assert_eq!(stream_error.status_code(), Some(410));
}

fn proto_watch_frame(event_type: &str, object: &[u8]) -> Vec<u8> {
    let mut raw_extension = ScratchBuf::new();
    let mut raw_writer = ProtoWriter::new(&mut raw_extension);
    raw_writer.write_bytes_field(1, object);
    let mut event = ScratchBuf::new();
    let mut event_writer = ProtoWriter::new(&mut event);
    event_writer.write_string_field(1, event_type);
    event_writer.write_bytes_field(2, raw_extension.as_slice());
    let length = u32::try_from(event.len()).expect("frame len");
    let mut frame = Vec::with_capacity(4 + event.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(event.as_slice());
    frame
}

#[derive(Default)]
struct BatchState {
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    wave0_active: AtomicUsize,
    wave0_violation: AtomicBool,
    arrival: Mutex<Vec<String>>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn bounded_batch_apply_preserves_wave_ordering_and_delete_batch_works() {
    let state = Arc::new(BatchState::default());
    let handler_state = Arc::clone(&state);
    let server = TestServer::start(move |req| {
        if req.method == Method::DELETE {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Success\",\"code\":200}",
            );
        }
        let path = req.uri.split('?').next().unwrap_or("");
        let name = path.rsplit('/').next().unwrap_or("unknown").to_owned();
        let is_namespace = path.starts_with("/api/v1/namespaces/ns-");
        let is_crd = path.starts_with("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/");
        let is_wave0 = is_namespace || is_crd;
        let current = handler_state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        handler_state
            .max_in_flight
            .fetch_max(current, Ordering::SeqCst);
        if is_wave0 {
            handler_state.wave0_active.fetch_add(1, Ordering::SeqCst);
        } else if handler_state.wave0_active.load(Ordering::SeqCst) > 0 {
            handler_state.wave0_violation.store(true, Ordering::SeqCst);
        }
        handler_state
            .arrival
            .lock()
            .expect("arrival lock")
            .push(name.clone());
        std::thread::sleep(Duration::from_millis(25));
        if is_wave0 {
            handler_state.wave0_active.fetch_sub(1, Ordering::SeqCst);
        }
        handler_state.in_flight.fetch_sub(1, Ordering::SeqCst);
        MockResponse::json(
            200,
            format!(
                "{{\"apiVersion\":\"v1\",\"kind\":\"Object\",\"metadata\":{{\"name\":\"{name}\"}}}}"
            ),
        )
    })
    .await;
    let client = test_client(&server.base_url);
    let ns_gvr = Gvr::core("namespaces");
    let crd_gvr = Gvr::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    let deploy_gvr = Gvr::new("apps", "v1", "deployments");
    let objects = vec![
        BatchObject::new(
            deploy_gvr.clone(),
            Some("ns-1".to_owned()),
            "d-1",
            br#"{"kind":"Deployment"}"#.to_vec(),
        ),
        BatchObject::new(
            deploy_gvr.clone(),
            Some("ns-1".to_owned()),
            "d-2",
            br#"{"kind":"Deployment"}"#.to_vec(),
        ),
        BatchObject::new(
            ns_gvr.clone(),
            None,
            "ns-1",
            br#"{"kind":"Namespace"}"#.to_vec(),
        ),
        BatchObject::new(
            crd_gvr.clone(),
            None,
            "crd-1",
            br#"{"kind":"CustomResourceDefinition"}"#.to_vec(),
        ),
        BatchObject::new(
            deploy_gvr.clone(),
            Some("ns-1".to_owned()),
            "d-3",
            br#"{"kind":"Deployment"}"#.to_vec(),
        ),
        BatchObject::new(
            deploy_gvr.clone(),
            Some("ns-1".to_owned()),
            "d-4",
            br#"{"kind":"Deployment"}"#.to_vec(),
        ),
        BatchObject::new(
            deploy_gvr.clone(),
            Some("ns-1".to_owned()),
            "d-5",
            br#"{"kind":"Deployment"}"#.to_vec(),
        ),
        BatchObject::new(
            deploy_gvr,
            Some("ns-1".to_owned()),
            "d-6",
            br#"{"kind":"Deployment"}"#.to_vec(),
        ),
    ];
    let responses = client
        .apply_batch(
            &objects,
            &ApplyBatchOptions {
                patch: PatchOptions {
                    patch_type: PatchType::Apply,
                    field_manager: Some("batch-test".to_owned()),
                    dry_run: Some("All".to_owned()),
                    ..PatchOptions::default()
                },
                concurrency: 3,
            },
        )
        .await
        .expect("apply batch");
    assert_eq!(responses.len(), objects.len());
    for (response, object) in responses.iter().zip(objects.iter()) {
        assert_eq!(response.status_code(), 200);
        assert!(
            response
                .body()
                .windows(object.name.len())
                .any(|window| { window == object.name.as_bytes() }),
            "response body should mention {}",
            object.name
        );
    }
    assert!(!state.wave0_violation.load(Ordering::SeqCst));
    let arrival = state.arrival.lock().expect("arrival lock").clone();
    assert_eq!(arrival.len(), objects.len());
    assert!(arrival[0].starts_with("ns-") || arrival[0].starts_with("crd-"));
    assert!(arrival[1].starts_with("ns-") || arrival[1].starts_with("crd-"));
    assert!(arrival[2..].iter().all(|name| name.starts_with("d-")));
    let max_in_flight = state.max_in_flight.load(Ordering::SeqCst);
    assert!(
        (2..=3).contains(&max_in_flight),
        "max in flight was {max_in_flight}"
    );

    let delete_objects = vec![
        BatchObject::new(
            Gvr::new("apps", "v1", "deployments"),
            Some("ns-1".to_owned()),
            "d-1",
            Vec::new(),
        ),
        BatchObject::new(ns_gvr, None, "ns-1", Vec::new()),
    ];
    let deleted = client
        .delete_batch(
            &delete_objects,
            &DeleteBatchOptions {
                delete: DeleteOptions {
                    dry_run: Some("All".to_owned()),
                    ..DeleteOptions::default()
                },
                concurrency: 2,
            },
        )
        .await
        .expect("delete batch");
    assert_eq!(deleted.len(), 2);
    assert_eq!(deleted[0].status_code(), 200);
    assert_eq!(deleted[1].status_code(), 200);
}

#[tokio::test]
async fn raw_post_and_put_send_json_body_and_return_verbatim_bytes() {
    let server = TestServer::start(|req| {
        let method = req.method.as_str();
        let uri = req.uri.as_str();
        if method == "POST" && uri == "/api/v1/namespaces/demo/configmaps" {
            return MockResponse::json(
                201,
                "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"raw-cm\"}}",
            );
        }
        if method == "PUT" && uri == "/api/v1/namespaces/demo/configmaps/raw-cm" {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"raw-cm\"},\"data\":{\"k\":\"v\"}}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    let body = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"raw-cm"}}"#.to_vec();

    let created = client
        .post_raw("/api/v1/namespaces/demo/configmaps", body.clone())
        .await
        .expect("post_raw");
    assert_eq!(created.status_code(), 201);
    assert!(String::from_utf8_lossy(created.body()).contains("\"raw-cm\""));
    let post_request = server
        .requests_matching("POST", "/api/v1/namespaces/demo/configmaps")
        .into_iter()
        .next()
        .expect("post request");
    assert_eq!(
        post_request.header("content-type"),
        Some("application/json")
    );
    assert_eq!(post_request.header("accept"), Some("*/*"));
    assert_eq!(post_request.body.as_ref(), body.as_slice());

    let updated = client
        .put_raw("/api/v1/namespaces/demo/configmaps/raw-cm", body.clone())
        .await
        .expect("put_raw");
    assert_eq!(updated.status_code(), 200);
    assert!(String::from_utf8_lossy(updated.body()).contains("\"k\":\"v\""));
    let put_request = server
        .requests_matching("PUT", "/api/v1/namespaces/demo/configmaps/raw-cm")
        .into_iter()
        .next()
        .expect("put request");
    assert_eq!(put_request.header("content-type"), Some("application/json"));
    assert_eq!(put_request.header("accept"), Some("*/*"));
    assert_eq!(put_request.body.as_ref(), body.as_slice());

    let invalid = client
        .post_raw("api/v1/namespaces/demo/configmaps", body)
        .await
        .expect_err("invalid raw path");
    assert_eq!(invalid.kind(), ClientErrorKind::InvalidUrl);
}

#[tokio::test]
async fn raw_delete_returns_verbatim_bytes_and_hits_exact_path() {
    let server = TestServer::start(|req| {
        if req.method == Method::DELETE
            && req.uri == "/api/v1/namespaces/default/configmaps/tester-update-cm"
        {
            return MockResponse::raw(200, "raw-delete-response-bytes");
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);

    let deleted = client
        .delete_raw("/api/v1/namespaces/default/configmaps/tester-update-cm")
        .await
        .expect("delete_raw");
    assert_eq!(deleted.status_code(), 200);
    assert_eq!(deleted.body(), b"raw-delete-response-bytes");
    let delete_request = server
        .requests_matching(
            "DELETE",
            "/api/v1/namespaces/default/configmaps/tester-update-cm",
        )
        .into_iter()
        .next()
        .expect("delete request");
    assert_eq!(delete_request.header("accept"), Some("*/*"));
    assert!(delete_request.body.is_empty());

    let invalid = client
        .delete_raw("api/v1/namespaces/default/configmaps/tester-update-cm")
        .await
        .expect_err("invalid raw delete path");
    assert_eq!(invalid.kind(), ClientErrorKind::InvalidUrl);
}

#[tokio::test]
async fn invalid_configuration_errors_do_not_leak_secrets() {
    let config = test_config("ftp://invalid.example");
    let err =
        KubeClient::from_config(config, ClientOptions::default()).expect_err("invalid scheme");
    assert_eq!(err.kind(), ClientErrorKind::InvalidUrl);

    let mut tls_config = test_config("https://127.0.0.1:6443");
    tls_config.certificate_authority_data = Some(kctl_kubeconfig::SecretBytes::new(
        b"-----BEGIN CERTIFICATE-----\nnot-base64!!!\n-----END CERTIFICATE-----\n".to_vec(),
    ));
    let err =
        KubeClient::from_config(tls_config, ClientOptions::default()).expect_err("invalid CA");
    assert_eq!(err.kind(), ClientErrorKind::InvalidConfig);
    assert!(!err.to_string().contains("not-base64"));

    let mut secret_config = test_config("https://127.0.0.1:6443");
    secret_config.token = Some(SecretString::new("private-bearer-token"));
    secret_config.tls_server_name = Some("cluster.local".to_owned());
    let client = KubeClient::from_config(
        secret_config,
        ClientOptions {
            connect_timeout: Duration::from_millis(100),
            ..ClientOptions::default()
        },
    )
    .expect("secure client config");
    let err: ClientError = client
        .raw_get("/version", "application/json", None)
        .await
        .expect_err("connection fails");
    assert!(!err.to_string().contains("private-bearer-token"));
}

#[tokio::test]
async fn paginated_list_orders_continue_before_limit_and_disabled_compression_omits_gzip() {
    let server = TestServer::start(|req| {
        if req.method == Method::GET
            && req
                .uri
                .starts_with("/apis/rbac.authorization.k8s.io/v1/clusterroles")
        {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRoleList\",\"metadata\":{},\"items\":[]}",
            );
        }
        if req.method == Method::DELETE && req.uri.starts_with("/api/v1/namespaces/demo/pods") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Success\",\"code\":200}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let mut config = test_config(&server.base_url);
    config.disable_compression = true;
    let client = KubeClient::from_config(config, ClientOptions::default()).expect("client");
    let clusterroles = Gvr::new("rbac.authorization.k8s.io", "v1", "clusterroles");
    client
        .list(
            &clusterroles,
            None,
            &ListOptions {
                continue_token: Some("tok".to_owned()),
                limit: Some(10),
                ..ListOptions::default()
            },
        )
        .await
        .expect("paginated list");
    let list_request = server
        .requests_matching("GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles")
        .into_iter()
        .next()
        .expect("list request");
    assert_eq!(
        list_request.uri,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles?continue=tok&limit=10"
    );
    assert_eq!(list_request.header("accept-encoding"), None);

    client
        .delete_collection(
            &Gvr::core("pods"),
            Some("demo"),
            &DeleteCollectionOptions {
                continue_token: Some("tok".to_owned()),
                limit: Some(10),
                ..DeleteCollectionOptions::default()
            },
        )
        .await
        .expect("delete collection");
    let delete_request = server
        .requests_matching("DELETE", "/api/v1/namespaces/demo/pods")
        .into_iter()
        .next()
        .expect("delete collection request");
    assert_eq!(
        delete_request.uri,
        "/api/v1/namespaces/demo/pods?continue=tok&limit=10"
    );
    assert_eq!(delete_request.header("accept-encoding"), None);
}

#[tokio::test]
async fn list_include_object_emits_query_parameter() {
    let server = TestServer::start(|req| {
        if req.method == Method::GET && req.uri.starts_with("/api/v1/namespaces/demo/pods") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{},\"items\":[]}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    client
        .list(
            &Gvr::core("pods"),
            Some("demo"),
            &ListOptions {
                include_object: Some("Object".to_owned()),
                ..ListOptions::default()
            },
        )
        .await
        .expect("list with includeObject");
    let list_request = server
        .requests_matching("GET", "/api/v1/namespaces/demo/pods")
        .into_iter()
        .next()
        .expect("list request");
    assert_eq!(
        list_request.uri,
        "/api/v1/namespaces/demo/pods?includeObject=Object"
    );
}

#[tokio::test]
async fn list_zero_limit_omits_query_and_continue_clears_resource_version() {
    let server = TestServer::start(|req| {
        if req.method == Method::GET && req.uri.starts_with("/api/v1/namespaces/demo/pods") {
            if req.uri.contains("continue=page2") {
                return MockResponse::json(
                    200,
                    "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"11\"},\"items\":[{\"metadata\":{\"name\":\"p2\"}}]}",
                );
            }
            if req.uri.contains("resourceVersion=10") {
                return MockResponse::json(
                    200,
                    "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"10\",\"continue\":\"page2\"},\"items\":[{\"metadata\":{\"name\":\"p1\"}}]}",
                );
            }
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{},\"items\":[]}",
            );
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);

    client
        .list(
            &Gvr::core("pods"),
            Some("demo"),
            &ListOptions {
                limit: Some(0),
                chunk_size: Some(500),
                ..ListOptions::default()
            },
        )
        .await
        .expect("list with limit=0");
    client
        .list(
            &Gvr::core("pods"),
            Some("demo"),
            &ListOptions {
                chunk_size: Some(0),
                ..ListOptions::default()
            },
        )
        .await
        .expect("list with chunk_size=0");
    client
        .list(
            &Gvr::core("pods"),
            Some("demo"),
            &ListOptions {
                limit: Some(2),
                continue_token: Some("stale".to_owned()),
                watch: true,
                ..ListOptions::default()
            },
        )
        .await
        .expect("watch list omits limit/continue");

    let items = client
        .list_all_pages(
            &Gvr::core("pods"),
            Some("demo"),
            &ListOptions {
                limit: Some(1),
                resource_version: Some("10".to_owned()),
                resource_version_match: Some("NotOlderThan".to_owned()),
                ..ListOptions::default()
            },
        )
        .await
        .expect("paginated list clears resourceVersion on continue");
    assert_eq!(items.len(), 2);

    let uris: Vec<String> = server
        .requests_matching("GET", "/api/v1/namespaces/demo/pods")
        .into_iter()
        .map(|req| req.uri)
        .collect();
    assert_eq!(
        uris,
        vec![
            "/api/v1/namespaces/demo/pods",
            "/api/v1/namespaces/demo/pods",
            "/api/v1/namespaces/demo/pods?watch=true",
            "/api/v1/namespaces/demo/pods?limit=1&resourceVersion=10&resourceVersionMatch=NotOlderThan",
            "/api/v1/namespaces/demo/pods?continue=page2&limit=1",
        ]
    );
}

#[tokio::test]
async fn list_all_pages_with_meta_tracks_consistent_and_diverging_resource_versions() {
    let server = TestServer::start(|req| {
        if req.method != Method::GET {
            return MockResponse::json(405, status_body(405, "MethodNotAllowed", "unexpected"));
        }
        match req.uri.as_str() {
            "/api/v1/namespaces/single/pods" => MockResponse::json(
                200,
                r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"42"},"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a"}}]}"#,
            ),
            "/api/v1/namespaces/same/pods?limit=1" | "/api/v1/namespaces/diff/pods?limit=1" => {
                MockResponse::json(
                    200,
                    r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"42","continue":"tok1"},"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a"}}]}"#,
                )
            }
            "/api/v1/namespaces/same/pods?continue=tok1&limit=1" => MockResponse::json(
                200,
                r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"42"},"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b"}}]}"#,
            ),
            "/api/v1/namespaces/diff/pods?continue=tok1&limit=1" => MockResponse::json(
                200,
                r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"43"},"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b"}}]}"#,
            ),
            "/api/v1/namespaces/empty/pods" => MockResponse::json(
                200,
                r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":""},"items":[]}"#,
            ),
            _ => MockResponse::json(404, status_body(404, "NotFound", &req.uri)),
        }
    })
    .await;
    let client = test_client(&server.base_url);

    let single = client
        .list_all_pages_with_meta(&Gvr::core("pods"), Some("single"), &ListOptions::default())
        .await
        .expect("single-page list");
    assert_eq!(single.items.len(), 1);
    assert_eq!(single.resource_version.as_deref(), Some("42"));

    let paged_same = client
        .list_all_pages_with_meta(
            &Gvr::core("pods"),
            Some("same"),
            &ListOptions {
                limit: Some(1),
                ..ListOptions::default()
            },
        )
        .await
        .expect("paginated list with consistent rv");
    assert_eq!(paged_same.items.len(), 2);
    assert_eq!(paged_same.resource_version.as_deref(), Some("42"));

    let paged_diff = client
        .list_all_pages_with_meta(
            &Gvr::core("pods"),
            Some("diff"),
            &ListOptions {
                limit: Some(1),
                ..ListOptions::default()
            },
        )
        .await
        .expect("paginated list with diverging rv");
    assert_eq!(paged_diff.items.len(), 2);
    assert_eq!(paged_diff.resource_version, None);

    let empty = client
        .list_all_pages_with_meta(&Gvr::core("pods"), Some("empty"), &ListOptions::default())
        .await
        .expect("empty rv list");
    assert!(empty.items.is_empty());
    assert_eq!(empty.resource_version, None);
}

#[tokio::test]
async fn warning_headers_are_parsed_deduped_and_counted() {
    let server = TestServer::start(|req| {
        if req.method == Method::GET && req.uri.starts_with("/api/v1/namespaces/demo/pods/pod-1") {
            return MockResponse::json(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"pod-1\",\"namespace\":\"demo\"}}",
            )
            .header("warning", "299 - \"deprecated API\"")
            .header("warning", "299 kube-apiserver \"second warning\"")
            .header("warning", "299 - \"deprecated API\"")
            .header("warning", "299 - \"alpha\", 299 - \"beta\"")
            .header("warning", "not a warning")
            .header("warning", "199 - \"informational\"");
        }
        MockResponse::json(404, status_body(404, "NotFound", "unmatched mock route"))
    })
    .await;
    let client = test_client(&server.base_url);
    assert_eq!(client.warning_count(), 0);
    client
        .get(
            &Gvr::core("pods"),
            Some("demo"),
            "pod-1",
            &GetOptions::default(),
        )
        .await
        .expect("get with warnings");
    assert_eq!(client.warning_count(), 4);
    client
        .get(
            &Gvr::core("pods"),
            Some("demo"),
            "pod-1",
            &GetOptions::default(),
        )
        .await
        .expect("second get with duplicate warnings");
    assert_eq!(client.warning_count(), 4);
}

#[tokio::test]
async fn fetch_url_bytes_and_blocking_variant_fetch_http_documents() {
    let server = TestServer::start(|req| {
        if req.uri == "/manifest.yaml" {
            return MockResponse::raw(200, Bytes::from_static(b"kind: ConfigMap\n"));
        }
        MockResponse::json(404, status_body(404, "NotFound", "missing document"))
    })
    .await;
    let url = format!("{}/manifest.yaml", server.base_url);
    let body = kctl_client::fetch_url_bytes(&url)
        .await
        .expect("fetch manifest");
    assert_eq!(body.as_ref(), b"kind: ConfigMap\n");

    let blocking_url = url.clone();
    let blocking =
        tokio::task::spawn_blocking(move || kctl_client::fetch_url_bytes_blocking(&blocking_url))
            .await
            .expect("blocking join")
            .expect("blocking fetch");
    assert_eq!(blocking.as_ref(), b"kind: ConfigMap\n");

    let missing = kctl_client::fetch_url_bytes(&format!("{}/missing", server.base_url))
        .await
        .expect_err("missing document must fail");
    assert_eq!(missing.status_code(), Some(404));
}

#[tokio::test]
async fn static_credentials_take_precedence_over_exec_provider() {
    let server = TestServer::start(|_req| MockResponse::json(200, "{}")).await;
    let failing_exec = ExecConfig {
        api_version: "client.authentication.k8s.io/v1beta1".to_owned(),
        command: "/bin/false".to_owned(),
        interactive_mode: Some("Never".to_owned()),
        ..Default::default()
    };

    let token_client = KubeClient::from_config(
        ResolvedClientConfig {
            server: server.base_url.clone(),
            namespace: "default".to_owned(),
            token: Some(SecretString::new("static-token")),
            exec: Some(failing_exec.clone()),
            ..Default::default()
        },
        ClientOptions::default(),
    )
    .expect("token config must skip exec plugin");
    token_client
        .get(
            &Gvr::core("pods"),
            Some("default"),
            "pod-1",
            &GetOptions::default(),
        )
        .await
        .expect("token get");
    let token_request = server.requests().pop().expect("token request");
    assert_eq!(
        token_request.header("authorization"),
        Some("Bearer static-token")
    );

    let basic_client = KubeClient::from_config(
        ResolvedClientConfig {
            server: server.base_url.clone(),
            namespace: "default".to_owned(),
            username: Some("admin".to_owned()),
            password: Some(SecretString::new("secret")),
            exec: Some(failing_exec),
            ..Default::default()
        },
        ClientOptions::default(),
    )
    .expect("basic auth config must skip exec plugin");
    basic_client
        .get(
            &Gvr::core("pods"),
            Some("default"),
            "pod-1",
            &GetOptions::default(),
        )
        .await
        .expect("basic get");
    let basic_request = server.requests().pop().expect("basic request");
    let expected = format!("Basic {}", encode_base64(b"admin:secret"));
    assert_eq!(
        basic_request.header("authorization"),
        Some(expected.as_str())
    );
}
