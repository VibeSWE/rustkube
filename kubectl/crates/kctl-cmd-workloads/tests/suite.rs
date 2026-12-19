//! End-to-end integration tests for `kctl-cmd-workloads` against a stateful mock API server.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::uninlined_format_args,
    clippy::large_stack_arrays,
    clippy::similar_names
)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Method, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use kctl_client::{ClientOptions, KubeClient, ResolvedClientConfig};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_workloads::*;
use kctl_discovery::RestMapper;
use kctl_dyndoc::{DynDoc, NodeId, ParseLimits, ScratchBuf, encode_json, parse_json};
use kctl_patch::{
    SmpSchemaLookup, apply_json_patch, apply_merge_patch, apply_strategic_merge_patch,
};
use kctl_yaml::{YamlLimits, parse_yaml};
use tokio::net::TcpListener;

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
}

struct MockResponse {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Bytes,
}

impl MockResponse {
    fn json(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: vec![("content-type", "application/json".to_owned())],
            body: body.into(),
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

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ObjKey {
    group: String,
    resource: String,
    namespace: Option<String>,
    name: String,
}

struct MockState {
    store: BTreeMap<ObjKey, String>,
    watch_events: BTreeMap<ObjKey, Vec<String>>,
    eviction_429_remaining: u32,
    openapi_docs: BTreeMap<String, String>,
}

impl MockState {
    fn new() -> Self {
        Self {
            store: BTreeMap::new(),
            watch_events: BTreeMap::new(),
            eviction_429_remaining: 0,
            openapi_docs: BTreeMap::new(),
        }
    }
}

#[derive(Clone)]
struct MockServer {
    inner: Arc<Mutex<MockState>>,
}

impl MockServer {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockState::new())),
        }
    }

    fn seed(&self, group: &str, resource: &str, namespace: Option<&str>, json: &str) {
        let doc = parse_json(json.as_bytes(), ParseLimits::default()).expect("seed json");
        let name = jstr(&doc, &["metadata", "name"])
            .expect("seed metadata.name")
            .to_owned();
        let key = ObjKey {
            group: group.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name,
        };
        self.inner
            .lock()
            .expect("state lock")
            .store
            .insert(key, json.to_owned());
    }

    fn stored(&self, group: &str, resource: &str, namespace: Option<&str>, name: &str) -> String {
        let key = ObjKey {
            group: group.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
        };
        self.inner
            .lock()
            .expect("state lock")
            .store
            .get(&key)
            .cloned()
            .unwrap_or_else(|| panic!("missing object {key:?}"))
    }

    fn stored_doc(
        &self,
        group: &str,
        resource: &str,
        namespace: Option<&str>,
        name: &str,
    ) -> DynDoc {
        let text = self.stored(group, resource, namespace, name);
        parse_json(text.as_bytes(), ParseLimits::default()).expect("stored json")
    }

    fn seed_watch_event(
        &self,
        group: &str,
        resource: &str,
        namespace: Option<&str>,
        event_type: &str,
        object_json: &str,
    ) {
        let key = ObjKey {
            group: group.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: String::new(),
        };
        let line = format!("{{\"type\":\"{event_type}\",\"object\":{object_json}}}");
        self.inner
            .lock()
            .expect("state lock")
            .watch_events
            .entry(key)
            .or_default()
            .push(line);
    }

    fn contains(&self, group: &str, resource: &str, namespace: Option<&str>, name: &str) -> bool {
        let key = ObjKey {
            group: group.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
        };
        self.inner
            .lock()
            .expect("state lock")
            .store
            .contains_key(&key)
    }

    fn set_eviction_429(&self, count: u32) {
        self.inner
            .lock()
            .expect("state lock")
            .eviction_429_remaining = count;
    }

    fn serve_openapi(&self, path: &str, json: &str) {
        self.inner
            .lock()
            .expect("state lock")
            .openapi_docs
            .insert(path.to_owned(), json.to_owned());
    }
}

struct TestServer {
    base_url: String,
    requests: Arc<Mutex<Vec<TestRequest>>>,
}

impl TestServer {
    async fn start_real(mock: MockServer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let mock = mock.clone();
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: http::Request<Incoming>| {
                        let mock = mock.clone();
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
                            let response = handle_request(&mock, &test_request).into_response();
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
}

#[derive(Clone, Debug)]
struct Route {
    group: String,
    _version: String,
    resource: String,
    namespace: Option<String>,
    name: Option<String>,
    subresource: Option<String>,
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                out.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_route(raw_path: &str) -> Option<Route> {
    let decoded = percent_decode(raw_path);
    let parts: Vec<&str> = decoded
        .trim_matches('/')
        .split('/')
        .filter(|value| !value.is_empty())
        .collect();
    let (group, version, rest): (String, String, &[&str]) = match parts.first().copied()? {
        "api" => {
            if parts.len() < 3 {
                return None;
            }
            (String::new(), parts[1].to_owned(), &parts[2..])
        }
        "apis" => {
            if parts.len() < 4 {
                return None;
            }
            (parts[1].to_owned(), parts[2].to_owned(), &parts[3..])
        }
        _ => return None,
    };
    if rest.is_empty() {
        return None;
    }
    let (namespace, resource, tail): (Option<String>, String, &[&str]) =
        if rest.len() >= 3 && rest[0] == "namespaces" {
            (Some(rest[1].to_owned()), rest[2].to_owned(), &rest[3..])
        } else {
            (None, rest[0].to_owned(), &rest[1..])
        };
    Some(Route {
        group,
        _version: version,
        resource,
        namespace,
        name: tail.first().map(|value| (*value).to_owned()),
        subresource: tail.get(1).map(|value| (*value).to_owned()),
    })
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(key), percent_decode(value));
    }
    out
}

fn jnode(doc: &DynDoc, path: &[&str]) -> Option<NodeId> {
    let mut current = doc.root();
    for key in path {
        current = doc.get_field(current, key)?;
    }
    Some(current)
}

fn jstr<'a>(doc: &'a DynDoc, path: &[&str]) -> Option<&'a str> {
    jnode(doc, path).and_then(|id| doc.as_str(id))
}

fn jint(doc: &DynDoc, path: &[&str]) -> Option<i64> {
    jnode(doc, path).and_then(|id| doc.as_i64(id))
}

fn jbool(doc: &DynDoc, path: &[&str]) -> Option<bool> {
    jnode(doc, path).and_then(|id| doc.as_bool(id))
}

fn jvalue_string(doc: &DynDoc, path: &[&str]) -> Option<String> {
    let id = jnode(doc, path)?;
    match doc.node(id) {
        Some(kctl_dyndoc::DynNode::Str(span)) => Some(doc.str_span(*span).to_owned()),
        Some(kctl_dyndoc::DynNode::Bool(flag)) => Some(flag.to_string()),
        Some(kctl_dyndoc::DynNode::Int(value)) => Some(value.to_string()),
        _ => None,
    }
}

fn doc_json(doc: &DynDoc) -> String {
    let mut buffer = ScratchBuf::new();
    encode_json(doc, &mut buffer).expect("encode json");
    buffer.as_str().to_owned()
}

fn merge_json_text(base: &str, patch: &str) -> String {
    let base_doc = parse_json(base.as_bytes(), ParseLimits::default()).expect("base json");
    let patch_doc = parse_json(patch.as_bytes(), ParseLimits::default()).expect("patch json");
    let merged = apply_merge_patch(&base_doc, &patch_doc).expect("merge patch");
    doc_json(&merged)
}

fn selector_matches(doc: &DynDoc, selector: &str) -> bool {
    for term in selector.split(',') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        let Some((key, value)) = term.split_once('=') else {
            continue;
        };
        let path: Vec<&str> = key.split('.').collect();
        let Some(actual) = jvalue_string(doc, &path) else {
            return false;
        };
        if actual != value {
            return false;
        }
    }
    true
}

fn label_matches(doc: &DynDoc, selector: &str) -> bool {
    for term in selector.split(',') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        let Some((key, value)) = term.split_once('=') else {
            continue;
        };
        let actual = jstr(doc, &["metadata", "labels", key]);
        if actual != Some(value) {
            return false;
        }
    }
    true
}

fn status_error(status: u16, reason: &str, message: &str) -> MockResponse {
    MockResponse::json(
        status,
        format!(
            "{{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"{message}\",\"reason\":\"{reason}\",\"code\":{status}}}"
        ),
    )
}

fn handle_request(mock: &MockServer, req: &TestRequest) -> MockResponse {
    let (raw_path, query) = req.uri.split_once('?').unwrap_or((&req.uri, ""));
    if req.method == Method::GET {
        let openapi = mock
            .inner
            .lock()
            .expect("state lock")
            .openapi_docs
            .get(raw_path)
            .cloned();
        if let Some(body) = openapi {
            return MockResponse::json(200, body);
        }
    }
    let Some(route) = parse_route(raw_path) else {
        return status_error(404, "NotFound", "unknown route");
    };
    let params = parse_query(query);
    match req.method.as_str() {
        "GET" => handle_get(mock, &route, &params),
        "POST" => handle_post(mock, req, &route),
        "PATCH" => handle_patch(mock, req, &route, &params),
        "PUT" => handle_put(mock, req, &route),
        "DELETE" => handle_delete(mock, &route),
        _ => status_error(405, "MethodNotAllowed", "method not allowed"),
    }
}

fn handle_get(mock: &MockServer, route: &Route, params: &BTreeMap<String, String>) -> MockResponse {
    let state = mock.inner.lock().expect("state lock");
    if route.subresource.as_deref() == Some("status") {
        // status GET returns the same stored object.
    }
    if route.resource == "version" {
        return MockResponse::json(200, "{\"gitVersion\":\"v1.30.0\"}");
    }
    if let Some(name) = route.name.as_deref() {
        let key = ObjKey {
            group: route.group.clone(),
            resource: route.resource.clone(),
            namespace: route.namespace.clone(),
            name: name.to_owned(),
        };
        return match state.store.get(&key) {
            Some(doc) => MockResponse::json(200, doc.clone()),
            None => status_error(404, "NotFound", "object not found"),
        };
    }
    if params.get("watch").map(String::as_str) == Some("true") {
        let key = ObjKey {
            group: route.group.clone(),
            resource: route.resource.clone(),
            namespace: route.namespace.clone(),
            name: String::new(),
        };
        let lines = state.watch_events.get(&key).cloned().unwrap_or_default();
        let body = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        return MockResponse::json(200, body);
    }
    let mut items = Vec::new();
    for (key, doc_text) in &state.store {
        if key.group != route.group || key.resource != route.resource {
            continue;
        }
        if let Some(ns) = route.namespace.as_deref() {
            if key.namespace.as_deref() != Some(ns) {
                continue;
            }
        }
        let doc = parse_json(doc_text.as_bytes(), ParseLimits::default()).expect("stored json");
        if let Some(field_selector) = params.get("fieldSelector") {
            if !selector_matches(&doc, field_selector) {
                continue;
            }
        }
        if let Some(label_selector) = params.get("labelSelector") {
            if !label_matches(&doc, label_selector) {
                continue;
            }
        }
        items.push(doc_text.clone());
    }
    let body = format!(
        "{{\"apiVersion\":\"v1\",\"kind\":\"List\",\"metadata\":{{\"resourceVersion\":\"42\"}},\"items\":[{}]}}",
        items.join(",")
    );
    MockResponse::json(200, body)
}

fn handle_post(mock: &MockServer, req: &TestRequest, route: &Route) -> MockResponse {
    let body_doc = match parse_json(&req.body, ParseLimits::default()) {
        Ok(doc) => doc,
        Err(error) => return status_error(400, "BadRequest", &error.to_string()),
    };
    let kind = jstr(&body_doc, &["kind"]).unwrap_or("").to_owned();
    let mut state = mock.inner.lock().expect("state lock");
    if kind == "Eviction" {
        if state.eviction_429_remaining > 0 {
            state.eviction_429_remaining -= 1;
            return status_error(429, "TooManyRequests", "pdb blocks eviction")
                .header("retry-after", "0");
        }
        let namespace = jstr(&body_doc, &["metadata", "namespace"])
            .map(str::to_owned)
            .or_else(|| route.namespace.clone());
        let name = jstr(&body_doc, &["metadata", "name"])
            .map(str::to_owned)
            .or_else(|| route.name.clone())
            .unwrap_or_default();
        if let Some(ns) = namespace {
            state.store.remove(&ObjKey {
                group: String::new(),
                resource: "pods".to_owned(),
                namespace: Some(ns),
                name,
            });
        }
        return MockResponse::json(
            200,
            "{\"apiVersion\":\"policy/v1\",\"kind\":\"Status\",\"status\":\"Success\"}",
        );
    }
    if route.group == "authorization.k8s.io" && route.resource == "selfsubjectaccessreviews" {
        let verb = jstr(&body_doc, &["spec", "resourceAttributes", "verb"]).unwrap_or("");
        let allowed = verb != "delete";
        return MockResponse::json(
            201,
            format!(
                "{{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectAccessReview\",\"status\":{{\"allowed\":{allowed}}}}}"
            ),
        );
    }
    if route.group == "authorization.k8s.io" && route.resource == "subjectaccessreviews" {
        let verb = jstr(&body_doc, &["spec", "resourceAttributes", "verb"]).unwrap_or("");
        let user = jstr(&body_doc, &["spec", "user"]).unwrap_or("");
        let allowed = verb != "delete" && user != "denied";
        return MockResponse::json(
            201,
            format!(
                "{{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SubjectAccessReview\",\"status\":{{\"allowed\":{allowed}}}}}"
            ),
        );
    }
    if route.group == "authorization.k8s.io" && route.resource == "selfsubjectrulesreviews" {
        return MockResponse::json(
            201,
            "{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectRulesReview\",\"status\":{\"incomplete\":false,\"resourceRules\":[{\"apiGroups\":[\"\"],\"resources\":[\"pods\"],\"resourceNames\":[],\"verbs\":[\"get\",\"list\"]}],\"nonResourceRules\":[]}}",
        );
    }
    if route.group == "authentication.k8s.io" && route.resource == "selfsubjectreviews" {
        return MockResponse::json(
            201,
            "{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"SelfSubjectReview\",\"status\":{\"userInfo\":{\"username\":\"tester\",\"uid\":\"u-1\",\"groups\":[\"developers\",\"system:authenticated\"]}}}",
        );
    }
    let name = match jstr(&body_doc, &["metadata", "name"]) {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => return status_error(422, "Invalid", "metadata.name is required"),
    };
    let namespace = route
        .namespace
        .clone()
        .or_else(|| jstr(&body_doc, &["metadata", "namespace"]).map(str::to_owned));
    let mut patch = format!("{{\"metadata\":{{\"uid\":\"uid-{name}\",\"resourceVersion\":\"1\"");
    if let Some(ns) = namespace.as_deref() {
        let ns_part = format!(",\"namespace\":\"{ns}\"");
        patch.push_str(&ns_part);
    }
    if jnode(&body_doc, &["spec"]).is_some() {
        patch.push_str(",\"generation\":1");
    }
    patch.push_str("}}");
    let body_text = req.body.clone();
    let body_text = String::from_utf8_lossy(&body_text).into_owned();
    let stored = merge_json_text(&body_text, &patch);
    state.store.insert(
        ObjKey {
            group: route.group.clone(),
            resource: route.resource.clone(),
            namespace,
            name,
        },
        stored.clone(),
    );
    MockResponse::json(201, stored)
}

fn handle_patch(
    mock: &MockServer,
    req: &TestRequest,
    route: &Route,
    params: &BTreeMap<String, String>,
) -> MockResponse {
    let Some(name) = route.name.as_deref() else {
        return status_error(400, "BadRequest", "patch requires an object name");
    };
    let mut state = mock.inner.lock().expect("state lock");
    let key = ObjKey {
        group: route.group.clone(),
        resource: route.resource.clone(),
        namespace: route.namespace.clone(),
        name: name.to_owned(),
    };
    let Some(existing) = state.store.get(&key).cloned() else {
        return status_error(404, "NotFound", "object not found");
    };
    let live = parse_json(existing.as_bytes(), ParseLimits::default()).expect("stored json");
    let Ok(patch_doc) = parse_json(&req.body, ParseLimits::default()) else {
        return status_error(400, "BadRequest", "invalid patch body");
    };
    let content_type = req.header("content-type").unwrap_or("");
    let merged = if content_type.contains("json-patch") {
        match apply_json_patch(&live, &patch_doc) {
            Ok(doc) => doc,
            Err(error) => return status_error(422, "Invalid", &error.to_string()),
        }
    } else if content_type.contains("strategic-merge-patch") {
        match apply_strategic_merge_patch(&live, &patch_doc, &SmpSchemaLookup::new()) {
            Ok(doc) => doc,
            Err(error) => return status_error(422, "Invalid", &error.to_string()),
        }
    } else {
        match apply_merge_patch(&live, &patch_doc) {
            Ok(doc) => doc,
            Err(error) => return status_error(422, "Invalid", &error.to_string()),
        }
    };
    let text = doc_json(&merged);
    if params.get("dryRun").map(String::as_str) != Some("All") {
        state.store.insert(key, text.clone());
    }
    MockResponse::json(200, text)
}

fn handle_put(mock: &MockServer, req: &TestRequest, route: &Route) -> MockResponse {
    let Some(name) = route.name.as_deref() else {
        return status_error(400, "BadRequest", "put requires a name");
    };
    let Ok(doc) = parse_json(&req.body, ParseLimits::default()) else {
        return status_error(400, "BadRequest", "invalid body");
    };
    let text = doc_json(&doc);
    let mut state = mock.inner.lock().expect("state lock");
    state.store.insert(
        ObjKey {
            group: route.group.clone(),
            resource: route.resource.clone(),
            namespace: route.namespace.clone(),
            name: name.to_owned(),
        },
        text.clone(),
    );
    MockResponse::json(200, text)
}

fn handle_delete(mock: &MockServer, route: &Route) -> MockResponse {
    let Some(name) = route.name.as_deref() else {
        return status_error(400, "BadRequest", "delete requires a name");
    };
    let mut state = mock.inner.lock().expect("state lock");
    state.store.remove(&ObjKey {
        group: route.group.clone(),
        resource: route.resource.clone(),
        namespace: route.namespace.clone(),
        name: name.to_owned(),
    });
    MockResponse::json(
        200,
        "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Success\"}",
    )
}

fn test_context(server: &TestServer) -> CommandContext {
    let config = ResolvedClientConfig {
        server: server.base_url.clone(),
        namespace: "default".to_owned(),
        ..ResolvedClientConfig::default()
    };
    let client = KubeClient::from_config(config, ClientOptions::default()).expect("client");
    CommandContext::from_client_and_mapper(Some(client), RestMapper::builtin_offline(), "default")
}

async fn harness() -> (TestServer, MockServer, CommandContext) {
    let mock = MockServer::new();
    let server = TestServer::start_real(mock.clone()).await;
    let ctx = test_context(&server);
    (server, mock, ctx)
}

fn temp_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("kctl-workloads-test-{tag}-{nanos}"))
}

#[tokio::test]
async fn describe_pod_deployment_service_secret_node_and_events() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{
          "apiVersion":"v1","kind":"Pod",
          "metadata":{"name":"web","namespace":"default","uid":"pod-uid","labels":{"app":"web"},"annotations":{"tier":"frontend"}},
          "spec":{
            "priority":100,"nodeName":"node1",
            "initContainers":[{"name":"init","image":"busybox:1.36"}],
            "containers":[{
              "name":"web","image":"nginx:1.25",
              "ports":[{"containerPort":80,"protocol":"TCP"}],
              "resources":{"limits":{"cpu":"500m","memory":"128Mi"},"requests":{"cpu":"100m","memory":"64Mi"}},
              "livenessProbe":{"httpGet":{"path":"/healthz","port":80},"initialDelaySeconds":5},
              "readinessProbe":{"tcpSocket":{"port":80}},
              "env":[{"name":"MODE","value":"prod"}],
              "volumeMounts":[{"name":"data","mountPath":"/data","readOnly":true}]
            }],
            "volumes":[{"name":"data","emptyDir":{}}],
            "tolerations":[{"key":"dedicated","operator":"Equal","value":"gpu","effect":"NoSchedule"}]
          },
          "status":{
            "phase":"Running","podIP":"10.0.0.5","qosClass":"Burstable","startTime":"2026-12-17T08:00:00Z",
            "containerStatuses":[{"name":"web","ready":true,"restartCount":2,"state":{"running":{"startedAt":"2026-12-17T08:00:01Z"}}}],
            "conditions":[{"type":"Ready","status":"True","reason":"ContainersReady"}]
          }
        }"#,
    );
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"web.1","namespace":"default"},"involvedObject":{"kind":"Pod","name":"web","uid":"pod-uid"},"type":"Normal","reason":"Scheduled","message":"Successfully assigned default/web to node1","lastTimestamp":"2026-12-17T09:00:00Z","source":{"component":"default-scheduler"}}"#,
    );
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"Deployment",
          "metadata":{"name":"api","namespace":"default","uid":"dep-uid","labels":{"app":"api"}},
          "spec":{
            "replicas":2,
            "selector":{"matchLabels":{"app":"api"}},
            "strategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":"25%","maxSurge":"25%"}},
            "template":{"metadata":{"labels":{"app":"api"}},"spec":{"containers":[{"name":"api","image":"api:1"}]}}
          },
          "status":{"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2,"conditions":[{"type":"Available","status":"True","reason":"MinimumReplicasAvailable"}]}
        }"#,
    );
    mock.seed(
        "",
        "services",
        Some("default"),
        r#"{
          "apiVersion":"v1","kind":"Service",
          "metadata":{"name":"api","namespace":"default","labels":{"app":"api"}},
          "spec":{"type":"ClusterIP","clusterIP":"10.0.0.10","selector":{"app":"api"},"ports":[{"port":80,"targetPort":8080,"nodePort":30080,"protocol":"TCP"}]}
        }"#,
    );
    mock.seed(
        "",
        "endpoints",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"api","namespace":"default"},"subsets":[{"addresses":[{"ip":"10.1.1.1"}],"ports":[{"port":8080,"protocol":"TCP"}]}]}"#,
    );
    mock.seed(
        "",
        "secrets",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"creds","namespace":"default"},"type":"Opaque","data":{"password":"c3VwZXJzZWNyZXQ="}}"#,
    );
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"node1.1","namespace":"default"},"involvedObject":{"kind":"Node","name":"node1","uid":"node-uid"},"type":"Normal","reason":"NodeReady","message":"Node node1 is ready","lastTimestamp":"2026-12-17T09:00:00Z","source":{"component":"kubelet"}}"#,
    );
    mock.seed(
        "",
        "nodes",
        None,
        r#"{
          "apiVersion":"v1","kind":"Node",
          "metadata":{"name":"node1","uid":"node-uid","labels":{"node-role.kubernetes.io/control-plane":""},"annotations":{"note":"primary"}},
          "spec":{"unschedulable":false,"taints":[{"key":"dedicated","value":"gpu","effect":"NoSchedule"}]},
          "status":{
            "conditions":[{"type":"Ready","status":"True","reason":"KubeletReady","lastHeartbeatTime":"2026-12-17T09:00:00Z","lastTransitionTime":"2026-12-17T08:00:00Z","message":"ready"}],
            "addresses":[{"type":"InternalIP","address":"192.168.1.10"}],
            "capacity":{"cpu":"8","memory":"32Gi","pods":"110"},
            "allocatable":{"cpu":"7500m","memory":"30Gi","pods":"100"},
            "nodeInfo":{"kubeletVersion":"v1.30.0","osImage":"Linux","kernelVersion":"6.8","operatingSystem":"linux","architecture":"amd64","containerRuntimeVersion":"containerd://1.7"}
          }
        }"#,
    );
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["pod/web".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe pod");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Name:",
        "web",
        "Priority:",
        "Node:",
        "Status:",
        "Running",
        "Init Containers:",
        "Containers:",
        "Image:",
        "nginx:1.25",
        "Ports:",
        "80/TCP",
        "Limits:",
        "Requests:",
        "Liveness:",
        "Readiness:",
        "Environment:",
        "MODE:",
        "prod",
        "Mounts:",
        "/data from data (ro)",
        "Volumes:",
        "EmptyDir",
        "QoS Class:",
        "Tolerations:",
        "Conditions:",
        "Events:",
        "Scheduled",
        "Successfully assigned",
    ] {
        assert!(
            text.contains(needle),
            "pod describe missing `{needle}` in:\n{text}"
        );
    }

    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["deployment/api".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe deployment");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Replicas:",
        "2 desired | 2 updated | 2 total | 2 available | 0 unavailable",
        "StrategyType:",
        "RollingUpdate",
        "Pod Template:",
        "Containers:",
        "api:1",
        "Conditions:",
        "Available",
    ] {
        assert!(
            text.contains(needle),
            "deployment describe missing `{needle}` in:\n{text}"
        );
    }

    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["service/api".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe service");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Type:",
        "ClusterIP",
        "IP:",
        "10.0.0.10",
        "Port:",
        "80/TCP",
        "TargetPort:",
        "8080/TCP",
        "NodePort:",
        "30080/TCP",
        "Endpoints:",
        "10.1.1.1:8080/TCP",
    ] {
        assert!(
            text.contains(needle),
            "service describe missing `{needle}` in:\n{text}"
        );
    }

    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["secret/creds".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe secret");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Type:"));
    assert!(text.contains("Opaque"));
    assert!(text.contains("password:"));
    assert!(text.contains("11 bytes"));
    assert!(
        !text.contains("supersecret"),
        "secret plaintext leaked:\n{text}"
    );
    assert!(
        !text.contains("c3VwZXJzZWNyZXQ="),
        "secret base64 leaked:\n{text}"
    );

    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["node/node1".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe node");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Name:",
        "node1",
        "Roles:",
        "control-plane",
        "Taints:",
        "NoSchedule",
        "Conditions:",
        "Ready",
        "Addresses:",
        "192.168.1.10",
        "Capacity:",
        "32Gi",
        "Allocatable:",
        "30Gi",
        "System Info:",
        "v1.30.0",
        "Non-terminated Pods:",
        "CPU Requests",
        "Events:",
        "node-uid",
    ] {
        if needle == "node-uid" {
            // Field selector must carry the node UID for event lookup.
            let requests = _server.requests();
            assert!(requests.iter().any(|req| {
                let decoded = percent_decode(&req.uri);
                decoded.contains("events") && decoded.contains("involvedObject.uid=node-uid")
            }));
        } else {
            assert!(
                text.contains(needle),
                "node describe missing `{needle}` in:\n{text}"
            );
        }
    }
}

#[tokio::test]
async fn describe_resource_list_without_item_kind_uses_resource_printer() {
    let (_server, mock, ctx) = harness().await;
    // Kubernetes `*List` items omit `kind` and `apiVersion`; only the list envelope
    // carries `kind`. Describe must still dispatch to the kind-specific printer.
    mock.seed(
        "",
        "services",
        Some("default"),
        r#"{
          "metadata":{"name":"billing","namespace":"default","labels":{"app":"billing"}},
          "spec":{"type":"ClusterIP","clusterIP":"10.0.0.20","selector":{"app":"billing"},"ports":[{"port":8080,"targetPort":8080,"protocol":"TCP"}],"sessionAffinity":"None"}
        }"#,
    );
    mock.seed(
        "",
        "endpoints",
        Some("default"),
        r#"{"metadata":{"name":"billing","namespace":"default"},"subsets":[{"addresses":[{"ip":"10.2.2.2"}],"ports":[{"port":8080,"protocol":"TCP"}]}]}"#,
    );
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["services".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe services");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Name:",
        "billing",
        "IP:",
        "10.0.0.20",
        "Port:",
        "8080/TCP",
        "Endpoints:",
        "10.2.2.2:8080/TCP",
        "Session Affinity:",
        "None",
        "Events:  <none>",
    ] {
        assert!(
            text.contains(needle),
            "describe services missing `{needle}` in:\n{text}"
        );
    }
}

#[tokio::test]
async fn explain_deployment_spec_template() {
    let (_server, _mock, ctx) = harness().await;
    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment.spec.template".to_owned(),
            api_version: None,
            recursive: false,
            max_depth: None,
            output: None,
        },
        &mut out,
    )
    .await
    .expect("explain");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("KIND:     Deployment"), "{text}");
    assert!(text.contains("VERSION:  apps/v1"), "{text}");
    assert!(text.contains("FIELD:    spec.template"), "{text}");
    assert!(text.contains("DESCRIPTION:"), "{text}");
    assert!(text.contains("FIELDS:"), "{text}");
}

#[tokio::test]
async fn explain_respects_max_depth() {
    let (_server, _mock, ctx) = harness().await;
    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment".to_owned(),
            api_version: None,
            recursive: true,
            max_depth: Some(1),
            output: None,
        },
        &mut out,
    )
    .await
    .expect("explain depth 1");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("metadata\t<Object>"), "{text}");
    assert!(text.contains("spec\t<Object>"), "{text}");
    assert!(!text.contains("annotations\t"), "{text}");
    assert!(!text.contains("replicas\t"), "{text}");

    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment".to_owned(),
            api_version: None,
            recursive: true,
            max_depth: Some(2),
            output: None,
        },
        &mut out,
    )
    .await
    .expect("explain depth 2");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("annotations\t<Object>"), "{text}");
    assert!(text.contains("replicas\t<integer>"), "{text}");
    assert!(!text.contains("containers\t<[]Object>"), "{text}");

    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment".to_owned(),
            api_version: None,
            recursive: true,
            max_depth: Some(0),
            output: None,
        },
        &mut out,
    )
    .await
    .expect("explain unlimited");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("containers\t<[]Object>"), "{text}");
}

const POD_OPENAPI_DOC: &str = r##"{
  "openapi": "3.0.0",
  "info": {"title": "Kubernetes", "version": "v1"},
  "components": {
    "schemas": {
      "io.k8s.api.core.v1.Pod": {
        "type": "object",
        "description": "Pod is a collection of containers that can run on a host.",
        "x-kubernetes-group-version-kind": [
          {"group": "", "version": "v1", "kind": "Pod"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "metadata": {"type": "object"},
          "status": {
            "$ref": "#/components/schemas/io.k8s.api.core.v1.PodStatus",
            "description": "Most recently observed status of the pod."
          }
        }
      },
      "io.k8s.api.core.v1.PodStatus": {
        "type": "object",
        "properties": {
          "message": {
            "type": "string",
            "description": "A human-readable message indicating details about why the pod is in this state."
          },
          "phase": {
            "type": "string",
            "description": "The phase of a Pod is a simple, high-level summary."
          }
        }
      }
    }
  }
}"##;

#[tokio::test(flavor = "current_thread")]
async fn explain_fetches_live_openapi_v3_and_falls_back_on_404() {
    let (server, mock, ctx) = harness().await;
    mock.serve_openapi("/openapi/v3/api/v1", POD_OPENAPI_DOC);

    let mut out = Vec::new();
    let started = std::time::Instant::now();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "pod.status.message".to_owned(),
            api_version: None,
            recursive: false,
            max_depth: None,
            output: None,
        },
        &mut out,
    )
    .await
    .expect("live explain");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "live explain should complete without the 2s current_thread deadlock timeout, took {:?}",
        started.elapsed()
    );
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("KIND:     Pod"), "{text}");
    assert!(text.contains("VERSION:  v1"), "{text}");
    assert!(text.contains("FIELD:    status.message"), "{text}");
    assert!(
        text.contains("A human-readable message indicating details"),
        "{text}"
    );
    let requests = server.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.method == Method::GET && request.uri == "/openapi/v3/api/v1"),
        "expected live OpenAPI v3 fetch, got {requests:?}"
    );

    // Server has no /openapi/v3/apis/apps/v1 route, so it returns 404 and explain
    // falls back to the built-in offline schema registry.
    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment.spec.template".to_owned(),
            api_version: None,
            recursive: false,
            max_depth: None,
            output: None,
        },
        &mut out,
    )
    .await
    .expect("fallback explain");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("KIND:     Deployment"), "{text}");
    assert!(text.contains("FIELD:    spec.template"), "{text}");
    assert!(
        server
            .requests()
            .iter()
            .any(|request| request.method == Method::GET
                && request.uri == "/openapi/v3/apis/apps/v1"),
        "expected attempted live fetch before fallback"
    );
}

async fn seed_rollout_deployment(mock: &MockServer) {
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"Deployment",
          "metadata":{"name":"roll","namespace":"default","uid":"roll-uid","generation":2},
          "spec":{"replicas":2,"selector":{"matchLabels":{"app":"roll"}},"template":{"metadata":{"labels":{"app":"roll"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}},
          "status":{"observedGeneration":2,"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}
        }"#,
    );
    mock.seed(
        "apps",
        "replicasets",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"ReplicaSet",
          "metadata":{"name":"roll-v1","namespace":"default","labels":{"app":"roll"},"annotations":{"deployment.kubernetes.io/revision":"1","kubernetes.io/change-cause":"initial"},"ownerReferences":[{"kind":"Deployment","name":"roll","uid":"roll-uid"}]},
          "spec":{"replicas":0,"template":{"metadata":{"labels":{"app":"roll"}},"spec":{"containers":[{"name":"web","image":"nginx:1.24"}]}}}
        }"#,
    );
    mock.seed(
        "apps",
        "replicasets",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"ReplicaSet",
          "metadata":{"name":"roll-v2","namespace":"default","labels":{"app":"roll"},"annotations":{"deployment.kubernetes.io/revision":"2","kubernetes.io/change-cause":"update image"},"ownerReferences":[{"kind":"Deployment","name":"roll","uid":"roll-uid"}]},
          "spec":{"replicas":2,"template":{"metadata":{"labels":{"app":"roll"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}}
        }"#,
    );
}

#[tokio::test]
async fn rollout_status_restart_pause_resume_history_and_undo() {
    let (_server, mock, ctx) = harness().await;
    seed_rollout_deployment(&mock).await;

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Status,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            timeout: Some(Duration::from_secs(2)),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout status");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("successfully rolled out"), "{text}");

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Restart,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout restart");
    assert!(String::from_utf8(out).unwrap().contains("restarted"));
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "roll");
    let restarted = jstr(
        &dep,
        &[
            "spec",
            "template",
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/restartedAt",
        ],
    );
    assert!(restarted.is_some(), "restart annotation missing");

    for (action, expected_paused) in [(RolloutAction::Pause, true), (RolloutAction::Resume, false)]
    {
        let mut out = Vec::new();
        run_rollout(
            &ctx,
            &RolloutArgs {
                action,
                resource: "deployment".to_owned(),
                name: "roll".to_owned(),
                ..RolloutArgs::default()
            },
            &mut out,
        )
        .await
        .expect("rollout pause/resume");
        let dep = mock.stored_doc("apps", "deployments", Some("default"), "roll");
        assert_eq!(jbool(&dep, &["spec", "paused"]), Some(expected_paused));
    }

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::History,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout history");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("REVISION  CHANGE-CAUSE\n"), "{text}");
    assert!(text.contains("\n1         initial\n"), "{text}");
    assert!(text.contains("\n2         update image\n"), "{text}");

    let mut missing = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            to_revision: Some(99),
            ..RolloutArgs::default()
        },
        &mut missing,
    )
    .await
    .expect_err("missing undo revision");
    assert!(
        error
            .to_string()
            .contains("unable to find specified revision 99"),
        "{error}"
    );

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            to_revision: Some(1),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout undo");
    assert!(String::from_utf8(out).unwrap().contains("rolled back"));
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "roll");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let array = dep.array(containers).unwrap();
    let first = array[0];
    assert_eq!(jstr_pod(&dep, first, "image"), Some("nginx:1.24"));
    assert_eq!(
        jstr(
            &dep,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        ),
        Some("initial")
    );
}

#[tokio::test]
async fn rollout_undo_and_restart_reject_paused_deployment() {
    let (_server, mock, ctx) = harness().await;
    seed_rollout_deployment(&mock).await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"Deployment",
          "metadata":{"name":"roll","namespace":"default","uid":"roll-uid","generation":2},
          "spec":{"replicas":2,"paused":true,"selector":{"matchLabels":{"app":"roll"}},"template":{"metadata":{"labels":{"app":"roll"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}},
          "status":{"observedGeneration":2,"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}
        }"#,
    );

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            to_revision: Some(1),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("rollout undo on paused deployment");
    assert!(
        error.to_string().contains(
            "you cannot rollback a paused deployment; resume it first with 'kubectl rollout resume' and try again"
        ),
        "{error}"
    );

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Restart,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("rollout restart on paused deployment");
    assert!(
        error
            .to_string()
            .contains("can't restart paused deployment (run rollout resume first)"),
        "{error}"
    );

    let dep = mock.stored_doc("apps", "deployments", Some("default"), "roll");
    assert_eq!(jbool(&dep, &["spec", "paused"]), Some(true));
    let restarted = jstr(
        &dep,
        &[
            "spec",
            "template",
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/restartedAt",
        ],
    );
    assert!(
        restarted.is_none(),
        "paused restart must not patch deployment"
    );
}

fn jstr_pod<'a>(doc: &'a DynDoc, node: NodeId, key: &str) -> Option<&'a str> {
    doc.get_field(node, key).and_then(|id| doc.as_str(id))
}

#[tokio::test]
async fn scale_and_autoscale() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"Deployment",
          "metadata":{"name":"scale-d","namespace":"default","resourceVersion":"42"},
          "spec":{"replicas":2,"selector":{"matchLabels":{"app":"scale"}},"template":{"metadata":{"labels":{"app":"scale"}},"spec":{"containers":[{"name":"web","image":"nginx"}]}}}
        }"#,
    );
    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            resource: "deployment".to_owned(),
            name: "scale-d".to_owned(),
            replicas: 4,
            current_replicas: Some(2),
            resource_version: Some("42".to_owned()),
            namespace: None,
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale");
    assert!(String::from_utf8(out).unwrap().contains("scaled"));
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "scale-d");
    assert_eq!(jint(&dep, &["spec", "replicas"]), Some(4));

    let mut out = Vec::new();
    run_autoscale(
        &ctx,
        &AutoscaleArgs {
            resource: "deployment".to_owned(),
            name: "scale-d".to_owned(),
            min: 2,
            max: 8,
            cpu_percent: Some(80),
            namespace: None,
            hpa_name: None,
            ..AutoscaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("autoscale");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("horizontalpodautoscaler/scale-d autoscaled"),
        "{text}"
    );
    let hpa = mock.stored_doc(
        "autoscaling",
        "horizontalpodautoscalers",
        Some("default"),
        "scale-d",
    );
    assert_eq!(jstr(&hpa, &["apiVersion"]), Some("autoscaling/v2"));
    assert_eq!(jstr(&hpa, &["kind"]), Some("HorizontalPodAutoscaler"));
    assert_eq!(jint(&hpa, &["spec", "minReplicas"]), Some(2));
    assert_eq!(jint(&hpa, &["spec", "maxReplicas"]), Some(8));
    assert_eq!(
        jstr(&hpa, &["spec", "scaleTargetRef", "kind"]),
        Some("Deployment")
    );
    assert_eq!(
        jstr(&hpa, &["spec", "scaleTargetRef", "name"]),
        Some("scale-d")
    );
    let metrics = jnode(&hpa, &["spec", "metrics"]).unwrap();
    let metric = hpa.array(metrics).unwrap()[0];
    let target = hpa.get_field(metric, "resource").unwrap();
    let inner = hpa.get_field(target, "target").unwrap();
    assert_eq!(
        hpa.get_field(inner, "averageUtilization")
            .and_then(|id| hpa.as_i64(id)),
        Some(80)
    );
}

#[tokio::test]
async fn scale_dry_run_output_and_filename() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"Deployment",
          "metadata":{"name":"test-scale-deploy","namespace":"default","resourceVersion":"42"},
          "spec":{"replicas":3,"selector":{"matchLabels":{"app":"scale"}},"template":{"metadata":{"labels":{"app":"scale"}},"spec":{"containers":[{"name":"web","image":"nginx"}]}}}
        }"#,
    );

    // `--dry-run=client -o yaml` computes the scaled object locally and never sends a PATCH.
    let before = server.requests().len();
    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            resource: "deployment".to_owned(),
            name: "test-scale-deploy".to_owned(),
            replicas: 2,
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("yaml".to_owned()),
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale client dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("replicas: 2"), "{text}");
    assert!(text.contains("name: test-scale-deploy"), "{text}");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method == Method::GET),
        "client dry run must not send PATCH: {:?}",
        &after[before..]
    );
    let live = mock.stored_doc("apps", "deployments", Some("default"), "test-scale-deploy");
    assert_eq!(jint(&live, &["spec", "replicas"]), Some(3));

    // `--dry-run=server -o yaml` sends PATCH with dryRun=All and leaves live state untouched.
    let before = server.requests().len();
    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            resource: "deployment".to_owned(),
            name: "test-scale-deploy".to_owned(),
            replicas: 4,
            dry_run: kctl_cmd_core::DryRunMode::Server,
            output: Some("yaml".to_owned()),
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale server dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("replicas: 4"), "{text}");
    let after = server.requests();
    let dry_run_patches: Vec<&TestRequest> = after[before..]
        .iter()
        .filter(|request| request.method == Method::PATCH)
        .collect();
    assert_eq!(dry_run_patches.len(), 1, "{dry_run_patches:?}");
    assert!(
        dry_run_patches[0].uri.contains("dryRun=All"),
        "expected dryRun=All, got {}",
        dry_run_patches[0].uri
    );
    let live = mock.stored_doc("apps", "deployments", Some("default"), "test-scale-deploy");
    assert_eq!(jint(&live, &["spec", "replicas"]), Some(3));

    // `-o yaml` on a live scale patches the object and prints the server response.
    let before = server.requests().len();
    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            resource: "deployment".to_owned(),
            name: "test-scale-deploy".to_owned(),
            replicas: 5,
            output: Some("yaml".to_owned()),
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale live output");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("replicas: 5"), "{text}");
    let after = server.requests();
    let patches: Vec<&TestRequest> = after[before..]
        .iter()
        .filter(|request| request.method == Method::PATCH)
        .collect();
    assert_eq!(patches.len(), 1, "{patches:?}");
    assert!(
        !patches[0].uri.contains("dryRun="),
        "live scale must not set dryRun: {}",
        patches[0].uri
    );
    let live = mock.stored_doc("apps", "deployments", Some("default"), "test-scale-deploy");
    assert_eq!(jint(&live, &["spec", "replicas"]), Some(5));

    // `-f <manifest> --replicas=2 -o yaml` targets the manifest's object.
    mock.seed(
        "apps",
        "replicasets",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"ReplicaSet",
          "metadata":{"name":"frontend","namespace":"default","resourceVersion":"7"},
          "spec":{"replicas":3,"selector":{"matchLabels":{"tier":"frontend"}},"template":{"metadata":{"labels":{"tier":"frontend"}},"spec":{"containers":[{"name":"php","image":"nginx"}]}}}
        }"#,
    );
    let manifest = write_manifest(
        "frontend-replicaset.yaml",
        "apiVersion: apps/v1\nkind: ReplicaSet\nmetadata:\n  name: frontend\n  namespace: default\nspec:\n  replicas: 3\n",
    );
    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            replicas: 2,
            output: Some("yaml".to_owned()),
            filename: Some(manifest.clone()),
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale from filename");
    if let Err(_error) = fs::remove_file(&manifest) {}
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("replicas: 2"), "{text}");
    let live = mock.stored_doc("apps", "replicasets", Some("default"), "frontend");
    assert_eq!(jint(&live, &["spec", "replicas"]), Some(2));
}

#[tokio::test]
async fn set_image_env_resources_expose_and_run() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"Deployment",
          "metadata":{"name":"gen-d","namespace":"default"},
          "spec":{
            "replicas":1,
            "selector":{"matchLabels":{"app":"gen"}},
            "template":{"metadata":{"labels":{"app":"gen"}},"spec":{"containers":[
              {"name":"web","image":"nginx:1.24","env":[{"name":"OLD","value":"1"}]},
              {"name":"sidecar","image":"busybox:1.36"}
            ]}}
          }
        }"#,
    );
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Image {
                updates: vec!["web=nginx:1.25".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "gen-d".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set image");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "gen-d");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let items = dep.array(containers).unwrap();
    assert_eq!(jstr_pod(&dep, items[0], "image"), Some("nginx:1.25"));
    assert_eq!(jstr_pod(&dep, items[1], "image"), Some("busybox:1.36"));

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: vec!["NEW=hello".to_owned(), "OLD-".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "gen-d".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "gen-d");
    let web = {
        let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
        let items = dep.array(containers).unwrap();
        items
            .iter()
            .copied()
            .find(|&node| jstr_pod(&dep, node, "name") == Some("web"))
            .unwrap()
    };
    let env = dep.get_field(web, "env").unwrap();
    let env_items = dep.array(env).unwrap();
    assert_eq!(env_items.len(), 1);
    assert_eq!(jstr_pod(&dep, env_items[0], "name"), Some("NEW"));
    assert_eq!(jstr_pod(&dep, env_items[0], "value"), Some("hello"));

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=500m,memory=256Mi".to_owned()],
                requests: vec!["cpu=100m".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "gen-d".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set resources");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "gen-d");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let items = dep.array(containers).unwrap();
    let web = items
        .iter()
        .copied()
        .find(|&node| jstr_pod(&dep, node, "name") == Some("web"))
        .unwrap();
    assert_eq!(
        jstr_pod(&dep, dep.get_field(web, "resources").unwrap(), "limits"),
        None
    );
    let resources = dep.get_field(web, "resources").unwrap();
    let limits = dep.get_field(resources, "limits").unwrap();
    let requests = dep.get_field(resources, "requests").unwrap();
    assert_eq!(
        dep.get_field(limits, "cpu").and_then(|id| dep.as_str(id)),
        Some("500m")
    );
    assert_eq!(
        dep.get_field(limits, "memory")
            .and_then(|id| dep.as_str(id)),
        Some("256Mi")
    );
    assert_eq!(
        dep.get_field(requests, "cpu").and_then(|id| dep.as_str(id)),
        Some("100m")
    );

    let mut out = Vec::new();
    run_expose(
        &ctx,
        &ExposeArgs {
            resource: "deployment".to_owned(),
            name: "gen-d".to_owned(),
            namespace: None,
            port: 80,
            target_port: Some("8080".to_owned()),
            port_name: Some("http".to_owned()),
            protocol: None,
            service_type: Some("NodePort".to_owned()),
            service_name: Some("gen-svc".to_owned()),
            save_config: false,
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("expose");
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("service/gen-svc exposed")
    );
    let svc = mock.stored_doc("", "services", Some("default"), "gen-svc");
    assert_eq!(jstr(&svc, &["spec", "selector", "app"]), Some("gen"));
    assert_eq!(jstr(&svc, &["spec", "type"]), Some("NodePort"));
    assert_eq!(jint(&svc, &["spec", "ports"]), None);
    let ports = jnode(&svc, &["spec", "ports"]).unwrap();
    let port = svc.array(ports).unwrap()[0];
    assert_eq!(
        svc.get_field(port, "port").and_then(|id| svc.as_i64(id)),
        Some(80)
    );
    assert_eq!(
        svc.get_field(port, "targetPort")
            .and_then(|id| svc.as_i64(id)),
        Some(8080)
    );

    let mut out = Vec::new();
    run_run(
        &ctx,
        &RunArgs {
            name: "demo".to_owned(),
            image: "busybox:1.36".to_owned(),
            port: Some(8080),
            env: vec!["GREETING=hi".to_owned()],
            labels: vec!["app=demo".to_owned()],
            restart: Some("Never".to_owned()),
            dry_run: kctl_cmd_core::DryRunMode::None,
            namespace: None,
            command_args: vec!["echo".to_owned(), "hi".to_owned()],
            save_config: false,
            ..RunArgs::default()
        },
        &mut out,
    )
    .await
    .expect("run");
    assert!(String::from_utf8(out).unwrap().contains("pod/demo created"));
    let pod = mock.stored_doc("", "pods", Some("default"), "demo");
    assert_eq!(jstr(&pod, &["spec", "restartPolicy"]), Some("Never"));
    assert_eq!(jstr(&pod, &["metadata", "labels", "app"]), Some("demo"));
    let containers = jnode(&pod, &["spec", "containers"]).unwrap();
    let container = pod.array(containers).unwrap()[0];
    assert_eq!(jstr_pod(&pod, container, "image"), Some("busybox:1.36"));
    let args = pod.get_field(container, "args").unwrap();
    let arg_items = pod.array(args).unwrap();
    assert_eq!(arg_items.len(), 2);
    assert_eq!(pod.as_str(arg_items[0]), Some("echo"));
}

#[tokio::test]
async fn top_nodes_pods_and_events() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "metrics.k8s.io",
        "nodes",
        None,
        r#"{"apiVersion":"metrics.k8s.io/v1beta1","kind":"NodeMetrics","metadata":{"name":"node1"},"usage":{"cpu":"250m","memory":"128Mi"}}"#,
    );
    mock.seed(
        "metrics.k8s.io",
        "pods",
        Some("default"),
        r#"{"apiVersion":"metrics.k8s.io/v1beta1","kind":"PodMetrics","metadata":{"name":"web","namespace":"default"},"containers":[{"name":"app","usage":{"cpu":"100m","memory":"64Mi"}},{"name":"side","usage":{"cpu":"50m","memory":"32Mi"}}]}"#,
    );
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"ev-a","namespace":"default"},"involvedObject":{"kind":"Pod","name":"web"},"type":"Normal","reason":"Scheduled","message":"scheduled web","lastTimestamp":"2026-12-17T09:00:00Z"}"#,
    );
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"ev-b","namespace":"default"},"involvedObject":{"kind":"Pod","name":"broken"},"type":"Warning","reason":"Failed","message":"failed broken","lastTimestamp":"2026-12-17T09:05:00Z"}"#,
    );

    let mut out = Vec::new();
    run_top(
        &ctx,
        &TopArgs {
            target: TopTarget::Nodes,
            ..TopArgs::default()
        },
        &mut out,
    )
    .await
    .expect("top nodes");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("NAME"), "{text}");
    assert!(text.contains("CPU(cores)"), "{text}");
    assert!(text.contains("MEMORY(bytes)"), "{text}");
    assert!(text.contains("node1"), "{text}");
    assert!(text.contains("250m"), "{text}");
    assert!(text.contains("128Mi"), "{text}");

    let mut out = Vec::new();
    run_top(
        &ctx,
        &TopArgs {
            target: TopTarget::Pods,
            namespace: None,
            all_namespaces: false,
            containers: false,
            sort_by: Some("cpu".to_owned()),
            ..TopArgs::default()
        },
        &mut out,
    )
    .await
    .expect("top pods");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("NAMESPACE"), "{text}");
    assert!(text.contains("web"), "{text}");
    assert!(text.contains("150m"), "{text}");
    assert!(text.contains("96Mi"), "{text}");

    let mut out = Vec::new();
    run_top(
        &ctx,
        &TopArgs {
            target: TopTarget::Pods,
            containers: true,
            ..TopArgs::default()
        },
        &mut out,
    )
    .await
    .expect("top pods containers");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("CONTAINER"), "{text}");
    assert!(text.contains("app"), "{text}");
    assert!(text.contains("side"), "{text}");
    assert!(text.contains("100m"), "{text}");
    assert!(text.contains("50m"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            for_object: Some("pod/web".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events for pod");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("scheduled web"), "{text}");
    assert!(!text.contains("failed broken"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            types: vec!["Warning".to_owned()],
            sort_by: Some(".metadata.name".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events warning");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("failed broken"), "{text}");
    assert!(!text.contains("scheduled web"), "{text}");
}

#[tokio::test]
async fn auth_can_i_whoami_certificate_and_cluster_info() {
    let (server, mock, ctx) = harness().await;
    let mut out = Vec::new();
    run_auth_can_i(
        &ctx,
        &AuthCanIArgs {
            verb: "get".to_owned(),
            resource: "pods".to_owned(),
            ..AuthCanIArgs::default()
        },
        &mut out,
    )
    .await
    .expect("can-i get");
    assert_eq!(String::from_utf8(out).unwrap(), "yes\n");

    let mut out = Vec::new();
    let error = run_auth_can_i(
        &ctx,
        &AuthCanIArgs {
            verb: "delete".to_owned(),
            resource: "pods/web".to_owned(),
            ..AuthCanIArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("can-i delete denied");
    assert_eq!(String::from_utf8(out).unwrap(), "no\n");
    assert_eq!(error.exit_code(), 1);

    let mut out = Vec::new();
    run_auth_can_i(
        &ctx,
        &AuthCanIArgs {
            verb: "get".to_owned(),
            resource: "pods".to_owned(),
            as_user: Some("alice".to_owned()),
            ..AuthCanIArgs::default()
        },
        &mut out,
    )
    .await
    .expect("can-i as");
    assert_eq!(String::from_utf8(out).unwrap(), "yes\n");

    let mut out = Vec::new();
    run_auth_can_i(
        &ctx,
        &AuthCanIArgs {
            verb: "get".to_owned(),
            resource: "pods".to_owned(),
            list: true,
            ..AuthCanIArgs::default()
        },
        &mut out,
    )
    .await
    .expect("can-i list");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Resources"), "{text}");
    assert!(text.contains("pods"), "{text}");
    assert!(text.contains("get,list"), "{text}");

    let mut out = Vec::new();
    run_auth_whoami(&ctx, &AuthWhoamiArgs::default(), &mut out)
        .await
        .expect("whoami");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Username: tester"), "{text}");
    assert!(text.contains("UID: u-1"), "{text}");
    assert!(
        text.contains("Groups: developers,system:authenticated"),
        "{text}"
    );

    let mut out = Vec::new();
    run_auth_whoami(
        &ctx,
        &AuthWhoamiArgs {
            output: Some("json".to_owned()),
            ..AuthWhoamiArgs::default()
        },
        &mut out,
    )
    .await
    .expect("whoami json");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("\"kind\": \"SelfSubjectReview\""), "{text}");
    assert!(text.contains("\"username\": \"tester\""), "{text}");
    assert!(text.ends_with('\n'), "{text}");

    let mut out = Vec::new();
    run_auth_whoami(
        &ctx,
        &AuthWhoamiArgs {
            output: Some("yaml".to_owned()),
            ..AuthWhoamiArgs::default()
        },
        &mut out,
    )
    .await
    .expect("whoami yaml");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("kind: SelfSubjectReview"), "{text}");
    assert!(text.contains("username: tester"), "{text}");
    assert!(text.ends_with('\n'), "{text}");

    let mut out = Vec::new();
    let error = run_auth_whoami(
        &ctx,
        &AuthWhoamiArgs {
            output: Some("wide".to_owned()),
            ..AuthWhoamiArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("unsupported whoami output format");
    assert!(
        error.to_string().contains("unsupported output format"),
        "{error}"
    );

    mock.seed(
        "certificates.k8s.io",
        "certificatesigningrequests",
        None,
        r#"{"apiVersion":"certificates.k8s.io/v1","kind":"CertificateSigningRequest","metadata":{"name":"csr-1"},"status":{"conditions":[]}}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_certificate(
        &ctx,
        &CertificateArgs {
            decision: Some(CertificateDecision::Approve),
            csr_name: "csr-1".to_owned(),
            reason: None,
            dry_run: kctl_cmd_core::DryRunMode::None,
            ..CertificateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("certificate approve");
    assert!(String::from_utf8(out).unwrap().contains("approved"));
    let requests = server.requests();
    let approval_requests: Vec<&TestRequest> = requests[before..]
        .iter()
        .filter(|request| {
            request.method == Method::PUT
                && request
                    .uri
                    .contains("/certificatesigningrequests/csr-1/approval")
        })
        .collect();
    assert_eq!(
        approval_requests.len(),
        1,
        "expected PUT on approval subresource, got {:?}",
        &requests[before..]
    );
    assert!(
        approval_requests[0]
            .uri
            .contains("fieldManager=kubectl-certificate"),
        "expected kubectl-certificate field manager, got {}",
        approval_requests[0].uri
    );
    let approval_body = String::from_utf8_lossy(&approval_requests[0].body).into_owned();
    assert!(
        approval_body.contains("\"type\":\"Approved\""),
        "{approval_body}"
    );
    assert!(
        approval_body.contains("\"status\":\"True\""),
        "{approval_body}"
    );
    assert!(
        approval_body.contains("\"kind\":\"CertificateSigningRequest\""),
        "approval PUT must carry the full CSR: {approval_body}"
    );
    let csr = mock.stored_doc(
        "certificates.k8s.io",
        "certificatesigningrequests",
        None,
        "csr-1",
    );
    let conditions = jnode(&csr, &["status", "conditions"]).unwrap();
    let first = csr.array(conditions).unwrap()[0];
    assert_eq!(jstr_pod(&csr, first, "type"), Some("Approved"));
    assert_eq!(jstr_pod(&csr, first, "reason"), Some("KubectlApprove"));
    assert_eq!(jstr_pod(&csr, first, "status"), Some("True"));

    mock.seed(
        "certificates.k8s.io",
        "certificatesigningrequests",
        None,
        r#"{"apiVersion":"certificates.k8s.io/v1","kind":"CertificateSigningRequest","metadata":{"name":"csr-dry"},"status":{"conditions":[]}}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_certificate(
        &ctx,
        &CertificateArgs {
            decision: Some(CertificateDecision::Approve),
            csr_name: "csr-dry".to_owned(),
            reason: None,
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..CertificateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("certificate client dry run");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("certificatesigningrequest/csr-dry approved (dry run)"),
        "{text}"
    );
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PUT),
        "client dry run must not PUT: {:?}",
        &requests[before..]
    );
    let csr = mock.stored_doc(
        "certificates.k8s.io",
        "certificatesigningrequests",
        None,
        "csr-dry",
    );
    let conditions = jnode(&csr, &["status", "conditions"]).unwrap();
    assert_eq!(csr.array(conditions).unwrap().len(), 0);

    mock.seed(
        "",
        "services",
        Some("kube-system"),
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"kube-dns","namespace":"kube-system"},"spec":{"ports":[{"port":53}]}}"#,
    );
    mock.seed(
        "",
        "services",
        Some("kube-system"),
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"metrics-server","namespace":"kube-system"},"spec":{"ports":[{"port":443}]}}"#,
    );
    let mut out = Vec::new();
    run_cluster_info(&ctx, &mut out)
        .await
        .expect("cluster-info");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("Kubernetes control plane is running at http://"),
        "{text}"
    );
    assert!(
        text.contains("CoreDNS is running at kube-system/kube-dns"),
        "{text}"
    );
    assert!(
        text.contains("metrics-server is running at kube-system/metrics-server"),
        "{text}"
    );
}

#[tokio::test]
async fn cordon_uncordon_taint_and_drain() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node1","uid":"n1"},"spec":{"unschedulable":false}}"#,
    );
    let mut out = Vec::new();
    run_cordon(
        &ctx,
        &CordonArgs {
            node: "node1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::None,
            ..CordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("cordon");
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("node/node1 cordoned")
    );
    let node = mock.stored_doc("", "nodes", None, "node1");
    assert_eq!(jbool(&node, &["spec", "unschedulable"]), Some(true));

    let mut out = Vec::new();
    run_uncordon(
        &ctx,
        &UncordonArgs {
            node: "node1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::None,
            ..UncordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("uncordon");
    let node = mock.stored_doc("", "nodes", None, "node1");
    assert_eq!(jbool(&node, &["spec", "unschedulable"]), Some(false));

    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "node1".to_owned(),
            taints: vec!["dedicated=gpu:NoSchedule".to_owned()],
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint add");
    let node = mock.stored_doc("", "nodes", None, "node1");
    let taints = jnode(&node, &["spec", "taints"]).unwrap();
    assert_eq!(node.array(taints).unwrap().len(), 1);
    let first = node.array(taints).unwrap()[0];
    assert_eq!(jstr_pod(&node, first, "key"), Some("dedicated"));
    assert_eq!(jstr_pod(&node, first, "value"), Some("gpu"));

    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "node1".to_owned(),
            taints: vec!["dedicated=gpu:NoSchedule-".to_owned()],
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint remove");
    let node = mock.stored_doc("", "nodes", None, "node1");
    let taints = jnode(&node, &["spec", "taints"]).unwrap();
    assert_eq!(node.array(taints).unwrap().len(), 0);

    // DaemonSet guard: without --ignore-daemonsets drain fails.
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node2","uid":"n2"},"spec":{"unschedulable":false}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("kube-system"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"ds-pod","namespace":"kube-system","ownerReferences":[{"kind":"DaemonSet","name":"ds","uid":"ds-uid"}]},"spec":{"nodeName":"node2","containers":[{"name":"agent","image":"agent:1"}]},"status":{"phase":"Running"}}"#,
    );
    let mut out = Vec::new();
    let error = run_drain(
        &ctx,
        &DrainArgs {
            node: "node2".to_owned(),
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("daemonset guard");
    assert!(error.to_string().contains("DaemonSet"), "{error}");
    let mut out = Vec::new();
    run_drain(
        &ctx,
        &DrainArgs {
            node: "node2".to_owned(),
            ignore_daemonsets: true,
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect("drain ignore daemonsets");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("node/node2 cordoned"), "{text}");
    assert!(text.contains("Ignoring DaemonSet-managed"), "{text}");
    assert!(
        !server
            .requests()
            .iter()
            .any(|req| req.uri.contains("eviction"))
    );

    // Eviction API with one 429 PDB retry, then success and pod removal.
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node3","uid":"n3"},"spec":{"unschedulable":false}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app-pod","namespace":"default","ownerReferences":[{"kind":"ReplicaSet","name":"rs","uid":"rs-uid"}]},"spec":{"nodeName":"node3","containers":[{"name":"app","image":"app:1"}]},"status":{"phase":"Running"}}"#,
    );
    mock.set_eviction_429(1);
    let mut out = Vec::new();
    run_drain(
        &ctx,
        &DrainArgs {
            node: "node3".to_owned(),
            grace_period: Some(5),
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect("drain eviction");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("node/node3 cordoned"), "{text}");
    assert!(text.contains("pod/app-pod evicted"), "{text}");
    let eviction_requests: Vec<TestRequest> = server
        .requests()
        .into_iter()
        .filter(|req| {
            req.method == Method::POST
                && req.uri.contains("app-pod")
                && req.uri.contains("eviction")
        })
        .collect();
    assert_eq!(eviction_requests.len(), 2, "expected one retry after 429");
    let body_text = String::from_utf8_lossy(&eviction_requests[0].body).into_owned();
    assert!(body_text.contains("\"policy/v1\""), "{body_text}");
    assert!(body_text.contains("\"Eviction\""), "{body_text}");
    assert!(
        !mock
            .inner
            .lock()
            .expect("state lock")
            .store
            .contains_key(&ObjKey {
                group: String::new(),
                resource: "pods".to_owned(),
                namespace: Some("default".to_owned()),
                name: "app-pod".to_owned(),
            }),
        "evicted pod should be removed from the store"
    );
}

#[tokio::test]
async fn edit_changes_object_and_cancels_when_unchanged() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "configmaps",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"edit-cm","namespace":"default"},"data":{"key":"old"}}"#,
    );
    let script = temp_path("editor-change.sh");
    let script_text = "#!/bin/sh\nprintf 'apiVersion: v1\\nkind: ConfigMap\\nmetadata:\\n  name: edit-cm\\n  namespace: default\\ndata:\\n  key: new\\n' > \"$1\"\n";
    fs::write(&script, script_text).expect("write editor script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod");
    }
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "configmap".to_owned(),
            name: "edit-cm".to_owned(),
            namespace: None,
            editor: Some(vec![script.to_string_lossy().into_owned()]),
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit changed");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("edited"), "{text}");
    let cm = mock.stored_doc("", "configmaps", Some("default"), "edit-cm");
    assert_eq!(jstr(&cm, &["data", "key"]), Some("new"));
    if let Err(_error) = fs::remove_file(&script) {}

    let noop = temp_path("editor-noop.sh");
    fs::write(&noop, "#!/bin/sh\nexit 0\n").expect("write noop editor");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&noop).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&noop, perms).expect("chmod");
    }
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "configmap".to_owned(),
            name: "edit-cm".to_owned(),
            namespace: None,
            editor: Some(vec![noop.to_string_lossy().into_owned()]),
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit unchanged");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Edit cancelled, no changes made."), "{text}");
    let cm = mock.stored_doc("", "configmaps", Some("default"), "edit-cm");
    assert_eq!(jstr(&cm, &["data", "key"]), Some("new"));
    if let Err(_error) = fs::remove_file(&noop) {}
}

#[tokio::test]
async fn edit_subresource_status_hits_status_path() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"sub-edit","namespace":"default"},"spec":{"containers":[{"name":"app","image":"app:1"}]},"status":{"phase":"Running"}}"#,
    );
    let script = temp_path("editor-status.sh");
    let script_text = "#!/bin/sh\nprintf 'apiVersion: v1\\nkind: Pod\\nmetadata:\\n  name: sub-edit\\n  namespace: default\\nspec:\\n  containers:\\n  - name: app\\n    image: app:1\\nstatus:\\n  phase: Succeeded\\n' > \"$1\"\n";
    fs::write(&script, script_text).expect("write editor script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod");
    }
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "pod".to_owned(),
            name: "sub-edit".to_owned(),
            namespace: None,
            editor: Some(vec![script.to_string_lossy().into_owned()]),
            subresource: Some("status".to_owned()),
            save_config: false,
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit status subresource");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("pod/sub-edit edited"), "{text}");
    let requests = server.requests();
    assert!(
        requests.iter().any(|request| request.method == Method::GET
            && request.uri == "/api/v1/namespaces/default/pods/sub-edit/status"),
        "expected GET on status subresource, got {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| request.method == Method::PATCH
                && request
                    .uri
                    .starts_with("/api/v1/namespaces/default/pods/sub-edit/status")
                && request.uri.contains("fieldManager=kubectl-edit")),
        "expected PATCH on status subresource, got {requests:?}"
    );
    if let Err(_error) = fs::remove_file(&script) {}
}

fn write_manifest(tag: &str, text: &str) -> PathBuf {
    let path = temp_path(tag);
    fs::write(&path, text).expect("write manifest");
    path
}

fn write_tree_file(root: &Path, relative: &str, text: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create manifest dir");
    }
    fs::write(path, text).expect("write manifest file");
}

#[tokio::test]
async fn auth_reconcile_create_union_remove_rolebinding_and_dry_run() {
    let (server, mock, ctx) = harness().await;

    let create_file = write_manifest(
        "reconcile-create.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"fresh","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get","list"]}]}"#,
    );
    let mut out = Vec::new();
    run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(create_file.clone()),
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect("reconcile create");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("role.rbac.authorization.k8s.io/fresh reconciled"),
        "{text}"
    );
    let fresh = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "roles",
        Some("default"),
        "fresh",
    );
    let fresh_rules = jnode(&fresh, &["rules"]).expect("fresh rules");
    assert_eq!(fresh.array(fresh_rules).map(<[NodeId]>::len), Some(1));

    mock.seed(
        "rbac.authorization.k8s.io",
        "roles",
        Some("default"),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"existing","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]},{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]}"#,
    );
    let union_file = write_manifest(
        "reconcile-union.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"existing","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]},{"apiGroups":[""],"resources":["configmaps"],"verbs":["create"]}]}"#,
    );
    let mut out = Vec::new();
    run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(union_file.clone()),
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect("reconcile union");
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("role.rbac.authorization.k8s.io/existing reconciled")
    );
    let existing = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "roles",
        Some("default"),
        "existing",
    );
    let existing_rules = jnode(&existing, &["rules"]).expect("existing rules");
    assert_eq!(
        existing.array(existing_rules).map(<[NodeId]>::len),
        Some(3),
        "union should deduplicate identical rules"
    );
    let existing_json = doc_json(&existing);
    assert!(existing_json.contains("secrets"), "{existing_json}");
    assert!(existing_json.contains("configmaps"), "{existing_json}");

    mock.seed(
        "rbac.authorization.k8s.io",
        "roles",
        Some("default"),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"trim","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get"]},{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]}"#,
    );
    let trim_file = write_manifest(
        "reconcile-trim.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"trim","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["list"]}]}"#,
    );
    let mut out = Vec::new();
    run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(trim_file.clone()),
            remove_extra_permissions: true,
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect("reconcile trim");
    let trim = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "roles",
        Some("default"),
        "trim",
    );
    let trim_rules = jnode(&trim, &["rules"]).expect("trim rules");
    assert_eq!(trim.array(trim_rules).map(<[NodeId]>::len), Some(1));
    let trim_json = doc_json(&trim);
    assert!(trim_json.contains("configmaps"), "{trim_json}");
    assert!(!trim_json.contains("secrets"), "{trim_json}");

    mock.seed(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"rb","namespace":"default"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"alice"}]}"#,
    );
    let binding_file = write_manifest(
        "reconcile-binding.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"rb","namespace":"default"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"alice"},{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"bob"}]}"#,
    );
    let mut out = Vec::new();
    run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(binding_file),
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect("reconcile binding union");
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("rolebinding.rbac.authorization.k8s.io/rb reconciled")
    );
    let rb = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        "rb",
    );
    let subjects = jnode(&rb, &["subjects"]).expect("subjects");
    let subject_nodes = rb.array(subjects).expect("subject array");
    assert_eq!(subject_nodes.len(), 2);
    assert_eq!(jstr_pod(&rb, subject_nodes[0], "name"), Some("alice"));
    assert_eq!(jstr_pod(&rb, subject_nodes[1], "name"), Some("bob"));

    let conflict_file = write_manifest(
        "reconcile-conflict.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"rb","namespace":"default"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"admin"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"alice"}]}"#,
    );
    let mut out = Vec::new();
    let error = run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(conflict_file.clone()),
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("immutable roleRef");
    let message = error.to_string();
    assert!(message.contains("roleRef"), "{message}");
    assert!(message.contains("immutable"), "{message}");
    let rb = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        "rb",
    );
    assert_eq!(jstr(&rb, &["roleRef", "name"]), Some("reader"));

    let dry_file = write_manifest(
        "reconcile-dry.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"clientdry","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}]}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(dry_file.clone()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect("reconcile client dry run");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("role.rbac.authorization.k8s.io/clientdry reconciled (dry run)"),
        "{text}"
    );
    assert!(
        !mock.contains(
            "rbac.authorization.k8s.io",
            "roles",
            Some("default"),
            "clientdry"
        ),
        "client dry run must not create the object"
    );
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method == Method::GET),
        "client dry run must not issue writes"
    );

    let bad_file = write_manifest(
        "reconcile-bad.json",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"not-rbac","namespace":"default"},"data":{"k":"v"}}"#,
    );
    let mut out = Vec::new();
    let error = run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(bad_file.clone()),
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("non-RBAC kind");
    assert!(error.to_string().contains("only supports"), "{error}");

    for path in [
        create_file,
        union_file,
        trim_file,
        conflict_file,
        dry_file,
        bad_file,
    ] {
        if let Err(_error) = fs::remove_file(path) {}
    }
}

#[tokio::test]
async fn auth_reconcile_skips_non_rbac_kinds_in_mixed_manifest() {
    let (server, mock, ctx) = harness().await;
    let manifest = write_manifest(
        "reconcile-mixed.yaml",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ignored-pod\n  namespace: default\nspec:\n  containers:\n  - name: app\n    image: busybox\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: mixed-role\n  namespace: default\nrules:\n- apiGroups: [\"\"]\n  resources: [\"pods\"]\n  verbs: [\"get\"]\n",
    );
    let mut out = Vec::new();
    run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(manifest.clone()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("go-template={{.metadata.name}}:".to_owned()),
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect("mixed reconcile");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "mixed-role:");
    assert!(
        server
            .requests()
            .iter()
            .all(|request| !request.uri.contains("ignored-pod")),
        "non-RBAC Pod must be skipped: {:?}",
        server.requests()
    );
    assert!(
        !mock.contains(
            "rbac.authorization.k8s.io",
            "roles",
            Some("default"),
            "mixed-role"
        ),
        "client dry run must not create the Role"
    );
    if let Err(_error) = fs::remove_file(manifest) {}
}

#[tokio::test]
async fn events_watch_streams_bookmarks_and_filters_types_and_objects() {
    let (server, mock, ctx) = harness().await;
    mock.seed_watch_event(
        "",
        "events",
        Some("default"),
        "ADDED",
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"watch-normal","namespace":"default"},"involvedObject":{"kind":"Pod","name":"web"},"type":"Normal","reason":"StreamNormal","message":"streamed normal","lastTimestamp":"2026-12-17T09:00:00Z"}"#,
    );
    mock.seed_watch_event(
        "",
        "events",
        Some("default"),
        "MODIFIED",
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"watch-warning","namespace":"default"},"involvedObject":{"kind":"Pod","name":"web"},"type":"Warning","reason":"StreamWarning","message":"streamed warning","lastTimestamp":"2026-12-17T09:05:00Z"}"#,
    );
    mock.seed_watch_event(
        "",
        "events",
        Some("default"),
        "BOOKMARK",
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"resourceVersion":"43"}}"#,
    );

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            watch: true,
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events watch");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("StreamNormal"), "{text}");
    assert!(text.contains("streamed normal"), "{text}");
    assert!(text.contains("StreamWarning"), "{text}");
    assert!(text.contains("streamed warning"), "{text}");
    assert!(!text.contains("BOOKMARK"), "{text}");
    let requests = server.requests();
    let watch_request = requests
        .iter()
        .find(|request| request.uri.contains("watch=true"))
        .expect("watch request");
    assert!(
        watch_request.uri.contains("resourceVersion=42"),
        "{}",
        watch_request.uri
    );
    assert!(
        watch_request.uri.contains("allowWatchBookmarks=true"),
        "{}",
        watch_request.uri
    );

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            watch: true,
            types: vec!["Warning".to_owned()],
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events watch warning");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("streamed warning"), "{text}");
    assert!(!text.contains("streamed normal"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            watch: true,
            for_object: Some("pod/other".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events watch object filter");
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("streamed normal"), "{text}");
    assert!(!text.contains("streamed warning"), "{text}");
}

#[tokio::test]
async fn top_sum_and_no_headers() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "metrics.k8s.io",
        "nodes",
        None,
        r#"{"apiVersion":"metrics.k8s.io/v1beta1","kind":"NodeMetrics","metadata":{"name":"node-a"},"usage":{"cpu":"250m","memory":"128Mi"}}"#,
    );
    mock.seed(
        "metrics.k8s.io",
        "nodes",
        None,
        r#"{"apiVersion":"metrics.k8s.io/v1beta1","kind":"NodeMetrics","metadata":{"name":"node-b"},"usage":{"cpu":"1","memory":"512Mi"}}"#,
    );
    mock.seed(
        "metrics.k8s.io",
        "pods",
        Some("default"),
        r#"{"apiVersion":"metrics.k8s.io/v1beta1","kind":"PodMetrics","metadata":{"name":"web","namespace":"default"},"containers":[{"name":"app","usage":{"cpu":"100m","memory":"64Mi"}},{"name":"side","usage":{"cpu":"50m","memory":"32Mi"}}]}"#,
    );

    let mut out = Vec::new();
    run_top(
        &ctx,
        &TopArgs {
            target: TopTarget::Nodes,
            sum: true,
            ..TopArgs::default()
        },
        &mut out,
    )
    .await
    .expect("top nodes sum");
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(lines.len() >= 4, "{text}");
    assert_eq!(
        lines[lines.len() - 2]
            .split_whitespace()
            .collect::<Vec<_>>(),
        vec!["________", "________"]
    );
    assert_eq!(
        lines[lines.len() - 1]
            .split_whitespace()
            .collect::<Vec<_>>(),
        vec!["1250m", "640Mi"]
    );

    let mut out = Vec::new();
    run_top(
        &ctx,
        &TopArgs {
            target: TopTarget::Pods,
            no_headers: true,
            ..TopArgs::default()
        },
        &mut out,
    )
    .await
    .expect("top pods no headers");
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("NAMESPACE"), "{text}");
    assert!(!text.contains("CPU(cores)"), "{text}");
    assert!(text.contains("web"), "{text}");
    assert!(text.contains("150m"), "{text}");
    assert!(text.contains("96Mi"), "{text}");

    let mut out = Vec::new();
    run_top(
        &ctx,
        &TopArgs {
            target: TopTarget::Pods,
            sum: true,
            ..TopArgs::default()
        },
        &mut out,
    )
    .await
    .expect("top pods sum");
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(lines.len() >= 4, "{text}");
    assert_eq!(
        lines[lines.len() - 2]
            .split_whitespace()
            .collect::<Vec<_>>(),
        vec!["________", "________"]
    );
    assert_eq!(
        lines[lines.len() - 1]
            .split_whitespace()
            .collect::<Vec<_>>(),
        vec!["150m", "96Mi"]
    );
}

#[tokio::test]
async fn rollout_history_revision_renders_replicaset_and_missing_errors() {
    let (_server, mock, ctx) = harness().await;
    seed_rollout_deployment(&mock).await;

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::History,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            revision: Some(2),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout history revision");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("deployment.apps/roll with revision #2"),
        "{text}"
    );
    assert!(text.contains("Pod Template:"), "{text}");
    assert!(text.contains("Labels:"), "{text}");
    assert!(text.contains("Containers:"), "{text}");
    assert!(text.contains("nginx:1.25"), "{text}");

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::History,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            revision: Some(99),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("missing revision");
    let message = error.to_string();
    assert!(message.contains("revision 99"), "{message}");
    assert!(
        message.contains("unable to find") || message.contains("not found"),
        "{message}"
    );
}

#[tokio::test]
async fn rollout_history_revision_renders_controller_revision_pod_template() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "daemonsets",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"ds","namespace":"default","uid":"ds-uid"},"spec":{"selector":{"matchLabels":{"app":"ds"}},"template":{"metadata":{"labels":{"app":"ds"}},"spec":{"containers":[{"name":"agent","image":"agent:1.0"}]}}}}"#,
    );
    mock.seed(
        "apps",
        "controllerrevisions",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"ControllerRevision","metadata":{"name":"ds-rev2","namespace":"default","annotations":{"kubernetes.io/change-cause":"upgrade agent"},"ownerReferences":[{"kind":"DaemonSet","name":"ds","uid":"ds-uid"}]},"revision":2,"data":{"spec":{"template":{"metadata":{"labels":{"app":"ds"},"annotations":{"rev":"two"}},"spec":{"containers":[{"name":"agent","image":"agent:2.0","ports":[{"containerPort":8080}],"env":[{"name":"MODE","value":"prod"}],"volumeMounts":[{"name":"cfg","mountPath":"/etc/cfg"}]}]}}}}}"#,
    );
    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::History,
            resource: "daemonset".to_owned(),
            name: "ds".to_owned(),
            revision: Some(2),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("daemonset history revision");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("daemonset.apps/ds with revision #2"),
        "{text}"
    );
    assert!(text.contains("Pod Template:"), "{text}");
    assert!(text.contains("agent:2.0"), "{text}");
    assert!(text.contains("8080"), "{text}");
    assert!(text.contains("MODE"), "{text}");
    assert!(text.contains("/etc/cfg"), "{text}");
}

const ALLOF_POD_OPENAPI_DOC: &str = r##"{
  "openapi": "3.0.0",
  "info": {"title": "Kubernetes", "version": "v1"},
  "components": {
    "schemas": {
      "io.k8s.api.core.v1.Pod": {
        "type": "object",
        "description": "Pod is a collection of containers that can run on a host.",
        "x-kubernetes-group-version-kind": [
          {"group": "", "version": "v1", "kind": "Pod"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "metadata": {"type": "object"},
          "status": {
            "description": "Most recently observed status of the pod.",
            "default": {},
            "allOf": [{"$ref": "#/components/schemas/io.k8s.api.core.v1.PodStatus"}]
          }
        }
      },
      "io.k8s.api.core.v1.PodStatus": {
        "type": "object",
        "properties": {
          "message": {
            "type": "string",
            "description": "Live allOf message describing why the pod is in this state."
          }
        }
      }
    }
  }
}"##;

const CRONJOB_OPENAPI_DOC: &str = r##"{
  "openapi": "3.0.0",
  "info": {"title": "Kubernetes", "version": "v1"},
  "components": {
    "schemas": {
      "io.k8s.api.batch.v1.CronJob": {
        "type": "object",
        "description": "Live CronJob schema description.",
        "x-kubernetes-group-version-kind": [
          {"group": "batch", "version": "v1", "kind": "CronJob"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "metadata": {"type": "object"},
          "spec": {
            "description": "Specification of the desired behavior of a cron job.",
            "allOf": [{"$ref": "#/components/schemas/io.k8s.api.batch.v1.CronJobSpec"}]
          }
        }
      },
      "io.k8s.api.batch.v1.CronJobSpec": {
        "type": "object",
        "properties": {
          "schedule": {
            "type": "string",
            "description": "The schedule in Cron format."
          }
        }
      }
    }
  }
}"##;

#[tokio::test]
async fn explain_handles_live_allof_fields_and_batch_cronjob() {
    let (server, mock, ctx) = harness().await;
    mock.serve_openapi("/openapi/v3/api/v1", ALLOF_POD_OPENAPI_DOC);
    mock.serve_openapi("/openapi/v3/apis/batch/v1", CRONJOB_OPENAPI_DOC);

    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "po.status.message".to_owned(),
            api_version: None,
            recursive: false,
            max_depth: None,
            output: None,
        },
        &mut out,
    )
    .await
    .expect("allOf explain");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("KIND:     Pod"), "{text}");
    assert!(text.contains("VERSION:  v1"), "{text}");
    assert!(text.contains("FIELD:    status.message <string>"), "{text}");
    assert!(
        text.contains("Live allOf message describing why the pod is in this state."),
        "{text}"
    );

    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "cronjob".to_owned(),
            api_version: None,
            recursive: false,
            max_depth: None,
            output: None,
        },
        &mut out,
    )
    .await
    .expect("cronjob explain");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("KIND:     CronJob"), "{text}");
    assert!(text.contains("VERSION:  batch/v1"), "{text}");
    assert!(text.contains("Live CronJob schema description."), "{text}");
    assert!(text.contains("spec\t<Object>"), "{text}");

    let mut out = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "cronjob.spec.schedule".to_owned(),
            api_version: None,
            recursive: false,
            max_depth: None,
            output: None,
        },
        &mut out,
    )
    .await
    .expect("cronjob field explain");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("FIELD:    spec.schedule <string>"), "{text}");
    assert!(text.contains("The schedule in Cron format."), "{text}");

    let requests = server.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.method == Method::GET && request.uri == "/openapi/v3/api/v1"),
        "expected pod OpenAPI v3 fetch, got {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| request.method == Method::GET
                && request.uri == "/openapi/v3/apis/batch/v1"),
        "expected batch OpenAPI v3 fetch, got {requests:?}"
    );
}

#[tokio::test]
async fn explain_accepts_plaintext_formats_and_rejects_unknown() {
    let (_server, _mock, ctx) = harness().await;
    let mut plaintext = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment".to_owned(),
            api_version: None,
            recursive: true,
            max_depth: Some(1),
            output: Some("plaintext".to_owned()),
        },
        &mut plaintext,
    )
    .await
    .expect("plaintext explain");
    let plaintext_text = String::from_utf8(plaintext).expect("utf8");
    assert!(
        plaintext_text.contains("KIND:     Deployment"),
        "{plaintext_text}"
    );
    assert!(
        plaintext_text.contains("spec\t<Object>"),
        "{plaintext_text}"
    );

    let mut openapiv2 = Vec::new();
    run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment".to_owned(),
            api_version: None,
            recursive: true,
            max_depth: Some(1),
            output: Some("plaintext-openapiv2".to_owned()),
        },
        &mut openapiv2,
    )
    .await
    .expect("plaintext-openapiv2 explain");
    let openapiv2_text = String::from_utf8(openapiv2).expect("utf8");
    assert_eq!(plaintext_text, openapiv2_text);

    let mut out = Vec::new();
    let error = run_explain_async(
        &ctx,
        &ExplainArgs {
            resource: "deployment".to_owned(),
            api_version: None,
            recursive: false,
            max_depth: None,
            output: Some("yaml".to_owned()),
        },
        &mut out,
    )
    .await
    .expect_err("unknown output format");
    let message = error.to_string();
    assert!(message.contains("output format"), "{message}");
    assert!(out.is_empty(), "rejected format must not write output");
}

fn seed_rollout_daemonset(mock: &MockServer) {
    mock.seed(
        "apps",
        "daemonsets",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"DaemonSet",
          "metadata":{"name":"bind","namespace":"default","uid":"bind-uid"},
          "spec":{"selector":{"matchLabels":{"app":"bind"}},"template":{"metadata":{"labels":{"app":"bind"}},"spec":{"containers":[{"name":"agent","image":"agent:2"}]}}}
        }"#,
    );
    mock.seed(
        "apps",
        "controllerrevisions",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"ControllerRevision",
          "metadata":{"name":"bind-1","namespace":"default","annotations":{"kubernetes.io/change-cause":"initial"},"ownerReferences":[{"kind":"DaemonSet","name":"bind","uid":"bind-uid"}]},
          "revision":1,
          "data":{"spec":{"template":{"metadata":{"labels":{"app":"bind"}},"spec":{"containers":[{"name":"agent","image":"agent:1"}]}}}}
        }"#,
    );
    mock.seed(
        "apps",
        "controllerrevisions",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"ControllerRevision",
          "metadata":{"name":"bind-2","namespace":"default","annotations":{"kubernetes.io/change-cause":"upgrade"},"ownerReferences":[{"kind":"DaemonSet","name":"bind","uid":"bind-uid"}]},
          "revision":2,
          "data":{"spec":{"template":{"metadata":{"labels":{"app":"bind"}},"spec":{"containers":[{"name":"agent","image":"agent:2"}]}}}}
        }"#,
    );
}

#[tokio::test]
async fn rollout_history_and_undo_list_all_objects_and_support_dry_run() {
    let (server, mock, ctx) = harness().await;
    seed_rollout_daemonset(&mock);

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::History,
            resource: "daemonset".to_owned(),
            name: String::new(),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout history all daemonsets");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("daemonset.apps/bind"), "{text}");
    assert!(text.contains("REVISION"), "{text}");
    assert!(text.contains("CHANGE-CAUSE"), "{text}");
    assert!(text.contains("initial"), "{text}");
    assert!(text.contains("upgrade"), "{text}");

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::History,
            resource: "daemonset".to_owned(),
            name: String::new(),
            revision: Some(1),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout history revision all daemonsets");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("daemonset.apps/bind with revision #1"),
        "{text}"
    );
    assert!(text.contains("Pod Template:"), "{text}");
    assert!(text.contains("agent:1"), "{text}");

    let before = server.requests().len();
    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            resource: "daemonset".to_owned(),
            name: String::new(),
            to_revision: Some(1),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout undo client dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("agent:1"), "{text}");
    assert!(!text.contains("agent:2"), "{text}");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "client dry run must not PATCH"
    );
    let ds = mock.stored_doc("apps", "daemonsets", Some("default"), "bind");
    let containers = jnode(&ds, &["spec", "template", "spec", "containers"]).unwrap();
    let first = ds.array(containers).unwrap()[0];
    assert_eq!(jstr_pod(&ds, first, "image"), Some("agent:2"));

    let before = server.requests().len();
    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            resource: "daemonset".to_owned(),
            name: String::new(),
            to_revision: Some(1),
            dry_run: kctl_cmd_core::DryRunMode::Server,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout undo server dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("rolled back (server dry run)"), "{text}");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .any(|request| request.method == Method::PATCH && request.uri.contains("dryRun=All")),
        "server dry run must PATCH with dryRun=All"
    );
    let ds = mock.stored_doc("apps", "daemonsets", Some("default"), "bind");
    let containers = jnode(&ds, &["spec", "template", "spec", "containers"]).unwrap();
    let first = ds.array(containers).unwrap()[0];
    assert_eq!(jstr_pod(&ds, first, "image"), Some("agent:2"));

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            resource: "daemonset".to_owned(),
            name: String::new(),
            to_revision: Some(1),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout undo");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("rolled back"), "{text}");
    let ds = mock.stored_doc("apps", "daemonsets", Some("default"), "bind");
    let containers = jnode(&ds, &["spec", "template", "spec", "containers"]).unwrap();
    let first = ds.array(containers).unwrap()[0];
    assert_eq!(jstr_pod(&ds, first, "image"), Some("agent:1"));
}

#[tokio::test]
async fn rollout_undo_client_dry_run_prints_previous_revision_yaml() {
    let (server, mock, ctx) = harness().await;
    seed_rollout_deployment(&mock).await;
    let before = server.requests().len();
    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            resource: "deployment".to_owned(),
            name: "roll".to_owned(),
            to_revision: Some(1),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout undo client dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("kind: Deployment"), "{text}");
    assert!(text.contains("nginx:1.24"), "{text}");
    assert!(!text.contains("nginx:1.25"), "{text}");
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "client dry run must not PATCH"
    );
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "roll");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let first = dep.array(containers).unwrap()[0];
    assert_eq!(jstr_pod(&dep, first, "image"), Some("nginx:1.25"));
}

#[tokio::test]
async fn edit_run_and_expose_save_config_stamp_last_applied_annotation() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "configmaps",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"edit-save","namespace":"default"},"data":{"key":"old"},"status":{"phase":"Running"}}"#,
    );
    let script = temp_path("editor-save-config.sh");
    let script_text = "#!/bin/sh\nprintf 'apiVersion: v1\\nkind: ConfigMap\\nmetadata:\\n  name: edit-save\\n  namespace: default\\ndata:\\n  key: new\\nstatus:\\n  phase: Running\\n' > \"$1\"\n";
    fs::write(&script, script_text).expect("write editor script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod");
    }
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "configmap".to_owned(),
            name: "edit-save".to_owned(),
            namespace: None,
            editor: Some(vec![script.to_string_lossy().into_owned()]),
            save_config: true,
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit save-config");
    let cm = mock.stored_doc("", "configmaps", Some("default"), "edit-save");
    let annotation = jstr(
        &cm,
        &[
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/last-applied-configuration",
        ],
    )
    .expect("edit last-applied annotation")
    .to_owned();
    let parsed =
        parse_json(annotation.as_bytes(), ParseLimits::default()).expect("parse annotation");
    assert_eq!(jstr(&parsed, &["data", "key"]), Some("new"));
    assert!(jnode(&parsed, &["status"]).is_none(), "{annotation}");
    assert!(
        jstr(
            &parsed,
            &[
                "metadata",
                "annotations",
                "kubectl.kubernetes.io/last-applied-configuration"
            ]
        )
        .is_none(),
        "{annotation}"
    );
    if let Err(_error) = fs::remove_file(&script) {}

    let mut out = Vec::new();
    run_run(
        &ctx,
        &RunArgs {
            name: "save-pod".to_owned(),
            image: "busybox:1.36".to_owned(),
            save_config: true,
            ..RunArgs::default()
        },
        &mut out,
    )
    .await
    .expect("run save-config");
    let pod = mock.stored_doc("", "pods", Some("default"), "save-pod");
    let annotation = jstr(
        &pod,
        &[
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/last-applied-configuration",
        ],
    )
    .expect("run last-applied annotation")
    .to_owned();
    let parsed =
        parse_json(annotation.as_bytes(), ParseLimits::default()).expect("parse annotation");
    assert_eq!(jstr(&parsed, &["kind"]), Some("Pod"));
    assert_eq!(jstr(&parsed, &["metadata", "name"]), Some("save-pod"));
    assert!(
        jstr(
            &parsed,
            &[
                "metadata",
                "annotations",
                "kubectl.kubernetes.io/last-applied-configuration"
            ]
        )
        .is_none(),
        "{annotation}"
    );

    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"save-dep","namespace":"default"},"spec":{"selector":{"matchLabels":{"app":"save"}},"template":{"metadata":{"labels":{"app":"save"}},"spec":{"containers":[{"name":"web","image":"nginx"}]}}}}"#,
    );
    let mut out = Vec::new();
    run_expose(
        &ctx,
        &ExposeArgs {
            resource: "deployment".to_owned(),
            name: "save-dep".to_owned(),
            port: 80,
            service_name: Some("save-svc".to_owned()),
            save_config: true,
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("expose save-config");
    let svc = mock.stored_doc("", "services", Some("default"), "save-svc");
    let annotation = jstr(
        &svc,
        &[
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/last-applied-configuration",
        ],
    )
    .expect("expose last-applied annotation")
    .to_owned();
    let parsed =
        parse_json(annotation.as_bytes(), ParseLimits::default()).expect("parse annotation");
    assert_eq!(jstr(&parsed, &["kind"]), Some("Service"));
    assert_eq!(jstr(&parsed, &["metadata", "name"]), Some("save-svc"));
    assert!(
        jstr(
            &parsed,
            &[
                "metadata",
                "annotations",
                "kubectl.kubernetes.io/last-applied-configuration"
            ]
        )
        .is_none(),
        "{annotation}"
    );
}

#[tokio::test]
async fn set_subject_dry_run_client_and_server() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"rb","namespace":"default"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"alice"}]}"#,
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Subject {
                subjects: vec!["user=bob".to_owned()],
            }),
            resource: "rolebinding".to_owned(),
            name: "rb".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set subject client dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("subject updated (dry run)"), "{text}");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "client dry run must not PATCH"
    );
    let rb = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        "rb",
    );
    let subjects = jnode(&rb, &["subjects"]).unwrap();
    assert_eq!(
        jstr_pod(&rb, rb.array(subjects).unwrap()[0], "name"),
        Some("alice")
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Subject {
                subjects: vec!["user=bob".to_owned()],
            }),
            resource: "rolebinding".to_owned(),
            name: "rb".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Server,
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set subject server dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("subject updated (server dry run)"), "{text}");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .any(|request| request.method == Method::PATCH && request.uri.contains("dryRun=All")),
        "server dry run must PATCH with dryRun=All"
    );
    let rb = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        "rb",
    );
    let subjects = jnode(&rb, &["subjects"]).unwrap();
    assert_eq!(
        jstr_pod(&rb, rb.array(subjects).unwrap()[0], "name"),
        Some("alice")
    );

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Subject {
                subjects: vec!["user=bob".to_owned()],
            }),
            resource: "rolebinding".to_owned(),
            name: "rb".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set subject");
    let rb = mock.stored_doc(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        "rb",
    );
    let subjects = jnode(&rb, &["subjects"]).unwrap();
    let items = rb.array(subjects).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(jstr_pod(&rb, items[0], "name"), Some("alice"));
    assert_eq!(jstr_pod(&rb, items[1], "name"), Some("bob"));
}

#[tokio::test]
async fn autoscale_from_filename_stamps_last_applied_configuration() {
    let (_server, mock, ctx) = harness().await;
    let manifest = temp_path("frontend-controller.yaml");
    fs::write(
        &manifest,
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: frontend\n  namespace: default\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: frontend\n  template:\n    metadata:\n      labels:\n        app: frontend\n    spec:\n      containers:\n      - name: frontend\n        image: gcr.io/google-samples/hello-app:1.0\n",
    )
    .expect("write autoscale manifest");
    let mut out = Vec::new();
    run_autoscale(
        &ctx,
        &AutoscaleArgs {
            max: 2,
            filename: Some(manifest.clone()),
            save_config: true,
            ..AutoscaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("autoscale from filename");
    fs::remove_file(&manifest).expect("remove manifest");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("horizontalpodautoscaler/frontend autoscaled"),
        "{text}"
    );
    let hpa = mock.stored_doc(
        "autoscaling",
        "horizontalpodautoscalers",
        Some("default"),
        "frontend",
    );
    assert_eq!(jstr(&hpa, &["apiVersion"]), Some("autoscaling/v2"));
    assert_eq!(jstr(&hpa, &["kind"]), Some("HorizontalPodAutoscaler"));
    assert_eq!(jint(&hpa, &["spec", "minReplicas"]), Some(1));
    assert_eq!(jint(&hpa, &["spec", "maxReplicas"]), Some(2));
    assert_eq!(
        jstr(&hpa, &["spec", "scaleTargetRef", "name"]),
        Some("frontend")
    );
    let annotation = jstr(
        &hpa,
        &[
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/last-applied-configuration",
        ],
    )
    .expect("last-applied-configuration annotation");
    let applied = parse_json(annotation.as_bytes(), ParseLimits::default())
        .expect("parse last-applied-configuration");
    assert_eq!(jstr(&applied, &["kind"]), Some("HorizontalPodAutoscaler"));
    assert_eq!(jstr(&applied, &["metadata", "name"]), Some("frontend"));
    assert_eq!(jint(&applied, &["spec", "maxReplicas"]), Some(2));
}

#[tokio::test]
async fn set_subject_all_updates_multiple_objects_and_preserves_subjects() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"rb-a","namespace":"default"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"alice"}]}"#,
    );
    mock.seed(
        "rbac.authorization.k8s.io",
        "rolebindings",
        Some("default"),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"rb-b","namespace":"default"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"carol"}]}"#,
    );
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Subject {
                subjects: vec!["user=test-all-user".to_owned()],
            }),
            resource: "rolebinding".to_owned(),
            all: true,
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set subject --all rolebindings");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("rolebinding/rb-a subject updated"), "{text}");
    assert!(text.contains("rolebinding/rb-b subject updated"), "{text}");
    for (name, existing) in [("rb-a", "alice"), ("rb-b", "carol")] {
        let rb = mock.stored_doc(
            "rbac.authorization.k8s.io",
            "rolebindings",
            Some("default"),
            name,
        );
        let subjects = jnode(&rb, &["subjects"]).unwrap();
        let names: Vec<&str> = rb
            .array(subjects)
            .unwrap()
            .iter()
            .map(|&node| jstr_pod(&rb, node, "name").unwrap())
            .collect();
        assert_eq!(names, vec![existing, "test-all-user"]);
    }

    mock.seed(
        "rbac.authorization.k8s.io",
        "clusterrolebindings",
        None,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"crb-a"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"dave"}]}"#,
    );
    mock.seed(
        "rbac.authorization.k8s.io",
        "clusterrolebindings",
        None,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"crb-b"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"erin"}]}"#,
    );
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Subject {
                subjects: vec!["user=test-all-user".to_owned()],
            }),
            resource: "clusterrolebinding".to_owned(),
            all: true,
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set subject --all clusterrolebindings");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("clusterrolebinding/crb-a subject updated"),
        "{text}"
    );
    assert!(
        text.contains("clusterrolebinding/crb-b subject updated"),
        "{text}"
    );
    for (name, existing) in [("crb-a", "dave"), ("crb-b", "erin")] {
        let crb = mock.stored_doc(
            "rbac.authorization.k8s.io",
            "clusterrolebindings",
            None,
            name,
        );
        let subjects = jnode(&crb, &["subjects"]).unwrap();
        let names: Vec<&str> = crb
            .array(subjects)
            .unwrap()
            .iter()
            .map(|&node| jstr_pod(&crb, node, "name").unwrap())
            .collect();
        assert_eq!(names, vec![existing, "test-all-user"]);
    }
}

#[tokio::test]
async fn describe_chunk_size_and_show_events_control_list_requests() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"demo","namespace":"default","uid":"pod-1"},"spec":{"containers":[{"name":"web","image":"nginx"}]},"status":{"phase":"Running"}}"#,
    );
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"demo.1","namespace":"default"},"involvedObject":{"kind":"Pod","name":"demo","uid":"pod-1"},"type":"Normal","reason":"Scheduled","message":"assigned to node1","lastTimestamp":"2026-12-17T09:00:00Z","source":{"component":"default-scheduler"}}"#,
    );

    let mut out = Vec::new();
    let before = server.requests().len();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["pod/demo".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe default");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Events:"), "{text}");
    assert!(text.contains("Scheduled"), "{text}");
    let after = server.requests();
    let event_requests: Vec<String> = after[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .filter(|uri| uri.contains("/events"))
        .collect();
    assert!(!event_requests.is_empty());
    assert!(
        event_requests.iter().any(|uri| uri.contains("limit=500")),
        "{event_requests:?}"
    );

    let mut out = Vec::new();
    let before = server.requests().len();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["pod/demo".to_owned()],
            chunk_size: Some(42),
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe custom chunk size");
    let after = server.requests();
    let event_requests: Vec<String> = after[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .filter(|uri| uri.contains("/events"))
        .collect();
    assert!(
        event_requests.iter().any(|uri| uri.contains("limit=42")),
        "{event_requests:?}"
    );

    let mut out = Vec::new();
    let before = server.requests().len();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["pod/demo".to_owned()],
            show_events: false,
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe without events");
    let text = String::from_utf8(out).expect("utf8");
    assert!(!text.contains("Events:"), "{text}");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| !percent_decode(&request.uri).contains("/events")),
        "show-events=false must not fetch events"
    );

    let mut out = Vec::new();
    let before = server.requests().len();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["pod/demo".to_owned()],
            chunk_size: Some(0),
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe unlimited chunk size");
    let after = server.requests();
    let event_requests: Vec<String> = after[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .filter(|uri| uri.contains("/events"))
        .collect();
    assert!(!event_requests.is_empty());
    assert!(
        event_requests.iter().all(|uri| !uri.contains("limit=")),
        "{event_requests:?}"
    );
}

#[tokio::test]
async fn autoscale_dry_run_client_template_output_without_post() {
    let (server, _mock, ctx) = harness().await;
    let manifest = write_manifest(
        "scale-deploy-1.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: scale-1\n  namespace: default\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: scale-1\n  template:\n    metadata:\n      labels:\n        app: scale-1\n    spec:\n      containers:\n      - name: web\n        image: nginx:1.25\n",
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_autoscale(
        &ctx,
        &AutoscaleArgs {
            max: 2,
            filename: Some(manifest.clone()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("go-template={{ .metadata.name }}:".to_owned()),
            ..AutoscaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("autoscale dry run");
    fs::remove_file(&manifest).expect("remove autoscale manifest");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "scale-1:");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::POST),
        "autoscale client dry run must not POST: {:?}",
        &after[before..]
    );
}

#[tokio::test]
async fn expose_dry_run_client_template_output_without_requests() {
    let (server, _mock, ctx) = harness().await;
    let manifest = write_manifest(
        "redis-slave-replicaset.yaml",
        "apiVersion: apps/v1\nkind: ReplicaSet\nmetadata:\n  name: redis-slave\n  namespace: default\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: redis-slave\n  template:\n    metadata:\n      labels:\n        app: redis-slave\n    spec:\n      containers:\n      - name: redis-slave\n        image: redis\n",
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_expose(
        &ctx,
        &ExposeArgs {
            port: 80,
            target_port: Some("8000".to_owned()),
            filename: Some(manifest.clone()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("go-template={{ .metadata.name }}:".to_owned()),
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("expose dry run");
    fs::remove_file(&manifest).expect("remove expose manifest");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "redis-slave:");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| { request.method != Method::GET && request.method != Method::POST }),
        "expose client dry run must not GET or POST: {:?}",
        &after[before..]
    );
}

#[tokio::test]
async fn run_dry_run_client_template_output_without_post() {
    let (server, _mock, ctx) = harness().await;
    let before = server.requests().len();
    let mut out = Vec::new();
    run_run(
        &ctx,
        &RunArgs {
            name: "pi".to_owned(),
            image: "perl".to_owned(),
            restart: Some("OnFailure".to_owned()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            command_args: vec!["perl".to_owned(), "-e".to_owned(), "print 1".to_owned()],
            output: Some("go-template={{ .metadata.name }}:".to_owned()),
            ..RunArgs::default()
        },
        &mut out,
    )
    .await
    .expect("run dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "pi:");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::POST),
        "run client dry run must not POST: {:?}",
        &after[before..]
    );
}

#[tokio::test]
async fn taint_dry_run_client_template_output_without_patch() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"127.0.0.1"},"spec":{"unschedulable":false}}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "127.0.0.1".to_owned(),
            taints: vec!["dedicated=foo:PreferNoSchedule".to_owned()],
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("go-template={{ .metadata.name }}:".to_owned()),
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "127.0.0.1:");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "taint client dry run must not PATCH: {:?}",
        &after[before..]
    );
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    assert!(jnode(&node, &["spec", "taints"]).is_none());
}

#[tokio::test]
async fn taint_key_effect_forms_and_field_manager() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"127.0.0.1"},"spec":{"unschedulable":false}}"#,
    );
    let before = server.requests().len();

    // Add key:Effect without value.
    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "127.0.0.1".to_owned(),
            taints: vec!["dedicated:PreferNoSchedule".to_owned()],
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint add without value");
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    let taints = jnode(&node, &["spec", "taints"]).unwrap();
    let items = node.array(taints).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(jstr_pod(&node, items[0], "key"), Some("dedicated"));
    assert_eq!(
        jstr_pod(&node, items[0], "effect"),
        Some("PreferNoSchedule")
    );
    assert!(
        node.get_field(items[0], "value").is_none(),
        "taint without value must omit the value field"
    );

    // Add a second taint with a distinct effect and value.
    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "127.0.0.1".to_owned(),
            taints: vec!["dedicated=foo:NoSchedule".to_owned()],
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint add with value");
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    let taints = jnode(&node, &["spec", "taints"]).unwrap();
    assert_eq!(node.array(taints).unwrap().len(), 2);

    // Remove key:effect- only matching key and effect.
    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "127.0.0.1".to_owned(),
            taints: vec!["dedicated:PreferNoSchedule-".to_owned()],
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint remove key effect");
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    let taints = jnode(&node, &["spec", "taints"]).unwrap();
    let items = node.array(taints).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(jstr_pod(&node, items[0], "key"), Some("dedicated"));
    assert_eq!(jstr_pod(&node, items[0], "effect"), Some("NoSchedule"));
    assert_eq!(jstr_pod(&node, items[0], "value"), Some("foo"));

    // Re-add the second effect so key- removes multiple effects at once.
    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "127.0.0.1".to_owned(),
            taints: vec!["dedicated:PreferNoSchedule".to_owned()],
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint re-add without value");
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    let taints = jnode(&node, &["spec", "taints"]).unwrap();
    assert_eq!(node.array(taints).unwrap().len(), 2);

    // key- removes all taints with the key regardless of effect/value.
    let mut out = Vec::new();
    run_taint(
        &ctx,
        &TaintArgs {
            node: "127.0.0.1".to_owned(),
            taints: vec!["dedicated-".to_owned()],
            ..TaintArgs::default()
        },
        &mut out,
    )
    .await
    .expect("taint remove key");
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    let taints = jnode(&node, &["spec", "taints"]).unwrap();
    assert_eq!(node.array(taints).unwrap().len(), 0);

    let requests = server.requests();
    let patches: Vec<&TestRequest> = requests[before..]
        .iter()
        .filter(|request| request.method == Method::PATCH)
        .collect();
    assert_eq!(patches.len(), 5, "expected five node PATCH requests");
    for patch in &patches {
        assert!(
            patch.uri.contains("fieldManager=kubectl-taint"),
            "expected kubectl-taint field manager, got {}",
            patch.uri
        );
    }
}

#[tokio::test]
async fn cordon_uncordon_dry_run_modes() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"127.0.0.1"},"spec":{"unschedulable":false}}"#,
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_cordon(
        &ctx,
        &CordonArgs {
            node: "127.0.0.1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..CordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("cordon client dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "node/127.0.0.1 cordoned (dry run)\n");
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "cordon client dry run must not PATCH"
    );
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    assert_eq!(jbool(&node, &["spec", "unschedulable"]), Some(false));

    let before = server.requests().len();
    let mut out = Vec::new();
    run_cordon(
        &ctx,
        &CordonArgs {
            node: "127.0.0.1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Server,
            ..CordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("cordon server dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "node/127.0.0.1 cordoned (server dry run)\n");
    let requests = server.requests();
    assert!(
        requests[before..].iter().any(|request| {
            request.method == Method::PATCH && request.uri.contains("dryRun=All")
        }),
        "cordon server dry run must PATCH with dryRun=All"
    );
    let node = mock.stored_doc("", "nodes", None, "127.0.0.1");
    assert_eq!(jbool(&node, &["spec", "unschedulable"]), Some(false));

    let before = server.requests().len();
    let mut out = Vec::new();
    run_uncordon(
        &ctx,
        &UncordonArgs {
            node: "127.0.0.1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..UncordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("uncordon client dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "node/127.0.0.1 already uncordoned (dry run)\n");
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "uncordon client dry run must not PATCH"
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_uncordon(
        &ctx,
        &UncordonArgs {
            node: "127.0.0.1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Server,
            ..UncordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("uncordon server dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "node/127.0.0.1 already uncordoned (server dry run)\n");
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "already uncordoned server dry run must not PATCH"
    );

    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"127.0.0.1"},"spec":{"unschedulable":true}}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_uncordon(
        &ctx,
        &UncordonArgs {
            node: "127.0.0.1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Server,
            ..UncordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("uncordon server dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "node/127.0.0.1 uncordoned (server dry run)\n");
    let requests = server.requests();
    assert!(
        requests[before..].iter().any(|request| {
            request.method == Method::PATCH && request.uri.contains("dryRun=All")
        }),
        "uncordon server dry run must PATCH with dryRun=All"
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_cordon(
        &ctx,
        &CordonArgs {
            node: "127.0.0.1".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Server,
            ..CordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("cordon already cordoned server dry run");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "node/127.0.0.1 already cordoned (server dry run)\n");
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "already cordoned server dry run must not PATCH"
    );
}

#[tokio::test]
async fn set_patch_uses_kubectl_set_field_manager() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"set-fm","namespace":"default"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"set-fm"}},"template":{"metadata":{"labels":{"app":"set-fm"}},"spec":{"containers":[{"name":"web","image":"nginx:1.24"}]}}}}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Image {
                updates: vec!["web=nginx:1.25".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "set-fm".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set image");
    let requests = server.requests();
    let patches: Vec<&TestRequest> = requests[before..]
        .iter()
        .filter(|request| request.method == Method::PATCH)
        .collect();
    assert_eq!(patches.len(), 1);
    assert!(
        patches[0].uri.contains("fieldManager=kubectl-set"),
        "expected kubectl-set field manager, got {}",
        patches[0].uri
    );
    let deployment = mock.stored_doc("apps", "deployments", Some("default"), "set-fm");
    let containers = jnode(&deployment, &["spec", "template", "spec", "containers"]).unwrap();
    let first = deployment.array(containers).unwrap()[0];
    assert_eq!(jstr_pod(&deployment, first, "image"), Some("nginx:1.25"));
}

#[tokio::test]
async fn certificate_approve_from_filename_resolves_csr_name() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "certificates.k8s.io",
        "certificatesigningrequests",
        None,
        r#"{"apiVersion":"certificates.k8s.io/v1","kind":"CertificateSigningRequest","metadata":{"name":"csr-file"},"status":{"conditions":[]}}"#,
    );
    let manifest = write_manifest(
        "csr.yaml",
        "apiVersion: certificates.k8s.io/v1\nkind: CertificateSigningRequest\nmetadata:\n  name: csr-file\nspec:\n  request: Zm9v\n  signerName: kubernetes.io/kube-apiserver-client\n",
    );
    let mut out = Vec::new();
    run_certificate(
        &ctx,
        &CertificateArgs {
            decision: Some(CertificateDecision::Approve),
            filename: Some(manifest.clone()),
            ..CertificateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("certificate approve from filename");
    fs::remove_file(&manifest).expect("remove csr manifest");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("certificatesigningrequest/csr-file approved"),
        "{text}"
    );
    let csr = mock.stored_doc(
        "certificates.k8s.io",
        "certificatesigningrequests",
        None,
        "csr-file",
    );
    let conditions = jnode(&csr, &["status", "conditions"]).unwrap();
    let first = csr.array(conditions).unwrap()[0];
    assert_eq!(jstr_pod(&csr, first, "type"), Some("Approved"));
    assert_eq!(jstr_pod(&csr, first, "reason"), Some("KubectlApprove"));
}

#[tokio::test]
async fn run_validates_image_reference() {
    let (_server, _mock, ctx) = harness().await;
    let mut out = Vec::new();
    let error = run_run(
        &ctx,
        &RunArgs {
            name: "invalid-image".to_owned(),
            image: "InvalidImageName".to_owned(),
            ..RunArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("invalid image name must fail");
    assert_eq!(
        error.detail(),
        "invalid image name \"InvalidImageName\": invalid reference format"
    );
    for (index, image) in [
        "validname",
        "registry.k8s.io/nginx:1.7.9",
        "localhost:5000/my/app:V1",
        "localhost:5000/my-app/web:v1.2_rc-1@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ]
    .into_iter()
    .enumerate()
    {
        let mut out = Vec::new();
        run_run(
            &ctx,
            &RunArgs {
                name: format!("valid-image-{index}"),
                image: image.to_owned(),
                ..RunArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|error| panic!("valid image `{image}` rejected: {error}"));
    }
}

#[tokio::test]
async fn describe_without_names_lists_with_chunk_size_limit() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "configmaps",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-one","namespace":"default"},"data":{"key":"value"}}"#,
    );
    mock.seed(
        "apps",
        "daemonsets",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"ds-one","namespace":"default"},"spec":{"selector":{"matchLabels":{"app":"ds"}},"template":{"metadata":{"labels":{"app":"ds"}},"spec":{"containers":[{"name":"agent","image":"agent:1"}]}}}}"#,
    );
    mock.seed(
        "apps",
        "statefulsets",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"sts-one","namespace":"default"},"spec":{"serviceName":"svc","selector":{"matchLabels":{"app":"sts"}},"template":{"metadata":{"labels":{"app":"sts"}},"spec":{"containers":[{"name":"web","image":"nginx:1"}]}}}}"#,
    );
    mock.seed(
        "rbac.authorization.k8s.io",
        "clusterrolebindings",
        None,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"crb-one"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"},"subjects":[]}"#,
    );
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"cm-one.1","namespace":"default"},"involvedObject":{"kind":"ConfigMap","name":"cm-one"},"type":"Normal","reason":"Synced","message":"sync","lastTimestamp":"2026-12-17T09:00:00Z","source":{"component":"test"}}"#,
    );

    let mut out = Vec::new();
    let before = server.requests().len();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["configmaps".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe configmaps");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("cm-one"), "{text}");
    let requests: Vec<String> = server.requests()[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .collect();
    assert!(
        requests
            .iter()
            .any(|uri| uri.contains("/configmaps") && uri.contains("limit=500")),
        "{requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|uri| uri.contains("/events") && uri.contains("limit=500")),
        "{requests:?}"
    );

    for (resource, target_path) in [
        ("daemonsets", "/daemonsets"),
        ("statefulsets", "/statefulsets"),
    ] {
        let mut out = Vec::new();
        let before = server.requests().len();
        run_describe(
            &ctx,
            &DescribeArgs {
                resources: vec![resource.to_owned()],
                ..DescribeArgs::default()
            },
            &mut out,
        )
        .await
        .expect("describe workload");
        let requests: Vec<String> = server.requests()[before..]
            .iter()
            .map(|request| percent_decode(&request.uri))
            .collect();
        for path in [target_path, "/pods", "/events"] {
            assert!(
                requests
                    .iter()
                    .any(|uri| uri.contains(path) && uri.contains("limit=500")),
                "missing limit=500 on {path} for {resource}: {requests:?}"
            );
        }
    }

    let mut out = Vec::new();
    let before = server.requests().len();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["clusterrolebindings".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe clusterrolebindings");
    let requests: Vec<String> = server.requests()[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .collect();
    assert!(
        requests
            .iter()
            .any(|uri| uri.contains("/clusterrolebindings") && uri.contains("limit=500")),
        "{requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|uri| uri.contains("/events") && uri.contains("limit=500")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn describe_pvc_lists_mounted_by_and_empty_events() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "persistentvolumeclaims",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"data-pvc","namespace":"default","uid":"pvc-uid"},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"standard"},"status":{"phase":"Bound","capacity":{"storage":"1Gi"}}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web-0","namespace":"default"},"spec":{"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"data-pvc"}}],"containers":[{"name":"web","image":"nginx"}]},"status":{"phase":"Running"}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"other-0","namespace":"default"},"spec":{"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"other-pvc"}}],"containers":[{"name":"web","image":"nginx"}]},"status":{"phase":"Running"}}"#,
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["persistentvolumeclaim/data-pvc".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe pvc");
    let text = String::from_utf8(out).expect("utf8");
    for needle in ["Name:", "Mounted By:", "web-0", "Events:  <none>"] {
        assert!(
            text.contains(needle),
            "pvc describe missing `{needle}` in:\n{text}"
        );
    }
    assert!(!text.contains("other-0"), "{text}");
    let requests: Vec<String> = server.requests()[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .collect();
    assert!(
        requests
            .iter()
            .any(|uri| uri.contains("/pods") && uri.contains("limit=500")),
        "{requests:?}"
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["persistentvolumeclaim/data-pvc".to_owned()],
            chunk_size: Some(0),
            show_events: false,
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe pvc without events");
    let text = String::from_utf8(out).expect("utf8");
    assert!(!text.contains("Events:"), "{text}");
    let after = server.requests();
    let pvc_requests: Vec<String> = after[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .collect();
    assert!(
        pvc_requests.iter().all(|uri| !uri.contains("/events")),
        "show_events=false must not fetch events: {pvc_requests:?}"
    );
    assert!(
        pvc_requests
            .iter()
            .filter(|uri| uri.contains("/pods"))
            .all(|uri| !uri.contains("limit=")),
        "chunk_size=0 must omit limit: {pvc_requests:?}"
    );
}

#[tokio::test]
async fn describe_namespace_lists_resource_quotas_and_limit_ranges() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "namespaces",
        None,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"team","labels":{"env":"team"}},"status":{"phase":"Active"}}"#,
    );
    let mut out = Vec::new();
    let before = server.requests().len();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["namespace/team".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe namespace");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("No resource quota."), "{text}");
    assert!(text.contains("No LimitRange resource."), "{text}");
    let requests: Vec<String> = server.requests()[before..]
        .iter()
        .map(|request| percent_decode(&request.uri))
        .collect();
    for path in [
        "/namespaces/team/resourcequotas",
        "/namespaces/team/limitranges",
    ] {
        assert!(
            requests
                .iter()
                .any(|uri| uri.contains(path) && uri.contains("limit=500")),
            "missing limit=500 on {path}: {requests:?}"
        );
    }
}

#[tokio::test]
async fn describe_replicaset_and_replicationcontroller_sections() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "replicasets",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"ReplicaSet",
          "metadata":{"name":"frontend-rs","namespace":"default","labels":{"app":"frontend"},"ownerReferences":[{"kind":"Deployment","name":"frontend","uid":"dep-1"}]},
          "spec":{
            "replicas":2,
            "selector":{"matchLabels":{"app":"frontend"}},
            "template":{
              "metadata":{"labels":{"app":"frontend"}},
              "spec":{
                "containers":[{"name":"web","image":"nginx:1.25","env":[{"name":"GET_HOSTS_FROM","value":"dns"}]}],
                "volumes":[{"name":"data","configMap":{"name":"cfg"}}]
              }
            }
          },
          "status":{"replicas":2,"readyReplicas":2,"availableReplicas":2}
        }"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"frontend-rs-1","namespace":"default","labels":{"app":"frontend"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]},"status":{"phase":"Running"}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"frontend-rs-2","namespace":"default","labels":{"app":"frontend"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]},"status":{"phase":"Pending"}}"#,
    );
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["replicaset/frontend-rs".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe replicaset");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Name:",
        "frontend-rs",
        "Labels:",
        "Selector:",
        "Controlled By:",
        "Deployment/frontend",
        "Replicas:",
        "2 current / 2 desired",
        "Pods Status:",
        "1 Running / 1 Waiting",
        "Pod Template:",
        "Image:",
        "nginx:1.25",
        "Environment:",
        "GET_HOSTS_FROM:  dns",
        "Volumes:",
        "data",
    ] {
        assert!(
            text.contains(needle),
            "replicaset describe missing `{needle}` in:\n{text}"
        );
    }

    mock.seed(
        "",
        "replicationcontrollers",
        Some("default"),
        r#"{
          "apiVersion":"v1","kind":"ReplicationController",
          "metadata":{"name":"rc","namespace":"default","labels":{"app":"rc"},"ownerReferences":[{"kind":"Deployment","name":"frontend","uid":"dep-1"}]},
          "spec":{
            "replicas":1,
            "selector":{"app":"rc"},
            "template":{
              "metadata":{"labels":{"app":"rc"}},
              "spec":{"containers":[{"name":"web","image":"nginx:1.24","env":[{"name":"GET_HOSTS_FROM","value":"dns"}]}]}
            }
          },
          "status":{"replicas":1,"readyReplicas":1}
        }"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"rc-pod","namespace":"default","labels":{"app":"rc"}},"spec":{"containers":[{"name":"web","image":"nginx:1.24"}]},"status":{"phase":"Running"}}"#,
    );
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["replicationcontroller/rc".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe replicationcontroller");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Name:",
        "Labels:",
        "Selector:",
        "Controlled By:",
        "Deployment/frontend",
        "Replicas:",
        "1 current / 1 desired",
        "Pods Status:",
        "1 Running / 0 Waiting",
        "Pod Template:",
        "Image:",
        "nginx:1.24",
        "Environment:",
        "GET_HOSTS_FROM:  dns",
        "Volumes:",
        "<none>",
    ] {
        assert!(
            text.contains(needle),
            "replicationcontroller describe missing `{needle}` in:\n{text}"
        );
    }
}

#[tokio::test]
async fn describe_node_prints_creation_timestamp() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-ts","uid":"node-ts-uid","creationTimestamp":"2026-12-17T08:00:00Z"},"spec":{"unschedulable":false},"status":{"capacity":{"cpu":"4"}}}"#,
    );
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["node/node-ts".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe node");
    let text = String::from_utf8(out).expect("utf8");
    for needle in [
        "Name:",
        "node-ts",
        "Labels:",
        "CreationTimestamp:",
        "2026-12-17T08:00:00Z",
        "Conditions:",
        "Addresses:",
        "Capacity:",
        "Non-terminated Pods:",
    ] {
        assert!(
            text.contains(needle),
            "node describe missing `{needle}` in:\n{text}"
        );
    }
}

#[tokio::test]
async fn drain_pod_selector_filters_listed_pods() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-sel","uid":"n-sel"},"spec":{"unschedulable":false}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-web","namespace":"default","labels":{"app":"web"},"ownerReferences":[{"kind":"ReplicaSet","name":"web-rs","uid":"web-rs-uid"}]},"spec":{"nodeName":"node-sel","containers":[{"name":"web","image":"nginx"}]},"status":{"phase":"Running"}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-other","namespace":"default","labels":{"app":"other"},"ownerReferences":[{"kind":"ReplicaSet","name":"other-rs","uid":"other-rs-uid"}]},"spec":{"nodeName":"node-sel","containers":[{"name":"other","image":"busybox"}]},"status":{"phase":"Running"}}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_drain(
        &ctx,
        &DrainArgs {
            node: "node-sel".to_owned(),
            pod_selector: Some("app=web".to_owned()),
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect("drain with pod selector");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("pod/web evicted") || text.contains("pod/pod-web evicted"),
        "{text}"
    );
    let requests: Vec<String> = server.requests()[before..]
        .iter()
        .filter(|request| request.method == Method::GET)
        .map(|request| request.uri.clone())
        .collect();
    assert!(
        requests.iter().any(|uri| {
            uri.contains("/pods")
                && uri.contains("labelSelector=app%3Dweb")
                && uri.contains("fieldSelector=spec.nodeName%3Dnode-sel")
        }),
        "{requests:?}"
    );
    assert!(!mock.contains("", "pods", Some("default"), "pod-web"));
    assert!(mock.contains("", "pods", Some("default"), "pod-other"));
}

#[tokio::test]
async fn scale_all_selector_and_multiple_targets() {
    let (_server, mock, ctx) = harness().await;
    for (name, app, replicas) in [
        ("dep-a", "web", 1),
        ("dep-b", "web", 2),
        ("dep-c", "other", 3),
    ] {
        mock.seed(
            "apps",
            "deployments",
            Some("default"),
            &format!(
                r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"{name}","namespace":"default","labels":{{"app":"{app}"}}}},"spec":{{"replicas":{replicas},"selector":{{"matchLabels":{{"app":"{app}"}}}},"template":{{"metadata":{{"labels":{{"app":"{app}"}}}},"spec":{{"containers":[{{"name":"web","image":"nginx"}}]}}}}}}}}"#
            ),
        );
    }

    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            resource: "deployment".to_owned(),
            replicas: 5,
            all: true,
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale all");
    let text = String::from_utf8(out).expect("utf8");
    let pos_a = text.find("deployment/dep-a scaled").expect("dep-a status");
    let pos_b = text.find("deployment/dep-b scaled").expect("dep-b status");
    let pos_c = text.find("deployment/dep-c scaled").expect("dep-c status");
    assert!(pos_a < pos_b && pos_b < pos_c, "{text}");
    for name in ["dep-a", "dep-b", "dep-c"] {
        let dep = mock.stored_doc("apps", "deployments", Some("default"), name);
        assert_eq!(jint(&dep, &["spec", "replicas"]), Some(5));
    }

    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            resource: "deployment".to_owned(),
            replicas: 6,
            selector: Some("app=web".to_owned()),
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale selector");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("deployment/dep-a scaled"), "{text}");
    assert!(text.contains("deployment/dep-b scaled"), "{text}");
    assert!(!text.contains("dep-c"), "{text}");
    assert_eq!(
        jint(
            &mock.stored_doc("apps", "deployments", Some("default"), "dep-c"),
            &["spec", "replicas"]
        ),
        Some(5)
    );

    let mut out = Vec::new();
    run_scale(
        &ctx,
        &ScaleArgs {
            resource: "deployment".to_owned(),
            name: "dep-a".to_owned(),
            replicas: 7,
            extra_targets: vec!["dep-c".to_owned(), "deployment/dep-b".to_owned()],
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect("scale multiple targets");
    let text = String::from_utf8(out).expect("utf8");
    let pos_a = text.find("deployment/dep-a scaled").expect("dep-a status");
    let pos_c = text.find("deployment/dep-c scaled").expect("dep-c status");
    let pos_b = text.find("deployment/dep-b scaled").expect("dep-b status");
    assert!(pos_a < pos_c && pos_c < pos_b, "{text}");
    for name in ["dep-a", "dep-b", "dep-c"] {
        let dep = mock.stored_doc("apps", "deployments", Some("default"), name);
        assert_eq!(jint(&dep, &["spec", "replicas"]), Some(7));
    }
}

#[tokio::test]
async fn set_selector_manifest_local_output_and_server_replace() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "services",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-sel","namespace":"default"},"spec":{"selector":{"app":"old","tier":"legacy"},"ports":[{"port":80}]}}"#,
    );
    let manifest_text = "apiVersion: v1\nkind: Service\nmetadata:\n  name: svc-sel\n  namespace: default\nspec:\n  selector:\n    app: old\n    tier: legacy\n  ports:\n  - port: 80\n";
    let manifest = write_manifest("set-selector.yaml", manifest_text);

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Selector {
                selector: "app=new".to_owned(),
            }),
            filename: Some(manifest.clone()),
            local: true,
            output: Some("yaml".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set selector local");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("selector:"), "{text}");
    assert!(text.contains("app: new"), "{text}");
    assert!(!text.contains("tier"), "{text}");
    assert!(
        text.contains("ports:"),
        "unrelated spec fields must be preserved: {text}"
    );
    assert!(
        server.requests()[before..].is_empty(),
        "local selector mutation must not call the API server"
    );
    let live = mock.stored_doc("", "services", Some("default"), "svc-sel");
    assert_eq!(jstr(&live, &["spec", "selector", "app"]), Some("old"));

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Selector {
                selector: "app=new".to_owned(),
            }),
            filename: Some(manifest.clone()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set selector patch");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("service/svc-sel selector updated"), "{text}");
    let live = mock.stored_doc("", "services", Some("default"), "svc-sel");
    assert_eq!(jstr(&live, &["spec", "selector", "app"]), Some("new"));
    assert_eq!(jstr(&live, &["spec", "selector", "tier"]), None);
    let patches: Vec<TestRequest> = server.requests()[before..]
        .iter()
        .filter(|request| request.method == Method::PATCH)
        .cloned()
        .collect();
    assert_eq!(patches.len(), 1, "{patches:?}");
    assert!(
        patches[0].uri.contains("fieldManager=kubectl-set"),
        "{}",
        patches[0].uri
    );
    assert_eq!(
        patches[0].header("content-type"),
        Some("application/json-patch+json")
    );
    if let Err(_error) = fs::remove_file(&manifest) {}
}

#[tokio::test]
async fn set_selector_resource_version_matches_and_conflicts() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "services",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-rv","namespace":"default","resourceVersion":"7"},"spec":{"selector":{"app":"old"},"ports":[{"port":80}]}}"#,
    );
    let manifest = write_manifest(
        "set-selector-rv.yaml",
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: svc-rv\n  namespace: default\nspec:\n  selector:\n    app: old\n  ports:\n  - port: 80\n",
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Selector {
                selector: "app=new".to_owned(),
            }),
            filename: Some(manifest.clone()),
            resource_version: Some("7".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set selector matching resource version");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("service/svc-rv selector updated"), "{text}");
    let live = mock.stored_doc("", "services", Some("default"), "svc-rv");
    assert_eq!(jstr(&live, &["spec", "selector", "app"]), Some("new"));
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .any(|request| request.method == Method::GET),
        "resource-version check must GET the live object"
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    let error = run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Selector {
                selector: "app=blocked".to_owned(),
            }),
            filename: Some(manifest.clone()),
            resource_version: Some("99".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("mismatched resource version");
    let message = error.to_string();
    assert!(
        message.contains("Error from server (Conflict)"),
        "{message}"
    );
    assert!(message.contains("expected resourceVersion 99"), "{message}");
    let live = mock.stored_doc("", "services", Some("default"), "svc-rv");
    assert_eq!(jstr(&live, &["spec", "selector", "app"]), Some("new"));
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "mismatched resource version must not PATCH"
    );
    if let Err(_error) = fs::remove_file(manifest) {}
}

#[tokio::test]
async fn auth_reconcile_client_dry_run_go_template_output() {
    let (server, _mock, ctx) = harness().await;
    let manifest = write_manifest(
        "reconcile-template.yaml",
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: testing-CR\nrules:\n- apiGroups: [\"\"]\n  resources: [\"pods\"]\n  verbs: [\"get\"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: testing-CRB\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: testing-CR\nsubjects:\n- apiGroup: rbac.authorization.k8s.io\n  kind: User\n  name: alice\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: testing-RB\n  namespace: default\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: testing-R\nsubjects:\n- apiGroup: rbac.authorization.k8s.io\n  kind: User\n  name: bob\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: testing-R\n  namespace: default\nrules:\n- apiGroups: [\"\"]\n  resources: [\"configmaps\"]\n  verbs: [\"get\"]\n",
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_auth_reconcile(
        &ctx,
        &AuthReconcileArgs {
            filename: Some(manifest.clone()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("go-template={{.metadata.name}}:".to_owned()),
            ..AuthReconcileArgs::default()
        },
        &mut out,
    )
    .await
    .expect("auth reconcile template output");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "testing-CR:testing-CRB:testing-RB:testing-R:");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method == Method::GET),
        "client dry run must not issue writes"
    );
    if let Err(_error) = fs::remove_file(&manifest) {}
}

#[tokio::test]
async fn describe_deployment_prints_old_and_new_replicasets() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"nginx","namespace":"default","uid":"dep-nginx"},"spec":{"replicas":2,"selector":{"matchLabels":{"app":"nginx"}},"template":{"metadata":{"labels":{"app":"nginx"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}},"status":{"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}}"#,
    );
    mock.seed(
        "apps",
        "replicasets",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"nginx-old","namespace":"default","labels":{"app":"nginx"},"annotations":{"deployment.kubernetes.io/revision":"1"},"ownerReferences":[{"kind":"Deployment","name":"nginx","uid":"dep-nginx"}]},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app":"nginx"}},"spec":{"containers":[{"name":"web","image":"nginx:1.24"}]}}},"status":{"replicas":1,"readyReplicas":1}}"#,
    );
    mock.seed(
        "apps",
        "replicasets",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"nginx-new","namespace":"default","labels":{"app":"nginx"},"annotations":{"deployment.kubernetes.io/revision":"2"},"ownerReferences":[{"kind":"Deployment","name":"nginx","uid":"dep-nginx"}]},"spec":{"replicas":2,"template":{"metadata":{"labels":{"app":"nginx"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}},"status":{"replicas":2,"readyReplicas":2}}"#,
    );
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["deployment/nginx".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe deployment");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("OldReplicaSets:  nginx-old (1/1 replicas created)"),
        "{text}"
    );
    assert!(
        text.contains("NewReplicaSet:   nginx-new (2/2 replicas created)"),
        "{text}"
    );
}

#[tokio::test]
async fn rollout_status_revision_mismatch_and_pause_output() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"roll-out","namespace":"default","uid":"roll-out-uid","generation":1,"annotations":{"deployment.kubernetes.io/revision":"5"}},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"roll-out"}},"template":{"metadata":{"labels":{"app":"roll-out"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1,"readyReplicas":1,"availableReplicas":1}}"#,
    );
    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Status,
            resource: "deployment".to_owned(),
            name: "roll-out".to_owned(),
            revision: Some(3),
            timeout: Some(Duration::from_secs(2)),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("superseded revision");
    let message = error.to_string();
    assert!(
        message.contains("desired revision (3) is different from the running revision (5)"),
        "{message}"
    );

    let mut out = Vec::new();
    run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Pause,
            resource: "deployment".to_owned(),
            name: "roll-out".to_owned(),
            output: Some("go-template={{.metadata.name}}:".to_owned()),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect("rollout pause output");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "roll-out:");
}

#[tokio::test]
async fn run_expose_and_expose_overrides_merge() {
    let (_server, mock, ctx) = harness().await;
    let mut out = Vec::new();
    run_run(
        &ctx,
        &RunArgs {
            name: "expose-run".to_owned(),
            image: "nginx:1.25".to_owned(),
            port: Some(80),
            expose: true,
            ..RunArgs::default()
        },
        &mut out,
    )
    .await
    .expect("run expose");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("pod/expose-run created"), "{text}");
    assert!(text.contains("service/expose-run created"), "{text}");
    assert!(mock.contains("", "pods", Some("default"), "expose-run"));
    let svc = mock.stored_doc("", "services", Some("default"), "expose-run");
    assert_eq!(jstr(&svc, &["spec", "selector", "run"]), Some("expose-run"));
    let ports = jnode(&svc, &["spec", "ports"]).unwrap();
    let port = svc.array(ports).unwrap()[0];
    assert_eq!(
        svc.get_field(port, "port").and_then(|id| svc.as_i64(id)),
        Some(80)
    );
    assert_eq!(
        svc.get_field(port, "targetPort")
            .and_then(|id| svc.as_i64(id)),
        Some(80)
    );
    assert_eq!(jstr_pod(&svc, port, "protocol"), Some("TCP"));

    let mut out = Vec::new();
    let error = run_run(
        &ctx,
        &RunArgs {
            name: "expose-no-port".to_owned(),
            image: "nginx:1.25".to_owned(),
            expose: true,
            ..RunArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("expose without port");
    assert!(
        error
            .to_string()
            .contains("cannot expose a pod without --port"),
        "{error}"
    );

    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"ov-dep","namespace":"default"},"spec":{"selector":{"matchLabels":{"app":"ov"}},"template":{"metadata":{"labels":{"app":"ov"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}}}"#,
    );
    let mut out = Vec::new();
    run_expose(
        &ctx,
        &ExposeArgs {
            resource: "deployment".to_owned(),
            name: "ov-dep".to_owned(),
            port: 80,
            service_name: Some("ov-svc".to_owned()),
            overrides: Some(
                r#"{"metadata":{"annotations":{"example.com/owner":"override"}},"spec":{"type":"NodePort"}}"#
                    .to_owned(),
            ),
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("expose overrides");
    let svc = mock.stored_doc("", "services", Some("default"), "ov-svc");
    assert_eq!(
        jstr(&svc, &["metadata", "annotations", "example.com/owner"]),
        Some("override")
    );
    assert_eq!(jstr(&svc, &["spec", "type"]), Some("NodePort"));
    assert_eq!(jstr(&svc, &["spec", "selector", "app"]), Some("ov"));
}

#[tokio::test]
async fn set_env_client_dry_run_template_output() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"set-env-out","namespace":"default"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"set-env-out"}},"template":{"metadata":{"labels":{"app":"set-env-out"}},"spec":{"containers":[{"name":"web","image":"nginx:1.25","env":[{"name":"OLD","value":"1"}]}]}}}}"#,
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: vec!["NEW=hello".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "set-env-out".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("go-template={{.metadata.name}}:".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env output");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "set-env-out:");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "client dry run must not PATCH"
    );
}

#[tokio::test]
async fn set_env_from_configmap_secret_remove_dry_run_and_manifest() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"set-env-dep","namespace":"default"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"set-env-dep"}},"template":{"metadata":{"labels":{"app":"set-env-dep"}},"spec":{"containers":[{"name":"nginx","image":"nginx:1.25"},{"name":"perl","image":"perl"}]}}}}"#,
    );
    mock.seed(
        "",
        "configmaps",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"test-set-env-config","namespace":"default"},"data":{"key-1":"value-1","key-2":"value-2"}}"#,
    );
    mock.seed(
        "",
        "secrets",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"test-set-env-secret","namespace":"default"},"data":{"username":"dmFsdWUtMQ0K","password":"dmFsdWUtMg0K"}}"#,
    );
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "set-env-dep".to_owned(),
            keys: vec!["key-2".to_owned()],
            from: Some("configmap/test-set-env-config".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env configmap keys");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "set-env-dep");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let first = dep.array(containers).unwrap()[0];
    let env = dep.get_field(first, "env").unwrap();
    let items = dep.array(env).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(jstr_pod(&dep, items[0], "name"), Some("KEY_2"));
    let value_from = dep.get_field(items[0], "valueFrom").unwrap();
    let cm_ref = dep.get_field(value_from, "configMapKeyRef").unwrap();
    assert_eq!(jstr_pod(&dep, cm_ref, "name"), Some("test-set-env-config"));
    assert_eq!(jstr_pod(&dep, cm_ref, "key"), Some("key-2"));

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "set-env-dep".to_owned(),
            from: Some("configmap/test-set-env-config".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env configmap all keys");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "set-env-dep");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let first = dep.array(containers).unwrap()[0];
    let env = dep.get_field(first, "env").unwrap();
    let items = dep.array(env).unwrap();
    assert_eq!(items.len(), 2);
    let names: Vec<Option<&str>> = items
        .iter()
        .map(|node| jstr_pod(&dep, *node, "name"))
        .collect();
    assert!(names.contains(&Some("KEY_1")), "{names:?}");
    assert!(names.contains(&Some("KEY_2")), "{names:?}");

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "set-env-dep".to_owned(),
            keys: vec!["username".to_owned()],
            from: Some("secret/test-set-env-secret".to_owned()),
            containers: vec!["nginx".to_owned()],
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env secret keys");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "set-env-dep");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let first = dep.array(containers).unwrap()[0];
    let env = dep.get_field(first, "env").unwrap();
    let items = dep.array(env).unwrap();
    let username = items
        .iter()
        .copied()
        .find(|node| jstr_pod(&dep, *node, "name") == Some("USERNAME"))
        .expect("USERNAME env");
    let value_from = dep.get_field(username, "valueFrom").unwrap();
    let secret_ref = dep.get_field(value_from, "secretKeyRef").unwrap();
    assert_eq!(
        jstr_pod(&dep, secret_ref, "name"),
        Some("test-set-env-secret")
    );
    assert_eq!(jstr_pod(&dep, secret_ref, "key"), Some("username"));

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "set-env-dep".to_owned(),
            from: Some("configmap/test-set-env-config".to_owned()),
            prefix: Some("APP_".to_owned()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env dry run client");
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "client dry run must not PATCH"
    );
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "set-env-dep");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let first = dep.array(containers).unwrap()[0];
    let env = dep.get_field(first, "env").unwrap();
    assert!(
        dep.array(env)
            .unwrap()
            .iter()
            .all(|node| jstr_pod(&dep, *node, "name") != Some("APP_KEY_1")),
        "client dry run must not persist prefixed env"
    );

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: vec!["KEY_1-".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "set-env-dep".to_owned(),
            containers: vec!["nginx".to_owned()],
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env remove key");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "set-env-dep");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let first = dep.array(containers).unwrap()[0];
    let env = dep.get_field(first, "env").unwrap();
    assert!(
        dep.array(env)
            .unwrap()
            .iter()
            .all(|node| jstr_pod(&dep, *node, "name") != Some("KEY_1")),
        "KEY_1 should be removed"
    );

    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"set-env-manifest","namespace":"default"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"set-env-manifest"}},"template":{"metadata":{"labels":{"app":"set-env-manifest"}},"spec":{"containers":[{"name":"nginx","image":"nginx:1.25"}]}}}}"#,
    );
    let manifest = write_manifest(
        "set-env-manifest.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: set-env-manifest\n  namespace: default\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: set-env-manifest\n  template:\n    metadata:\n      labels:\n        app: set-env-manifest\n    spec:\n      containers:\n      - name: nginx\n        image: nginx:1.25\n",
    );
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: vec!["MANIFEST_KEY=manifest-value".to_owned()],
            }),
            filename: Some(manifest.clone()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set env manifest patch");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "set-env-manifest");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let first = dep.array(containers).unwrap()[0];
    let env = dep.get_field(first, "env").unwrap();
    let items = dep.array(env).unwrap();
    assert!(items.iter().any(|node| {
        jstr_pod(&dep, *node, "name") == Some("MANIFEST_KEY")
            && jstr_pod(&dep, *node, "value") == Some("manifest-value")
    }));

    let error = run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Env {
                entries: vec!["-".to_owned()],
            }),
            filename: Some(PathBuf::from("-")),
            ..SetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("stdin conflict");
    assert!(
        error
            .to_string()
            .contains("standard input cannot be used for multiple arguments"),
        "{error}"
    );
}

#[tokio::test]
async fn edit_from_filename_and_missing_kind() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"edit-file-pod","namespace":"default"},"spec":{"containers":[{"name":"app","image":"busybox"}]}}"#,
    );
    let editor = temp_path("editor-edit-file.sh");
    let editor_text = "#!/bin/sh\nprintf 'apiVersion: v1\\nkind: Pod\\nmetadata:\\n  name: edit-file-pod\\n  namespace: default\\nspec:\\n  containers:\\n  - name: app\\n    image: prom/busybox\\n' > \"$1\"\n";
    fs::write(&editor, editor_text).expect("write editor script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&editor).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&editor, perms).expect("chmod");
    }
    let manifest = write_manifest(
        "edit-file-pod.yaml",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: edit-file-pod\n  namespace: default\nspec:\n  containers:\n  - name: app\n    image: busybox\n",
    );
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            filename: Some(manifest.clone()),
            editor: Some(vec![editor.to_string_lossy().into_owned()]),
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit from filename");
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(text.contains("pod/edit-file-pod edited"), "{text}");
    let pod = mock.stored_doc("", "pods", Some("default"), "edit-file-pod");
    let containers = jnode(&pod, &["spec", "containers"]).unwrap();
    let first = pod.array(containers).unwrap()[0];
    assert_eq!(jstr_pod(&pod, first, "image"), Some("prom/busybox"));
    let requests = server.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.method == Method::PATCH
                && request.uri.contains("fieldManager=kubectl-edit")),
        "expected PATCH with kubectl-edit field manager, got {requests:?}"
    );

    let bad_manifest = temp_path("edit-missing-kind.yaml");
    fs::write(
        &bad_manifest,
        "apiVersion: v1\nmetadata:\n  name: missing-kind\n",
    )
    .expect("write bad manifest");
    let before = server.requests().len();
    let error = run_edit(
        &ctx,
        &EditArgs {
            filename: Some(bad_manifest.clone()),
            editor: Some(vec![editor.to_string_lossy().into_owned()]),
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("missing kind");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    let after = server.requests();
    assert!(
        after[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "missing kind must not PATCH"
    );
    if let Err(_error) = fs::remove_file(&manifest) {}
    if let Err(_error) = fs::remove_file(&bad_manifest) {}
    if let Err(_error) = fs::remove_file(&editor) {}
}

#[tokio::test]
async fn expose_manifest_without_selector_reports_invalid_resource() {
    let (_server, _mock, ctx) = harness().await;
    let manifest = write_manifest(
        "expose-no-selectors.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: expose-test-deployment\nspec:\n  replicas: 3\n  template:\n    metadata:\n      labels:\n        name: nginx\n    spec:\n      containers:\n      - name: nginx\n        image: nginx\n        ports:\n        - containerPort: 80\n",
    );
    let mut out = Vec::new();
    let error = run_expose(
        &ctx,
        &ExposeArgs {
            filename: Some(manifest.clone()),
            port: 80,
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("manifest without selectors");
    assert!(
        error
            .to_string()
            .contains("invalid deployment: no selectors"),
        "{error}"
    );
    if let Err(_error) = fs::remove_file(&manifest) {}
}

#[allow(unsafe_code)]
fn set_drain_conditions_env(value: Option<&str>) {
    match value {
        Some(value) => {
            // SAFETY: the test restores the pre-existing value before returning and only this
            // test mutates the dedicated KUBECTL_DRAIN_NODE_CONDITIONS variable.
            unsafe { std::env::set_var("KUBECTL_DRAIN_NODE_CONDITIONS", value) };
        }
        None => {
            // SAFETY: the test restores the pre-existing value before returning and only this
            // test mutates the dedicated KUBECTL_DRAIN_NODE_CONDITIONS variable.
            unsafe { std::env::remove_var("KUBECTL_DRAIN_NODE_CONDITIONS") };
        }
    }
}

struct DrainConditionsEnvGuard {
    previous: Option<String>,
}

impl DrainConditionsEnvGuard {
    fn enable() -> Self {
        let previous = std::env::var("KUBECTL_DRAIN_NODE_CONDITIONS").ok();
        set_drain_conditions_env(Some("true"));
        Self { previous }
    }
}

impl Drop for DrainConditionsEnvGuard {
    fn drop(&mut self) {
        set_drain_conditions_env(self.previous.as_deref());
    }
}

fn node_condition(doc: &DynDoc, condition_type: &str) -> Option<(String, String)> {
    let conditions = jnode(doc, &["status", "conditions"])?;
    for item in doc.array(conditions)? {
        if jstr_pod(doc, *item, "type") == Some(condition_type) {
            return Some((
                jstr_pod(doc, *item, "status").unwrap_or("").to_owned(),
                jstr_pod(doc, *item, "reason").unwrap_or("").to_owned(),
            ));
        }
    }
    None
}

#[tokio::test]
async fn drain_and_uncordon_update_node_conditions() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-cond","uid":"n-cond"},"spec":{"unschedulable":false},"status":{"conditions":[{"type":"DrainConditionTest","status":"True","reason":"Kept","lastHeartbeatTime":"2026-01-01T00:00:00Z","lastTransitionTime":"2026-01-01T00:00:00Z"}]}}"#,
    );
    let _guard = DrainConditionsEnvGuard::enable();
    let before = server.requests().len();
    let mut out = Vec::new();
    run_drain(
        &ctx,
        &DrainArgs {
            node: "node-cond".to_owned(),
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect("drain conditions");
    let node = mock.stored_doc("", "nodes", None, "node-cond");
    assert_eq!(
        node_condition(&node, "DrainConditionTest"),
        Some(("True".to_owned(), "Kept".to_owned()))
    );
    assert_eq!(
        node_condition(&node, "DrainInProgress"),
        Some(("False".to_owned(), "KubectlDrainCompleted".to_owned()))
    );
    assert_eq!(
        node_condition(&node, "Drained"),
        Some(("True".to_owned(), "KubectlDrainCompleted".to_owned()))
    );
    let requests = server.requests();
    assert!(
        requests[before..].iter().any(|request| {
            request.method == Method::PATCH
                && request.uri.contains("/nodes/node-cond/status")
                && request.uri.contains("fieldManager=kubectl-drain")
        }),
        "expected status PATCH with kubectl-drain field manager"
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_uncordon(
        &ctx,
        &UncordonArgs {
            node: "node-cond".to_owned(),
            dry_run: kctl_cmd_core::DryRunMode::None,
            ..UncordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("uncordon conditions");
    let node = mock.stored_doc("", "nodes", None, "node-cond");
    assert_eq!(
        node_condition(&node, "DrainConditionTest"),
        Some(("True".to_owned(), "Kept".to_owned()))
    );
    assert_eq!(
        node_condition(&node, "DrainInProgress"),
        Some(("False".to_owned(), "KubectlUncordoned".to_owned()))
    );
    assert_eq!(
        node_condition(&node, "Drained"),
        Some(("False".to_owned(), "KubectlUncordoned".to_owned()))
    );
    let requests = server.requests();
    assert!(
        requests[before..].iter().any(|request| {
            request.method == Method::PATCH
                && request.uri.contains("/nodes/node-cond/status")
                && request.uri.contains("fieldManager=kubectl-drain")
        }),
        "expected status PATCH on uncordon"
    );
}

#[tokio::test]
async fn drain_skip_wait_timeout_prints_evicting_pod_line() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-skip","uid":"n-skip"},"spec":{"unschedulable":false}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"test-pod-1","namespace":"default","deletionTimestamp":"2020-01-01T00:00:00Z","ownerReferences":[{"kind":"ReplicaSet","name":"rs","uid":"rs-uid"}]},"spec":{"nodeName":"node-skip","containers":[{"name":"app","image":"app:1"}]},"status":{"phase":"Running"}}"#,
    );
    let mut out = Vec::new();
    run_drain(
        &ctx,
        &DrainArgs {
            node: "node-skip".to_owned(),
            skip_wait_for_delete_timeout_secs: 1,
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect("drain skip wait");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("evicting pod default/test-pod-1"), "{text}");
    assert!(!mock.contains("", "pods", Some("default"), "test-pod-1"));
}

#[tokio::test]
async fn drain_selector_chunk_size_and_usage_errors() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-drain-a","uid":"n-da","labels":{"test":"drain"}},"spec":{"unschedulable":false}}"#,
    );
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-drain-b","uid":"n-db","labels":{"test":"other"}},"spec":{"unschedulable":false}}"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"drain-pod","namespace":"default","ownerReferences":[{"kind":"ReplicaSet","name":"rs","uid":"rs-uid"}]},"spec":{"nodeName":"node-drain-a","containers":[{"name":"app","image":"app:1"}]},"status":{"phase":"Running"}}"#,
    );

    let mut out = Vec::new();
    let error = run_drain(
        &ctx,
        &DrainArgs {
            node: "node-drain-a".to_owned(),
            selector: Some("test=drain".to_owned()),
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("node plus selector rejected");
    assert!(
        error
            .to_string()
            .contains("cannot specify both a node name and a --selector"),
        "{error}"
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_drain(
        &ctx,
        &DrainArgs {
            selector: Some("test=drain".to_owned()),
            chunk_size: Some(1),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            ..DrainArgs::default()
        },
        &mut out,
    )
    .await
    .expect("drain by selector");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("evicting pod default/drain-pod"),
        "missing evicting line: {text}"
    );
    let gets: Vec<String> = server.requests()[before..]
        .iter()
        .filter(|request| request.method == Method::GET)
        .map(|request| request.uri.clone())
        .collect();
    assert!(
        gets.iter().any(|uri| {
            uri.contains("/nodes")
                && uri.contains("labelSelector=test%3Ddrain")
                && uri.contains("limit=1")
        }),
        "nodes list should include selector and limit=1: {gets:?}"
    );
    assert!(
        gets.iter().any(|uri| {
            uri.contains("/pods")
                && uri.contains("fieldSelector=spec.nodeName%3Dnode-drain-a")
                && uri.contains("limit=1")
        }),
        "pods list should include node selector and limit=1: {gets:?}"
    );
    assert!(
        server.requests()[before..]
            .iter()
            .all(|request| request.method != Method::POST),
        "client dry run must not POST eviction"
    );
    assert!(mock.contains("", "pods", Some("default"), "drain-pod"));
}

#[tokio::test]
async fn cordon_selector_errors_and_label_matching() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"cordon-a","uid":"n-ca","labels":{"test":"label"}},"spec":{"unschedulable":false}}"#,
    );
    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"cordon-b","uid":"n-cb","labels":{"test":"other"}},"spec":{"unschedulable":false}}"#,
    );

    let mut out = Vec::new();
    let error = run_cordon(&ctx, &CordonArgs::default(), &mut out)
        .await
        .expect_err("cordon requires node or selector");
    assert!(error.to_string().contains("USAGE: cordon NODE"), "{error}");

    let mut out = Vec::new();
    let error = run_cordon(
        &ctx,
        &CordonArgs {
            selector: Some(String::new()),
            ..CordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("empty selector rejected");
    assert!(
        error
            .to_string()
            .contains("must provide one or more resources"),
        "{error}"
    );

    let mut out = Vec::new();
    run_cordon(
        &ctx,
        &CordonArgs {
            selector: Some("test=label".to_owned()),
            ..CordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("cordon matching nodes");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("node/cordon-a cordoned"), "{text}");
    let node_a = mock.stored_doc("", "nodes", None, "cordon-a");
    assert_eq!(jbool(&node_a, &["spec", "unschedulable"]), Some(true));
    let node_b = mock.stored_doc("", "nodes", None, "cordon-b");
    assert_eq!(jbool(&node_b, &["spec", "unschedulable"]), Some(false));

    let before = server.requests().len();
    let mut out = Vec::new();
    run_cordon(
        &ctx,
        &CordonArgs {
            selector: Some("invalid=label".to_owned()),
            ..CordonArgs::default()
        },
        &mut out,
    )
    .await
    .expect("cordon no matching nodes");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.is_empty(), "expected no output, got {text}");
    assert!(
        server.requests()[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "no matching selector must not patch nodes"
    );
}

#[tokio::test]
async fn describe_pod_env_value_from_renders_upstream_strings() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{
          "apiVersion":"v1","kind":"Pod",
          "metadata":{"name":"env-test-pod","namespace":"default","uid":"env-uid"},
          "spec":{"nodeName":"node-env","containers":[{
            "name":"env","image":"busybox:1.36",
            "env":[
              {"name":"SECRET_VAR","valueFrom":{"secretKeyRef":{"name":"my-secret","key":"password"}}},
              {"name":"CONFIG_VAR","valueFrom":{"configMapKeyRef":{"name":"my-config","key":"config-key"}}},
              {"name":"TEST_CMD_3","valueFrom":{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.name"}}}
            ]
          }]},
          "status":{"phase":"Running"}
        }"#,
    );
    let mut out = Vec::new();
    run_describe(
        &ctx,
        &DescribeArgs {
            resources: vec!["pod/env-test-pod".to_owned()],
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("describe pod env valueFrom");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("<set to the key 'password' in secret 'my-secret'>"),
        "{text}"
    );
    assert!(
        text.contains("<set to the key 'config-key' of config map 'my-config'>"),
        "{text}"
    );
    assert!(text.contains("env-test-pod (v1:metadata.name)"), "{text}");
}

#[tokio::test]
async fn set_image_rejects_missing_container_and_supports_local_manifest() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"img-d","namespace":"default"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"img"}},"template":{"metadata":{"labels":{"app":"img"}},"spec":{"containers":[{"name":"web","image":"nginx:1.24"},{"name":"sidecar","image":"busybox:1.36"}]}}}}"#,
    );

    let mut out = Vec::new();
    let error = run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Image {
                updates: vec!["missing=nginx:1.25".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "img-d".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("missing container rejected");
    assert!(
        error
            .to_string()
            .contains("unable to find container named \"missing\""),
        "{error}"
    );

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Image {
                updates: vec!["*=nginx:1.26".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "img-d".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("wildcard set image");
    let dep = mock.stored_doc("apps", "deployments", Some("default"), "img-d");
    let containers = jnode(&dep, &["spec", "template", "spec", "containers"]).unwrap();
    let items = dep.array(containers).unwrap();
    assert_eq!(jstr_pod(&dep, items[0], "image"), Some("nginx:1.26"));
    assert_eq!(jstr_pod(&dep, items[1], "image"), Some("nginx:1.26"));

    let manifest = write_manifest(
        "set-image-local.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: local-d\n  namespace: default\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: local\n  template:\n    metadata:\n      labels:\n        app: local\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.24\n",
    );
    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Image {
                updates: vec!["web=nginx:1.25".to_owned()],
            }),
            filename: Some(manifest.clone()),
            local: true,
            output: Some("yaml".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("local set image manifest");
    if let Err(_error) = fs::remove_file(&manifest) {}
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("image: nginx:1.25"), "{text}");
    assert!(!text.contains("nginx:1.24"), "{text}");
    assert!(
        server.requests()[before..]
            .iter()
            .all(|request| request.method != Method::PATCH
                && request.method != Method::PUT
                && request.method != Method::POST),
        "local manifest update must not mutate the server"
    );
}

fn write_editor_script(tag: &str, body: &str) -> PathBuf {
    let path = temp_path(tag);
    fs::write(&path, body).expect("write editor script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&path).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod");
    }
    path
}

#[tokio::test]
async fn expose_infers_ports_from_deployment_service_and_rejects_missing() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"infer-dep","namespace":"default","labels":{"app":"infer"}},"spec":{"selector":{"matchLabels":{"app":"infer"}},"template":{"metadata":{"labels":{"app":"infer"}},"spec":{"containers":[{"name":"web","image":"nginx","ports":[{"containerPort":80,"protocol":"TCP","name":"http"},{"containerPort":443,"protocol":"TCP","name":"https"}]}]}}}}"#,
    );
    let mut out = Vec::new();
    run_expose(
        &ctx,
        &ExposeArgs {
            resource: "deployment".to_owned(),
            name: "infer-dep".to_owned(),
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("expose deployment inferred ports");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("service/infer-dep exposed"), "{text}");
    let svc = mock.stored_doc("", "services", Some("default"), "infer-dep");
    assert_eq!(jstr(&svc, &["spec", "selector", "app"]), Some("infer"));
    assert_eq!(jstr(&svc, &["metadata", "labels", "app"]), Some("infer"));
    let ports = jnode(&svc, &["spec", "ports"]).unwrap();
    let items = svc.array(ports).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        jstr_pod(&svc, items[0], "name"),
        Some("port-1"),
        "{}",
        doc_json(&svc)
    );
    assert_eq!(
        svc.get_field(items[0], "port")
            .and_then(|id| svc.as_i64(id)),
        Some(80)
    );
    assert_eq!(
        svc.get_field(items[0], "targetPort")
            .and_then(|id| svc.as_i64(id)),
        Some(80)
    );
    assert_eq!(jstr_pod(&svc, items[1], "name"), Some("port-2"));
    assert_eq!(
        svc.get_field(items[1], "port")
            .and_then(|id| svc.as_i64(id)),
        Some(443)
    );
    assert_eq!(jstr_pod(&svc, items[0], "protocol"), Some("TCP"));

    let mut out = Vec::new();
    run_expose(
        &ctx,
        &ExposeArgs {
            resource: "deployment".to_owned(),
            name: "infer-dep".to_owned(),
            ports: vec![80, 443],
            service_name: Some("infer-explicit".to_owned()),
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("expose comma-separated ports");
    let svc = mock.stored_doc("", "services", Some("default"), "infer-explicit");
    let ports = jnode(&svc, &["spec", "ports"]).unwrap();
    let items = svc.array(ports).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(jstr_pod(&svc, items[0], "name"), Some("port-1"));
    assert_eq!(jstr_pod(&svc, items[1], "name"), Some("port-2"));

    mock.seed(
        "",
        "services",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"front-svc","namespace":"default"},"spec":{"selector":{"app":"infer"},"ports":[{"name":"http","port":80,"targetPort":8080,"protocol":"TCP"}]}}"#,
    );
    let mut out = Vec::new();
    run_expose(
        &ctx,
        &ExposeArgs {
            resource: "service".to_owned(),
            name: "front-svc".to_owned(),
            service_name: Some("front-copy".to_owned()),
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect("expose service inferred port");
    let svc = mock.stored_doc("", "services", Some("default"), "front-copy");
    let ports = jnode(&svc, &["spec", "ports"]).unwrap();
    let items = svc.array(ports).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(
        svc.get_field(items[0], "port")
            .and_then(|id| svc.as_i64(id)),
        Some(80)
    );
    assert_eq!(
        svc.get_field(items[0], "targetPort")
            .and_then(|id| svc.as_i64(id)),
        Some(8080)
    );
    assert_eq!(jstr_pod(&svc, items[0], "name"), Some("http"));
    assert_eq!(jstr_pod(&svc, items[0], "protocol"), Some("TCP"));

    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"no-port-dep","namespace":"default"},"spec":{"selector":{"matchLabels":{"app":"none"}},"template":{"metadata":{"labels":{"app":"none"}},"spec":{"containers":[{"name":"web","image":"nginx"}]}}}}"#,
    );
    let mut out = Vec::new();
    let error = run_expose(
        &ctx,
        &ExposeArgs {
            resource: "deployment".to_owned(),
            name: "no-port-dep".to_owned(),
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("missing inferred port");
    assert!(
        error
            .to_string()
            .contains("couldn't find port via --port flag or introspection"),
        "{error}"
    );

    mock.seed(
        "",
        "nodes",
        None,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-expose"}}"#,
    );
    let mut out = Vec::new();
    let error = run_expose(
        &ctx,
        &ExposeArgs {
            resource: "node".to_owned(),
            name: "node-expose".to_owned(),
            port: 80,
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("unsupported expose kind");
    assert!(error.to_string().contains("cannot expose"), "{error}");
}

#[tokio::test]
async fn edit_windows_line_endings_controls_crlf() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "configmaps",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"edit-crlf","namespace":"default"},"data":{"key":"value"}}"#,
    );
    let script = write_editor_script("editor-capture.sh", "#!/bin/sh\ncp \"$2\" \"$1\"\n");
    let script_arg = script.to_string_lossy().into_owned();
    let capture_crlf = temp_path("edit-capture-crlf.yaml");
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "configmap".to_owned(),
            name: "edit-crlf".to_owned(),
            editor: Some(vec![
                script_arg.clone(),
                capture_crlf.to_string_lossy().into_owned(),
            ]),
            windows_line_endings: true,
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit with CRLF");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Edit cancelled, no changes made."), "{text}");
    let crlf_bytes = fs::read(&capture_crlf).expect("read crlf capture");
    assert!(
        crlf_bytes.windows(2).any(|window| window == b"\r\n"),
        "expected CRLF temp file, got {:?}",
        String::from_utf8_lossy(&crlf_bytes)
    );
    assert!(
        !crlf_bytes
            .iter()
            .enumerate()
            .any(|(index, byte)| *byte == b'\n'
                && (index == 0 || crlf_bytes.get(index - 1) != Some(&b'\r'))),
        "expected every LF to be preceded by CR"
    );

    let capture_lf = temp_path("edit-capture-lf.yaml");
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "configmap".to_owned(),
            name: "edit-crlf".to_owned(),
            editor: Some(vec![script_arg, capture_lf.to_string_lossy().into_owned()]),
            windows_line_endings: false,
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit with LF");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Edit cancelled, no changes made."), "{text}");
    let lf_bytes = fs::read(&capture_lf).expect("read lf capture");
    assert!(lf_bytes.contains(&b'\n'));
    assert!(!lf_bytes.contains(&b'\r'));
    if let Err(_error) = fs::remove_file(&script) {}
    if let Err(_error) = fs::remove_file(&capture_crlf) {}
    if let Err(_error) = fs::remove_file(&capture_lf) {}
}

#[tokio::test]
async fn edit_namespace_collection_renders_list_and_patches_changed_items() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "namespaces",
        None,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}"#,
    );
    mock.seed(
        "",
        "namespaces",
        None,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"kube-system"}}"#,
    );
    let capture_script =
        write_editor_script("editor-capture-list.sh", "#!/bin/sh\ncp \"$2\" \"$1\"\n");
    let capture = temp_path("edit-ns-list.yaml");
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "namespace".to_owned(),
            editor: Some(vec![
                capture_script.to_string_lossy().into_owned(),
                capture.to_string_lossy().into_owned(),
            ]),
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit namespaces list");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Edit cancelled, no changes made."), "{text}");
    let captured = fs::read_to_string(&capture).expect("read captured list");
    assert!(captured.contains("kind: List"), "{captured}");
    assert!(captured.contains("apiVersion: v1"), "{captured}");
    assert!(captured.contains("items:"), "{captured}");
    assert!(captured.contains("name: default"), "{captured}");
    assert!(captured.contains("name: kube-system"), "{captured}");

    mock.seed(
        "",
        "configmaps",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"list-cm-a","namespace":"default"},"data":{"key":"old"}}"#,
    );
    mock.seed(
        "",
        "configmaps",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"list-cm-b","namespace":"default"},"data":{"key":"old"}}"#,
    );
    let sed_script = write_editor_script(
        "editor-sed-list.sh",
        "#!/bin/sh\nsed -i 's/old/new/g' \"$1\"\n",
    );
    let mut out = Vec::new();
    run_edit(
        &ctx,
        &EditArgs {
            resource: "configmap".to_owned(),
            editor: Some(vec![sed_script.to_string_lossy().into_owned()]),
            output_patch: true,
            ..EditArgs::default()
        },
        &mut out,
    )
    .await
    .expect("edit configmaps list");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Patch:"), "{text}");
    assert!(text.contains("configmap/list-cm-a edited"), "{text}");
    assert!(text.contains("configmap/list-cm-b edited"), "{text}");
    let cm_a = mock.stored_doc("", "configmaps", Some("default"), "list-cm-a");
    let cm_b = mock.stored_doc("", "configmaps", Some("default"), "list-cm-b");
    assert_eq!(jstr(&cm_a, &["data", "key"]), Some("new"));
    assert_eq!(jstr(&cm_b, &["data", "key"]), Some("new"));
    if let Err(_error) = fs::remove_file(&capture_script) {}
    if let Err(_error) = fs::remove_file(&capture) {}
    if let Err(_error) = fs::remove_file(&sed_script) {}
}

#[tokio::test]
async fn events_watch_request_timeout_exits_cleanly() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind watch server");
    let addr = listener.local_addr().expect("watch server addr");
    let _handle = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for _ in 0..2 {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 4096];
            let Ok(count) = socket.read(&mut buf) else {
                return;
            };
            let request = String::from_utf8_lossy(buf.get(..count).unwrap_or(&[])).into_owned();
            if request.contains("watch=true") {
                if socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1048576\r\n\r\n",
                    )
                    .is_err()
                {
                    return;
                }
                if socket.flush().is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_secs(3));
                return;
            }
            let body = r#"{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":"7"},"items":[{"apiVersion":"v1","kind":"Event","metadata":{"name":"ev","namespace":"default"},"involvedObject":{"kind":"CronJob","apiVersion":"batch/v1","name":"pi"},"type":"Warning","reason":"InvalidSchedule","message":"bad schedule","lastTimestamp":"2026-01-01T00:00:00Z"}]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            if socket.write_all(response.as_bytes()).is_err() {
                return;
            }
            if socket.flush().is_err() {
                return;
            }
        }
    });
    let client = KubeClient::from_config(
        ResolvedClientConfig {
            server: format!("http://{addr}"),
            namespace: "default".to_owned(),
            ..ResolvedClientConfig::default()
        },
        ClientOptions::default(),
    )
    .expect("watch client");
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        RestMapper::builtin_offline(),
        "default",
    )
    .with_request_timeout_secs(Some(1));
    let mut out = Vec::new();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        run_events(
            &ctx,
            &EventsArgs {
                for_object: Some("CronJob/pi".to_owned()),
                watch: true,
                ..EventsArgs::default()
            },
            &mut out,
        ),
    )
    .await
    .expect("events --watch must exit after request timeout");
    assert!(
        result.is_ok(),
        "watch timeout must exit cleanly: {result:?}"
    );
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("InvalidSchedule"), "{text}");
    assert!(text.contains("CronJob/pi"), "{text}");
}

#[tokio::test]
async fn events_formats_headers_multiline_and_qualified_for_filters() {
    let (_server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"ev-cron","namespace":"default"},"involvedObject":{"kind":"CronJob","apiVersion":"batch/v1","name":"pi"},"type":"Warning","reason":"InvalidSchedule","message":"bad schedule\nsecond line","lastTimestamp":"2026-12-17T09:00:00Z"}"#,
    );
    mock.seed(
        "",
        "events",
        Some("default"),
        r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"ev-multiline","namespace":"default"},"involvedObject":{"kind":"Pod","apiVersion":"v1","name":"multiline"},"type":"Warning","reason":"Unhealthy","message":"Readiness probe failed: first line\nsecond line","lastTimestamp":"2026-12-17T09:05:00Z"}"#,
    );
    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            for_object: Some("Cronjob.v1.batch/pi".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events qualified for");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("InvalidSchedule"), "{text}");
    assert!(text.contains("CronJob/pi"), "{text}");
    assert!(text.contains("bad schedule..."), "{text}");
    assert!(!text.contains("second line"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            for_object: Some("Cronjob.v1.example.com/pi".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events other group for");
    let text = String::from_utf8(out).expect("utf8");
    assert!(!text.contains("InvalidSchedule"), "{text}");
    assert!(!text.contains("CronJob/pi"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            for_object: Some("Pod/multiline".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events multiline");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("Readiness probe failed: first line..."),
        "{text}"
    );
    assert!(!text.contains("second line"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            no_headers: true,
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events no headers");
    let text = String::from_utf8(out).expect("utf8");
    assert!(!text.contains("LAST SEEN"), "{text}");
    assert!(text.contains("InvalidSchedule"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            all_namespaces: true,
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events all namespaces");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("NAMESPACE"), "{text}");
    assert!(text.contains("default"), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            for_object: Some("CronJob/pi".to_owned()),
            output: Some("json".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events json");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("\"reason\": \"InvalidSchedule\""), "{text}");
    assert!(text.contains("\"kind\": \"CronJob\""), "{text}");
    assert!(text.contains("\"name\": \"pi\""), "{text}");

    let mut out = Vec::new();
    run_events(
        &ctx,
        &EventsArgs {
            for_object: Some("CronJob/pi".to_owned()),
            output: Some("yaml".to_owned()),
            ..EventsArgs::default()
        },
        &mut out,
    )
    .await
    .expect("events yaml");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("reason: InvalidSchedule"), "{text}");
    assert!(text.contains("kind: CronJob"), "{text}");
    assert!(text.contains("name: pi"), "{text}");
}

fn deployment_containers(doc: &DynDoc) -> Vec<NodeId> {
    jnode(doc, &["spec", "template", "spec", "containers"])
        .and_then(|id| doc.array(id))
        .map(<[NodeId]>::to_vec)
        .unwrap_or_default()
}

fn deployment_container_by_name(doc: &DynDoc, name: &str) -> Option<NodeId> {
    deployment_containers(doc)
        .into_iter()
        .find(|node| jstr_pod(doc, *node, "name") == Some(name))
}

fn container_resource<'a>(
    doc: &'a DynDoc,
    container: NodeId,
    section: &str,
    key: &str,
) -> Option<&'a str> {
    let resources = doc.get_field(container, "resources")?;
    let map = doc.get_field(resources, section)?;
    let value = doc.get_field(map, key)?;
    doc.as_str(value)
}

#[tokio::test]
async fn describe_from_filenames_recursive_continues_past_missing_kind() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{
          "apiVersion":"v1","kind":"Pod",
          "metadata":{"name":"busybox0","namespace":"default","uid":"uid-b0","labels":{"app":"busybox0"}},
          "spec":{"containers":[{"name":"busybox","image":"busybox:live"}]},
          "status":{"phase":"Running"}
        }"#,
    );
    mock.seed(
        "",
        "pods",
        Some("default"),
        r#"{
          "apiVersion":"v1","kind":"Pod",
          "metadata":{"name":"busybox1","namespace":"default","uid":"uid-b1","labels":{"app":"busybox1"}},
          "spec":{"containers":[{"name":"busybox","image":"busybox:live1"}]},
          "status":{"phase":"Running"}
        }"#,
    );
    let dir = temp_path("describe-recursive");
    let nested = dir.join("nested");
    fs::create_dir_all(&nested).expect("create recursive describe dir");
    fs::write(
        dir.join("a-broken.yaml"),
        "apiVersion: v1\nmetadata:\n  name: busybox2\n",
    )
    .expect("write broken manifest");
    fs::write(
        dir.join("busybox0.yaml"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: busybox0\n  namespace: default\nspec:\n  containers:\n  - name: busybox\n    image: busybox:manifest\n",
    )
    .expect("write busybox0 manifest");
    fs::write(
        nested.join("busybox1.yaml"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: busybox1\n  namespace: default\nspec:\n  containers:\n  - name: busybox\n    image: busybox:manifest1\n",
    )
    .expect("write busybox1 manifest");
    let mut out = Vec::new();
    let error = run_describe(
        &ctx,
        &DescribeArgs {
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..DescribeArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("missing kind must fail the command");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("app=busybox0"), "{text}");
    assert!(text.contains("app=busybox1"), "{text}");
    assert!(!text.contains("busybox2"), "{text}");
    assert!(text.contains("busybox:live"), "{text}");
    assert!(!text.contains("busybox:manifest"), "{text}");
    let requests = server.requests();
    assert!(
        requests.iter().any(|request| {
            request.method == Method::GET && request.uri.contains("/pods/busybox0")
        }),
        "{requests:?}"
    );
    assert!(
        requests.iter().any(|request| {
            request.method == Method::GET && request.uri.contains("/pods/busybox1")
        }),
        "{requests:?}"
    );
    fs::remove_dir_all(&dir).expect("remove recursive describe dir");
}

const RESOURCE_DEPLOYMENT_MANIFEST: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: nginx-deployment-resources\n  namespace: default\nspec:\n  replicas: 3\n  selector:\n    matchLabels:\n      name: nginx\n  template:\n    metadata:\n      labels:\n        name: nginx\n    spec:\n      containers:\n      - name: nginx\n        image: registry.k8s.io/nginx:test-cmd\n      - name: perl\n        image: registry.k8s.io/perl\n";

#[tokio::test]
async fn set_resources_local_manifest_and_dry_run_missing_object() {
    let (server, _mock, ctx) = harness().await;
    let manifest = write_manifest("set-resources-local.yaml", RESOURCE_DEPLOYMENT_MANIFEST);
    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=300m,memory=128Mi".to_owned()],
                requests: vec!["cpu=300m".to_owned()],
            }),
            containers: vec!["perl".to_owned()],
            filename: Some(manifest.clone()),
            local: true,
            output: Some("yaml".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set resources local manifest");
    assert!(
        server.requests()[before..].is_empty(),
        "local set resources must not call the API server"
    );
    let text = String::from_utf8(out).expect("utf8");
    let doc = parse_yaml(&text, YamlLimits::default()).expect("parse local resources output");
    let perl = deployment_container_by_name(&doc, "perl").expect("perl container");
    assert_eq!(
        container_resource(&doc, perl, "limits", "cpu"),
        Some("300m")
    );
    assert_eq!(
        container_resource(&doc, perl, "limits", "memory"),
        Some("128Mi")
    );
    assert_eq!(
        container_resource(&doc, perl, "requests", "cpu"),
        Some("300m")
    );
    let nginx = deployment_container_by_name(&doc, "nginx").expect("nginx container");
    assert_eq!(container_resource(&doc, nginx, "limits", "cpu"), None);
    assert_eq!(container_resource(&doc, nginx, "requests", "cpu"), None);

    let before = server.requests().len();
    let mut out = Vec::new();
    let error = run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=300m".to_owned()],
                requests: vec!["cpu=300m".to_owned()],
            }),
            containers: vec!["perl".to_owned()],
            filename: Some(manifest.clone()),
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("yaml".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("dry-run=client without --local must fetch the live deployment");
    let message = error.to_string();
    assert!(
        message.contains("not found") || message.contains("NotFound"),
        "{message}"
    );
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .any(|request| request.method == Method::GET),
        "non-local dry-run=client must GET the live object"
    );
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "missing object dry-run must not PATCH"
    );

    let error = run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=300m".to_owned()],
                requests: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "nginx-deployment-resources".to_owned(),
            local: true,
            output: Some("yaml".to_owned()),
            ..SetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("--local without -f must fail");
    assert!(error.to_string().contains("--local"), "{error}");
    if let Err(_error) = fs::remove_file(&manifest) {}
}

#[tokio::test]
async fn set_resources_live_deployment_matches_run_rc_tests() {
    let (server, mock, ctx) = harness().await;
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        r#"{
          "apiVersion":"apps/v1","kind":"Deployment",
          "metadata":{"name":"nginx-deployment-resources","namespace":"default"},
          "spec":{
            "replicas":3,
            "selector":{"matchLabels":{"name":"nginx"}},
            "template":{"metadata":{"labels":{"name":"nginx"}},"spec":{"containers":[
              {"name":"nginx","image":"registry.k8s.io/nginx:test-cmd"},
              {"name":"perl","image":"registry.k8s.io/perl"}
            ]}}
          }
        }"#,
    );
    let manifest = write_manifest("set-resources-live.yaml", RESOURCE_DEPLOYMENT_MANIFEST);

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=100m,memory=128Mi".to_owned()],
                requests: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "nginx-deployment-resources".to_owned(),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set resources all containers");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("deployment/nginx-deployment-resources resources updated"),
        "{text}"
    );
    let dep = mock.stored_doc(
        "apps",
        "deployments",
        Some("default"),
        "nginx-deployment-resources",
    );
    for name in ["nginx", "perl"] {
        let container = deployment_container_by_name(&dep, name).expect("container");
        assert_eq!(
            container_resource(&dep, container, "limits", "cpu"),
            Some("100m"),
            "{name}"
        );
        assert_eq!(
            container_resource(&dep, container, "limits", "memory"),
            Some("128Mi"),
            "{name}"
        );
    }

    let error = run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=100m".to_owned()],
                requests: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "nginx-deployment-resources".to_owned(),
            containers: vec!["redis".to_owned()],
            ..SetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("missing container must fail");
    assert!(
        error.to_string().contains("no matching containers found"),
        "{error}"
    );

    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=200m".to_owned()],
                requests: Vec::new(),
            }),
            resource: "deployment".to_owned(),
            name: "nginx-deployment-resources".to_owned(),
            containers: vec!["nginx".to_owned()],
            ..SetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("set resources specific container");
    let dep = mock.stored_doc(
        "apps",
        "deployments",
        Some("default"),
        "nginx-deployment-resources",
    );
    let nginx = deployment_container_by_name(&dep, "nginx").expect("nginx container");
    let perl = deployment_container_by_name(&dep, "perl").expect("perl container");
    assert_eq!(
        container_resource(&dep, nginx, "limits", "cpu"),
        Some("200m")
    );
    assert_eq!(
        container_resource(&dep, nginx, "limits", "memory"),
        Some("128Mi")
    );
    assert_eq!(
        container_resource(&dep, perl, "limits", "cpu"),
        Some("100m")
    );

    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=300m".to_owned()],
                requests: vec!["cpu=300m".to_owned()],
            }),
            containers: vec!["perl".to_owned()],
            filename: Some(manifest.clone()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set resources manifest against live deployment");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("deployment/nginx-deployment-resources resources updated"),
        "{text}"
    );
    let dep = mock.stored_doc(
        "apps",
        "deployments",
        Some("default"),
        "nginx-deployment-resources",
    );
    let nginx = deployment_container_by_name(&dep, "nginx").expect("nginx container");
    let perl = deployment_container_by_name(&dep, "perl").expect("perl container");
    assert_eq!(
        container_resource(&dep, nginx, "limits", "cpu"),
        Some("200m")
    );
    assert_eq!(
        container_resource(&dep, perl, "limits", "cpu"),
        Some("300m")
    );
    assert_eq!(
        container_resource(&dep, perl, "requests", "cpu"),
        Some("300m")
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=400m".to_owned()],
                requests: vec!["cpu=400m".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "nginx-deployment-resources".to_owned(),
            containers: vec!["perl".to_owned()],
            dry_run: kctl_cmd_core::DryRunMode::Client,
            output: Some("yaml".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set resources client dry run");
    let text = String::from_utf8(out).expect("utf8");
    let doc = parse_yaml(&text, YamlLimits::default()).expect("parse dry-run output");
    let perl = deployment_container_by_name(&doc, "perl").expect("perl container");
    assert_eq!(
        container_resource(&doc, perl, "limits", "cpu"),
        Some("400m")
    );
    assert_eq!(
        container_resource(&doc, perl, "requests", "cpu"),
        Some("400m")
    );
    let requests = server.requests();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method != Method::PATCH),
        "client dry run must not PATCH"
    );
    let dep = mock.stored_doc(
        "apps",
        "deployments",
        Some("default"),
        "nginx-deployment-resources",
    );
    let perl = deployment_container_by_name(&dep, "perl").expect("perl container");
    assert_eq!(
        container_resource(&dep, perl, "limits", "cpu"),
        Some("300m")
    );

    let before = server.requests().len();
    let mut out = Vec::new();
    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: vec!["cpu=400m".to_owned()],
                requests: vec!["cpu=400m".to_owned()],
            }),
            resource: "deployment".to_owned(),
            name: "nginx-deployment-resources".to_owned(),
            containers: vec!["perl".to_owned()],
            dry_run: kctl_cmd_core::DryRunMode::Server,
            output: Some("yaml".to_owned()),
            ..SetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("set resources server dry run");
    let text = String::from_utf8(out).expect("utf8");
    let doc = parse_yaml(&text, YamlLimits::default()).expect("parse server dry-run output");
    let perl = deployment_container_by_name(&doc, "perl").expect("perl container");
    assert_eq!(
        container_resource(&doc, perl, "limits", "cpu"),
        Some("400m")
    );
    let requests = server.requests();
    assert!(
        requests[before..].iter().any(|request| {
            request.method == Method::PATCH && request.uri.contains("dryRun=All")
        }),
        "server dry run must PATCH with dryRun=All"
    );
    let dep = mock.stored_doc(
        "apps",
        "deployments",
        Some("default"),
        "nginx-deployment-resources",
    );
    let perl = deployment_container_by_name(&dep, "perl").expect("perl container");
    assert_eq!(
        container_resource(&dep, perl, "limits", "cpu"),
        Some("300m")
    );

    run_set(
        &ctx,
        &SetArgs {
            action: Some(SetAction::Resources {
                limits: Vec::new(),
                requests: Vec::new(),
            }),
            limits: Some("cpu=250m".to_owned()),
            containers: vec!["nginx".to_owned()],
            resource: "deployment".to_owned(),
            name: "nginx-deployment-resources".to_owned(),
            ..SetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("set resources top-level limits field");
    let dep = mock.stored_doc(
        "apps",
        "deployments",
        Some("default"),
        "nginx-deployment-resources",
    );
    let nginx = deployment_container_by_name(&dep, "nginx").expect("nginx container");
    assert_eq!(
        container_resource(&dep, nginx, "limits", "cpu"),
        Some("250m")
    );

    if let Err(_error) = fs::remove_file(&manifest) {}
}

const RC_MANIFEST_0: &str = "apiVersion: v1\nkind: ReplicationController\nmetadata:\n  name: busybox0\n  namespace: default\nspec:\n  replicas: 1\n  selector:\n    app: busybox0\n  template:\n    metadata:\n      labels:\n        app: busybox0\n    spec:\n      containers:\n      - name: busybox\n        image: busybox\n";
const RC_MANIFEST_1: &str = "apiVersion: v1\nkind: ReplicationController\nmetadata:\n  name: busybox1\n  namespace: default\nspec:\n  replicas: 1\n  selector:\n    app: busybox1\n  template:\n    metadata:\n      labels:\n        app: busybox1\n    spec:\n      containers:\n      - name: busybox\n        image: busybox\n";
const BROKEN_RC_MANIFEST: &str = "apiVersion: v1\nind: ReplicationController\nmetadata:\n  name: busybox2\n  namespace: default\n";

fn seed_replication_controller(mock: &MockServer, name: &str) {
    mock.seed(
        "",
        "replicationcontrollers",
        Some("default"),
        &format!(
            r#"{{"apiVersion":"v1","kind":"ReplicationController","metadata":{{"name":"{name}","namespace":"default"}},"spec":{{"replicas":1,"selector":{{"app":"{name}"}},"template":{{"metadata":{{"labels":{{"app":"{name}"}}}},"spec":{{"containers":[{{"name":"busybox","image":"busybox"}}]}}}}}}}}"#
        ),
    );
}

#[tokio::test]
async fn scale_and_autoscale_recursive_manifests_continue_past_missing_kind() {
    let (_server, mock, ctx) = harness().await;
    seed_replication_controller(&mock, "busybox0");
    seed_replication_controller(&mock, "busybox1");
    let dir = temp_path("recursive-rc-scale");
    write_tree_file(&dir, "busybox.yaml", RC_MANIFEST_0);
    write_tree_file(&dir, "rc/busybox.yaml", RC_MANIFEST_1);
    write_tree_file(&dir, "rc/busybox-broken.yaml", BROKEN_RC_MANIFEST);

    let mut out = Vec::new();
    let error = run_scale(
        &ctx,
        &ScaleArgs {
            replicas: 2,
            current_replicas: Some(1),
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..ScaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("scale recursive reports malformed doc");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    for name in ["busybox0", "busybox1"] {
        let rc = mock.stored_doc("", "replicationcontrollers", Some("default"), name);
        assert_eq!(jint(&rc, &["spec", "replicas"]), Some(2));
    }

    let mut out = Vec::new();
    let error = run_autoscale(
        &ctx,
        &AutoscaleArgs {
            min: 1,
            max: 2,
            cpu_percent: Some(80),
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..AutoscaleArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("autoscale recursive reports malformed doc");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    for name in ["busybox0", "busybox1"] {
        let hpa = mock.stored_doc(
            "autoscaling",
            "horizontalpodautoscalers",
            Some("default"),
            name,
        );
        assert_eq!(jint(&hpa, &["spec", "minReplicas"]), Some(1));
        assert_eq!(jint(&hpa, &["spec", "maxReplicas"]), Some(2));
        assert_eq!(jstr(&hpa, &["spec", "scaleTargetRef", "name"]), Some(name));
    }
    if let Err(_error) = fs::remove_dir_all(&dir) {}
}

#[tokio::test]
async fn expose_recursive_manifests_continue_past_missing_kind() {
    let (_server, mock, ctx) = harness().await;
    let dir = temp_path("recursive-rc-expose");
    write_tree_file(&dir, "busybox.yaml", RC_MANIFEST_0);
    write_tree_file(&dir, "rc/busybox.yaml", RC_MANIFEST_1);
    write_tree_file(&dir, "rc/busybox-broken.yaml", BROKEN_RC_MANIFEST);

    let mut out = Vec::new();
    let error = run_expose(
        &ctx,
        &ExposeArgs {
            port: 80,
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..ExposeArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("expose recursive reports malformed doc");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    for name in ["busybox0", "busybox1"] {
        let svc = mock.stored_doc("", "services", Some("default"), name);
        assert_eq!(jstr(&svc, &["spec", "selector", "app"]), Some(name));
        let ports = jnode(&svc, &["spec", "ports"]).expect("service ports");
        let port = svc.array(ports).expect("ports array")[0];
        assert_eq!(
            svc.get_field(port, "port").and_then(|id| svc.as_i64(id)),
            Some(80)
        );
    }
    if let Err(_error) = fs::remove_dir_all(&dir) {}
}

fn deployment_manifest(name: &str, app: &str, uid: &str) -> String {
    format!(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n  namespace: default\n  uid: {uid}\n  generation: 1\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: {app}\n  template:\n    metadata:\n      labels:\n        app: {app}\n    spec:\n      containers:\n      - name: nginx\n        image: nginx:1.7.9\n"
    )
}

fn seed_waiting_deployment(mock: &MockServer, name: &str, app: &str) {
    mock.seed(
        "apps",
        "deployments",
        Some("default"),
        &format!(
            r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"{name}","namespace":"default","uid":"{app}-uid","generation":1}},"spec":{{"replicas":2,"selector":{{"matchLabels":{{"app":"{app}"}}}},"template":{{"metadata":{{"labels":{{"app":"{app}"}}}},"spec":{{"containers":[{{"name":"nginx","image":"nginx:1.7.9"}}]}}}}}}}}"#
        ),
    );
    mock.seed(
        "apps",
        "replicasets",
        Some("default"),
        &format!(
            r#"{{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{{"name":"{name}-rs","namespace":"default","labels":{{"app":"{app}"}},"annotations":{{"deployment.kubernetes.io/revision":"1","kubernetes.io/change-cause":"initial"}},"ownerReferences":[{{"kind":"Deployment","name":"{name}","uid":"{app}-uid"}}]}},"spec":{{"replicas":2,"template":{{"metadata":{{"labels":{{"app":"{app}"}}}},"spec":{{"containers":[{{"name":"nginx","image":"nginx:1.7.9"}}]}}}}}}}}"#
        ),
    );
}

#[tokio::test]
async fn rollout_recursive_manifests_continue_past_missing_kind() {
    let (_server, mock, ctx) = harness().await;
    seed_waiting_deployment(&mock, "nginx0-deployment", "nginx0");
    seed_waiting_deployment(&mock, "nginx1-deployment", "nginx1");
    let dir = temp_path("recursive-deployment-rollout");
    write_tree_file(
        &dir,
        "nginx.yaml",
        &deployment_manifest("nginx0-deployment", "nginx0", "nginx0-uid"),
    );
    write_tree_file(
        &dir,
        "deployment/nginx.yaml",
        &deployment_manifest("nginx1-deployment", "nginx1", "nginx1-uid"),
    );
    write_tree_file(
        &dir,
        "deployment/nginx-broken.yaml",
        "apiVersion: apps/v1\nind: Deployment\nmetadata:\n  name: nginx2-deployment\n  namespace: default\n",
    );

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            to_revision: Some(1),
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("undo recursive reports malformed doc");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    assert!(
        String::from_utf8(out)
            .unwrap_or_default()
            .contains("nginx0-deployment")
    );

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Pause,
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("pause recursive reports malformed doc");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    for name in ["nginx0-deployment", "nginx1-deployment"] {
        let dep = mock.stored_doc("apps", "deployments", Some("default"), name);
        assert_eq!(jbool(&dep, &["spec", "paused"]), Some(true));
    }

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Resume,
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("resume recursive reports malformed doc");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    for name in ["nginx0-deployment", "nginx1-deployment"] {
        let dep = mock.stored_doc("apps", "deployments", Some("default"), name);
        assert_eq!(jbool(&dep, &["spec", "paused"]), Some(false));
    }

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::History,
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("history recursive reports malformed doc");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    assert!(text.contains("nginx0-deployment"), "{text}");
    assert!(text.contains("nginx1-deployment"), "{text}");

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Status,
            timeout: Some(Duration::from_millis(60)),
            filename: Some(dir.join("deployment")),
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("status non-recursive reports malformed doc");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    assert!(
        text.contains("Waiting for deployment \"nginx1-deployment\" rollout to finish"),
        "{text}"
    );
    assert!(!text.contains("nginx0-deployment"), "{text}");

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Status,
            timeout: Some(Duration::from_millis(60)),
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("status recursive reports malformed doc");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    assert!(
        text.contains("Waiting for deployment \"nginx0-deployment\" rollout to finish"),
        "{text}"
    );
    assert!(
        text.contains("Waiting for deployment \"nginx1-deployment\" rollout to finish"),
        "{text}"
    );
    if let Err(_error) = fs::remove_dir_all(&dir) {}
}

#[tokio::test]
async fn rollout_recursive_replication_controllers_report_upstream_errors() {
    let (_server, _mock, ctx) = harness().await;
    let dir = temp_path("recursive-rc-rollout");
    write_tree_file(&dir, "busybox.yaml", RC_MANIFEST_0);
    write_tree_file(&dir, "rc/busybox.yaml", RC_MANIFEST_1);
    write_tree_file(&dir, "rc/busybox-broken.yaml", BROKEN_RC_MANIFEST);

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Undo,
            to_revision: Some(1),
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("undo rc recursive");
    let message = error.to_string();
    assert!(
        message.contains("no rollbacker has been implemented for \"ReplicationController\""),
        "{message}"
    );
    assert!(message.contains("Object 'Kind' is missing"), "{message}");

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Pause,
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("pause rc recursive");
    let message = error.to_string();
    assert!(
        message.contains("replicationcontrollers \"busybox0\" pausing is not supported"),
        "{message}"
    );
    assert!(
        message.contains("replicationcontrollers \"busybox1\" pausing is not supported"),
        "{message}"
    );
    assert!(message.contains("Object 'Kind' is missing"), "{message}");

    let mut out = Vec::new();
    let error = run_rollout(
        &ctx,
        &RolloutArgs {
            action: RolloutAction::Resume,
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..RolloutArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("resume rc recursive");
    let message = error.to_string();
    assert!(
        message.contains("replicationcontrollers \"busybox0\" resuming is not supported"),
        "{message}"
    );
    assert!(
        message.contains("replicationcontrollers \"busybox1\" resuming is not supported"),
        "{message}"
    );
    assert!(message.contains("Object 'Kind' is missing"), "{message}");
    if let Err(_error) = fs::remove_dir_all(&dir) {}
}

#[tokio::test]
async fn run_interactive_flags_emit_expected_container_fields() {
    let (_server, _mock, ctx) = harness().await;

    async fn run_container(
        ctx: &CommandContext,
        stdin: bool,
        tty: bool,
        leave_stdin_open: bool,
    ) -> (Option<bool>, Option<bool>, Option<bool>) {
        let mut out = Vec::new();
        run_run(
            ctx,
            &RunArgs {
                name: "shell".to_owned(),
                image: "busybox:1.36".to_owned(),
                dry_run: kctl_cmd_core::DryRunMode::Client,
                output: Some("json".to_owned()),
                stdin,
                tty,
                leave_stdin_open,
                ..RunArgs::default()
            },
            &mut out,
        )
        .await
        .expect("run dry-run json");
        let doc = parse_json(&out, ParseLimits::default()).expect("parse pod json");
        let spec = doc.get_field(doc.root(), "spec").expect("spec");
        let containers = doc
            .get_field(spec, "containers")
            .and_then(|id| doc.array(id))
            .expect("containers");
        let container = containers[0];
        let has_stdin = doc
            .get_field(container, "stdin")
            .and_then(|id| doc.as_bool(id));
        let has_stdin_once = doc
            .get_field(container, "stdinOnce")
            .and_then(|id| doc.as_bool(id));
        let has_tty = doc
            .get_field(container, "tty")
            .and_then(|id| doc.as_bool(id));
        (has_stdin, has_stdin_once, has_tty)
    }

    assert_eq!(
        run_container(&ctx, true, true, false).await,
        (Some(true), Some(true), Some(true))
    );
    assert_eq!(
        run_container(&ctx, true, false, true).await,
        (Some(true), None, None)
    );
    assert_eq!(
        run_container(&ctx, false, false, false).await,
        (None, None, None)
    );
}
