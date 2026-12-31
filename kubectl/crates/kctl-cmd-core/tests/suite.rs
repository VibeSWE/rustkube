//! End-to-end tests for `kctl-cmd-core` against a stateful local mock Kubernetes API server.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::uninlined_format_args,
    clippy::large_futures,
    clippy::large_stack_arrays
)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use kctl_cmd_core::manifest::{doc_namespace, doc_to_json_string, set_metadata_string};
use kctl_cmd_core::*;
use kctl_dyndoc::{DynDoc, DynNode, ParseLimits, ScratchBuf, parse_json};
use kctl_kubeconfig::load_from_paths;
use kctl_patch::{
    SmpSchemaLookup, apply_json_patch, apply_merge_patch, apply_strategic_merge_patch,
};
use kctl_yaml::YamlLimits;
use tokio::net::TcpListener;

const API_VERSIONS_JSON: &str = r#"{"kind":"APIVersions","versions":["v1"]}"#;
const API_GROUPS_JSON: &str = r#"{
  "kind":"APIGroupList",
  "groups":[
    {
      "name":"apps",
      "versions":[{"groupVersion":"apps/v1","version":"v1"}],
      "preferredVersion":{"groupVersion":"apps/v1","version":"v1"}
    },
    {
      "name":"batch",
      "versions":[{"groupVersion":"batch/v1","version":"v1"}],
      "preferredVersion":{"groupVersion":"batch/v1","version":"v1"}
    },
    {
      "name":"networking.k8s.io",
      "versions":[{"groupVersion":"networking.k8s.io/v1","version":"v1"}],
      "preferredVersion":{"groupVersion":"networking.k8s.io/v1","version":"v1"}
    },
    {
      "name":"rbac.authorization.k8s.io",
      "versions":[{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}],
      "preferredVersion":{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}
    },
    {
      "name":"authorization.k8s.io",
      "versions":[{"groupVersion":"authorization.k8s.io/v1","version":"v1"}],
      "preferredVersion":{"groupVersion":"authorization.k8s.io/v1","version":"v1"}
    },
    {
      "name":"policy",
      "versions":[{"groupVersion":"policy/v1","version":"v1"}],
      "preferredVersion":{"groupVersion":"policy/v1","version":"v1"}
    },
    {
      "name":"scheduling.k8s.io",
      "versions":[{"groupVersion":"scheduling.k8s.io/v1","version":"v1"}],
      "preferredVersion":{"groupVersion":"scheduling.k8s.io/v1","version":"v1"}
    }
  ]
}"#;
const CORE_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"v1",
  "resources":[
    {"name":"pods","singularName":"pod","namespaced":true,"kind":"Pod","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["po"],"categories":["all"]},
    {"name":"nodes","singularName":"node","namespaced":false,"kind":"Node","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["no"]},
    {"name":"pods/status","singularName":"","namespaced":true,"kind":"Pod","verbs":["get","patch","update"]},
    {"name":"pods/log","singularName":"","namespaced":true,"kind":"Pod","verbs":["get"]},
    {"name":"namespaces","singularName":"namespace","namespaced":false,"kind":"Namespace","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["ns"]},
    {"name":"configmaps","singularName":"configmap","namespaced":true,"kind":"ConfigMap","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["cm"]},
    {"name":"secrets","singularName":"secret","namespaced":true,"kind":"Secret","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"services","singularName":"service","namespaced":true,"kind":"Service","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["svc"],"categories":["all"]},
    {"name":"serviceaccounts","singularName":"serviceaccount","namespaced":true,"kind":"ServiceAccount","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["sa"]},
    {"name":"resourcequotas","singularName":"resourcequota","namespaced":true,"kind":"ResourceQuota","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["quota","rq"]}
  ]
}"#;
const APPS_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"apps/v1",
  "resources":[
    {"name":"deployments","singularName":"deployment","namespaced":true,"kind":"Deployment","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["deploy"],"categories":["all"]}
  ]
}"#;
const BATCH_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"batch/v1",
  "resources":[
    {"name":"jobs","singularName":"job","namespaced":true,"kind":"Job","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"cronjobs","singularName":"cronjob","namespaced":true,"kind":"CronJob","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["cj"]}
  ]
}"#;
const NETWORKING_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"networking.k8s.io/v1",
  "resources":[
    {"name":"ingresses","singularName":"ingress","namespaced":true,"kind":"Ingress","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["ing"]}
  ]
}"#;
const RBAC_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"rbac.authorization.k8s.io/v1",
  "resources":[
    {"name":"roles","singularName":"role","namespaced":true,"kind":"Role","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"rolebindings","singularName":"rolebinding","namespaced":true,"kind":"RoleBinding","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"clusterroles","singularName":"clusterrole","namespaced":false,"kind":"ClusterRole","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"clusterrolebindings","singularName":"clusterrolebinding","namespaced":false,"kind":"ClusterRoleBinding","verbs":["get","list","watch","create","update","patch","delete"]}
  ]
}"#;
const AUTHZ_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"authorization.k8s.io/v1",
  "resources":[
    {"name":"subjectaccessreviews","singularName":"subjectaccessreview","namespaced":false,"kind":"SubjectAccessReview","verbs":["create"]},
    {"name":"selfsubjectaccessreviews","singularName":"selfsubjectaccessreview","namespaced":false,"kind":"SelfSubjectAccessReview","verbs":["create"]},
    {"name":"tokenreviews","singularName":"tokenreview","namespaced":false,"kind":"TokenReview","verbs":["create"]}
  ]
}"#;
const POLICY_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"policy/v1",
  "resources":[
    {"name":"poddisruptionbudgets","singularName":"poddisruptionbudget","namespaced":true,"kind":"PodDisruptionBudget","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["pdb"]}
  ]
}"#;
const SCHEDULING_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"scheduling.k8s.io/v1",
  "resources":[
    {"name":"priorityclasses","singularName":"priorityclass","namespaced":false,"kind":"PriorityClass","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["pc"]}
  ]
}"#;
const VERSION_JSON: &str = r#"{
  "major":"1",
  "minor":"30",
  "gitVersion":"v1.30.0",
  "gitCommit":"abc123",
  "gitTreeState":"clean",
  "buildDate":"2024-01-01T00:00:00Z",
  "goVersion":"go1.22.0",
  "compiler":"gc",
  "platform":"linux/amd64"
}"#;
const FOO_API_GROUP_JSON: &str = r#"{"name":"foo.example.com","versions":[{"groupVersion":"foo.example.com/v1","version":"v1"}],"preferredVersion":{"groupVersion":"foo.example.com/v1","version":"v1"}}"#;
const FOO_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"foo.example.com/v1",
  "resources":[
    {"name":"foos","singularName":"foo","namespaced":true,"kind":"Foo","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["f"]}
  ]
}"#;
const MYGROUP_API_GROUP_JSON: &str = r#"{"name":"mygroup.example.com","versions":[{"groupVersion":"mygroup.example.com/v1","version":"v1"}],"preferredVersion":{"groupVersion":"mygroup.example.com/v1","version":"v1"}}"#;
const MYGROUP_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"mygroup.example.com/v1",
  "resources":[
    {"name":"resources","singularName":"resource","namespaced":true,"kind":"Kind","verbs":["get","list","watch","create","update","patch","delete"]}
  ]
}"#;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ObjKey {
    group: String,
    version: String,
    resource: String,
    namespace: Option<String>,
    name: String,
}

#[derive(Clone, Debug)]
struct StoredObject {
    group: String,
    version: String,
    resource: String,
    namespace: Option<String>,
    name: String,
    json: String,
}

type RequestHeaderEntry = (String, String, Option<String>, Option<String>, String);

struct ParsedRoute {
    group: String,
    version: String,
    resource: String,
    namespace: Option<String>,
    name: Option<String>,
    subresource: Option<String>,
}

enum ResourceRoute {
    NotFound,
    Resource(ParsedRoute),
}

fn parse_owned_resource(path: &str) -> ResourceRoute {
    let trimmed = path.trim_matches('/');
    let parts: Vec<&str> = trimmed
        .split('/')
        .filter(|value| !value.is_empty())
        .collect();
    let (group, version, rest) = match parts.first().copied() {
        Some("api") => {
            if parts.len() < 3 {
                return ResourceRoute::NotFound;
            }
            (String::new(), parts[1].to_owned(), &parts[2..])
        }
        Some("apis") => {
            if parts.len() < 4 {
                return ResourceRoute::NotFound;
            }
            (parts[1].to_owned(), parts[2].to_owned(), &parts[3..])
        }
        _ => return ResourceRoute::NotFound,
    };
    if rest.is_empty() {
        return ResourceRoute::NotFound;
    }
    let (namespace, resource, tail): (Option<String>, String, &[&str]) =
        if rest.len() >= 3 && rest[0] == "namespaces" {
            (Some(rest[1].to_owned()), rest[2].to_owned(), &rest[3..])
        } else {
            (None, rest[0].to_owned(), &rest[1..])
        };
    ResourceRoute::Resource(ParsedRoute {
        group,
        version,
        resource,
        namespace,
        name: tail.first().map(|value| (*value).to_owned()),
        subresource: tail.get(1).map(|value| (*value).to_owned()),
    })
}

struct MockState {
    store: BTreeMap<ObjKey, StoredObject>,
    next_rv: u64,
    requests: Vec<(String, String)>,
    request_bodies: Vec<(String, String, String)>,
    request_content_types: Vec<(String, String, String)>,
    watch_events: BTreeMap<ObjKey, Vec<String>>,
    server_defaults: Option<String>,
    foo_discovery: bool,
    mygroup_discovery: bool,
    raw_list_responses: BTreeMap<String, String>,
    request_headers: Vec<RequestHeaderEntry>,
    patch_failures: BTreeMap<ObjKey, Vec<(u16, String, String)>>,
    delete_failures: BTreeMap<ObjKey, Vec<(u16, String, String)>>,
    create_failures: BTreeMap<ObjKey, Vec<(u16, String, String)>>,
    warning_headers: Vec<String>,
    forced_page_size: Option<usize>,
    empty_first_table_page: bool,
}

#[derive(Clone)]
struct MockServer {
    inner: Arc<Mutex<MockState>>,
}

impl MockServer {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockState {
                store: BTreeMap::new(),
                next_rv: 1,
                requests: Vec::new(),
                request_bodies: Vec::new(),
                request_content_types: Vec::new(),
                watch_events: BTreeMap::new(),
                server_defaults: None,
                foo_discovery: false,
                mygroup_discovery: false,
                raw_list_responses: BTreeMap::new(),
                request_headers: Vec::new(),
                patch_failures: BTreeMap::new(),
                delete_failures: BTreeMap::new(),
                create_failures: BTreeMap::new(),
                warning_headers: Vec::new(),
                forced_page_size: None,
                empty_first_table_page: false,
            })),
        }
    }

    fn set_server_defaults(&self, defaults: &str) {
        self.inner.lock().unwrap().server_defaults = Some(defaults.to_owned());
    }

    fn enable_foo_discovery(&self) {
        self.inner.lock().unwrap().foo_discovery = true;
    }

    fn enable_mygroup_discovery(&self) {
        self.inner.lock().unwrap().mygroup_discovery = true;
    }

    fn set_raw_list_response(&self, resource: &str, json: &str) {
        self.inner
            .lock()
            .unwrap()
            .raw_list_responses
            .insert(resource.to_owned(), json.to_owned());
    }

    fn set_forced_page_size(&self, page_size: Option<usize>) {
        self.inner.lock().unwrap().forced_page_size = page_size;
    }

    fn set_empty_first_table_page(&self, enabled: bool) {
        self.inner.lock().unwrap().empty_first_table_page = enabled;
    }

    async fn start() -> (Self, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = Self::new();
        let handler_server = server.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let server = handler_server.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let server = server.clone();
                        async move { handle_request(req, server).await }
                    });
                    let _serve = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
        (server, format!("http://{addr}"))
    }

    fn seed_object(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        namespace: Option<&str>,
        name: &str,
        json: &str,
    ) {
        let key = ObjKey {
            group: group.to_owned(),
            version: version.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
        };
        let stored = StoredObject {
            group: group.to_owned(),
            version: version.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
            json: json.to_owned(),
        };
        self.inner.lock().unwrap().store.insert(key, stored);
    }

    fn stored_json(&self, resource: &str, name: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .store
            .values()
            .find(|object| object.resource == resource && object.name == name)
            .map(|object| object.json.clone())
    }

    fn remove_stored(&self, resource: &str, name: &str) {
        let mut state = self.inner.lock().unwrap();
        let keys: Vec<ObjKey> = state
            .store
            .iter()
            .filter(|(_, object)| object.resource == resource && object.name == name)
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            state.store.remove(&key);
        }
    }

    fn set_condition(&self, resource: &str, name: &str, condition_type: &str, status: &str) {
        let mut state = self.inner.lock().unwrap();
        let key = state
            .store
            .iter()
            .find(|(_, object)| object.resource == resource && object.name == name)
            .map(|(key, _)| key.clone())
            .expect("object to update");
        let raw = state.store.get(&key).unwrap().json.clone();
        let doc = parse_json(raw.as_bytes(), ParseLimits::default()).expect("parse stored");
        let patch_text = format!(
            "{{\"status\":{{\"conditions\":[{{\"type\":\"{}\",\"status\":\"{}\"}}]}}}}",
            condition_type, status
        );
        let patch_doc =
            parse_json(patch_text.as_bytes(), ParseLimits::default()).expect("parse patch");
        let merged = apply_merge_patch(&doc, &patch_doc).expect("apply merge");
        let json = doc_to_json_string(&merged).expect("encode");
        state.next_rv += 1;
        let stored = state.store.get_mut(&key).unwrap();
        stored.json = json;
    }

    fn add_watch_event(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        namespace: Option<&str>,
        event_type: &str,
        object_json: &str,
    ) {
        let key = ObjKey {
            group: group.to_owned(),
            version: version.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: String::new(),
        };
        let line = format!("{{\"type\":\"{event_type}\",\"object\":{object_json}}}");
        self.inner
            .lock()
            .unwrap()
            .watch_events
            .entry(key)
            .or_default()
            .push(line);
    }

    fn request_log(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
    }

    fn request_body_log(&self) -> Vec<(String, String, String)> {
        self.inner.lock().unwrap().request_bodies.clone()
    }

    fn request_content_type_log(&self) -> Vec<(String, String, String)> {
        self.inner.lock().unwrap().request_content_types.clone()
    }

    fn clear_log(&self) {
        self.inner.lock().unwrap().requests.clear();
    }

    fn request_header_log(&self) -> Vec<RequestHeaderEntry> {
        self.inner.lock().unwrap().request_headers.clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_next_patch(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        namespace: Option<&str>,
        name: &str,
        code: u16,
        reason: &str,
        message: &str,
    ) {
        let key = ObjKey {
            group: group.to_owned(),
            version: version.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
        };
        self.inner
            .lock()
            .unwrap()
            .patch_failures
            .entry(key)
            .or_default()
            .push((code, reason.to_owned(), message.to_owned()));
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_next_delete(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        namespace: Option<&str>,
        name: &str,
        code: u16,
        reason: &str,
        message: &str,
    ) {
        let key = ObjKey {
            group: group.to_owned(),
            version: version.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
        };
        self.inner
            .lock()
            .unwrap()
            .delete_failures
            .entry(key)
            .or_default()
            .push((code, reason.to_owned(), message.to_owned()));
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_next_create(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        namespace: Option<&str>,
        name: &str,
        code: u16,
        reason: &str,
        message: &str,
    ) {
        let key = ObjKey {
            group: group.to_owned(),
            version: version.to_owned(),
            resource: resource.to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
        };
        self.inner
            .lock()
            .unwrap()
            .create_failures
            .entry(key)
            .or_default()
            .push((code, reason.to_owned(), message.to_owned()));
    }

    fn set_warning_headers(&self, warnings: &[&str]) {
        let mut state = self.inner.lock().unwrap();
        state.warning_headers = warnings.iter().map(|value| (*value).to_owned()).collect();
    }
}

fn json_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn apply_server_defaults(defaults: Option<&str>, json: &str) -> String {
    let Some(defaults) = defaults else {
        return json.to_owned();
    };
    let Ok(doc) = parse_json(json.as_bytes(), ParseLimits::default()) else {
        return json.to_owned();
    };
    let Ok(defaults_doc) = parse_json(defaults.as_bytes(), ParseLimits::default()) else {
        return json.to_owned();
    };
    apply_merge_patch(&doc, &defaults_doc)
        .ok()
        .and_then(|merged| doc_to_json_string(&merged).ok())
        .unwrap_or_else(|| json.to_owned())
}

fn json_response(status: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn status_error(code: u16, reason: &str, message: &str) -> Response<Full<Bytes>> {
    let body = format!(
        "{{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{{}},\"status\":\"Failure\",\"message\":{},\"reason\":{},\"code\":{}}}",
        json_quote(message),
        json_quote(reason),
        code
    );
    json_response(code, body)
}

fn parse_query(raw: Option<&str>) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let Some(raw) = raw else {
        return pairs;
    };
    for part in raw.split('&') {
        if part.is_empty() {
            continue;
        }
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((percent_decode(key), percent_decode(value)));
    }
    pairs
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn query_get<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn parse_object_bytes(bytes: &[u8]) -> Result<DynDoc, String> {
    match parse_json(bytes, ParseLimits::default()) {
        Ok(doc) => Ok(doc),
        Err(json_error) => {
            let text = std::str::from_utf8(bytes)
                .map_err(|utf8_error| format!("{json_error}: {utf8_error}"))?;
            kctl_yaml::parse_yaml(text, YamlLimits::default())
                .map_err(|yaml_error| format!("{json_error}; {yaml_error}"))
        }
    }
}

fn render_node(doc: &DynDoc, id: kctl_dyndoc::NodeId) -> String {
    match doc.node(id) {
        Some(DynNode::Str(_)) => doc.as_str(id).unwrap_or("").to_owned(),
        Some(DynNode::Bool(value)) => value.to_string(),
        Some(DynNode::Int(value)) => value.to_string(),
        Some(DynNode::Float(value)) => value.to_string(),
        Some(DynNode::Null) | None => String::new(),
        Some(DynNode::Array { .. } | DynNode::Object { .. }) => {
            let mut buffer = ScratchBuf::new();
            kctl_dyndoc::encode_node_json(doc, id, &mut buffer).expect("encode node");
            buffer.as_str().to_owned()
        }
    }
}

fn field_path_value(doc: &DynDoc, path: &str) -> Option<String> {
    let mut current = doc.root();
    for segment in path.split('.') {
        current = doc.get_field(current, segment)?;
    }
    Some(render_node(doc, current))
}

fn selector_matches(doc: &DynDoc, selector: &str, labels: bool) -> bool {
    for term in selector.split(',') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        if let Some((key, value)) = term.split_once("!=") {
            let actual = if labels {
                doc.get_field(doc.root(), "metadata")
                    .and_then(|meta| doc.get_field(meta, "labels"))
                    .and_then(|map| doc.get_field(map, key.trim()))
                    .map(|id| render_node(doc, id))
            } else {
                field_path_value(doc, key.trim())
            };
            if actual.as_deref() == Some(value.trim()) {
                return false;
            }
            continue;
        }
        let (key, value) = term
            .split_once("==")
            .or_else(|| term.split_once('='))
            .unwrap_or((term, ""));
        let actual = if labels {
            doc.get_field(doc.root(), "metadata")
                .and_then(|meta| doc.get_field(meta, "labels"))
                .and_then(|map| doc.get_field(map, key.trim()))
                .map(|id| render_node(doc, id))
        } else {
            field_path_value(doc, key.trim())
        };
        if actual.as_deref() != Some(value.trim()) {
            return false;
        }
    }
    true
}

fn filter_objects(
    objects: Vec<StoredObject>,
    label_selector: Option<&str>,
    field_selector: Option<&str>,
) -> Vec<StoredObject> {
    objects
        .into_iter()
        .filter(|object| {
            let Ok(doc) = parse_json(object.json.as_bytes(), ParseLimits::default()) else {
                return false;
            };
            label_selector.is_none_or(|selector| selector_matches(&doc, selector, true))
                && field_selector.is_none_or(|selector| selector_matches(&doc, selector, false))
        })
        .collect()
}

fn matching_objects(
    state: &MockState,
    group: &str,
    version: &str,
    resource: &str,
    namespace: Option<&str>,
) -> Vec<StoredObject> {
    state
        .store
        .values()
        .filter(|object| {
            object.group == group
                && object.version == version
                && object.resource == resource
                && namespace.is_none_or(|ns| object.namespace.as_deref() == Some(ns))
        })
        .cloned()
        .collect()
}

fn pod_conditions_ready(doc: &DynDoc) -> bool {
    let Some(status) = doc.get_field(doc.root(), "status") else {
        return false;
    };
    let Some(conditions) = doc.get_field(status, "conditions") else {
        return false;
    };
    let Some(items) = doc.array(conditions) else {
        return false;
    };
    items.iter().any(|&item| {
        doc.get_field(item, "type").and_then(|id| doc.as_str(id)) == Some("Ready")
            && doc.get_field(item, "status").and_then(|id| doc.as_str(id)) == Some("True")
    })
}

fn build_table_json(resource: &str, raw_objects: &[String]) -> String {
    build_table_json_with_continue(resource, raw_objects, None)
}

fn build_table_json_with_continue(
    resource: &str,
    raw_objects: &[String],
    continue_token: Option<&str>,
) -> String {
    let columns: Vec<(&str, &str, i32)> = match resource {
        "pods" => vec![
            ("Name", "name", 0),
            ("Ready", "", 0),
            ("Status", "", 0),
            ("Restarts", "", 0),
            ("Age", "", 0),
            ("Node", "", 1),
        ],
        "deployments" => vec![
            ("Name", "name", 0),
            ("Ready", "", 0),
            ("Up-to-date", "", 0),
            ("Available", "", 0),
            ("Age", "", 0),
        ],
        _ => vec![("Name", "name", 0), ("Age", "", 0)],
    };
    let column_json: Vec<String> = columns
        .iter()
        .map(|(name, format, priority)| {
            format!(
                "{{\"name\":{},\"type\":\"string\",\"format\":{},\"description\":\"\",\"priority\":{}}}",
                json_quote(name),
                json_quote(format),
                priority
            )
        })
        .collect();
    let mut rows = Vec::with_capacity(raw_objects.len());
    for raw in raw_objects {
        let Ok(doc) = parse_json(raw.as_bytes(), ParseLimits::default()) else {
            continue;
        };
        let name = field_path_value(&doc, "metadata.name").unwrap_or_default();
        let cells: Vec<String> = if resource == "pods" {
            let ready = if pod_conditions_ready(&doc) {
                "1/1".to_owned()
            } else {
                "0/1".to_owned()
            };
            let phase = field_path_value(&doc, "status.phase")
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "Pending".to_owned());
            let restarts = doc
                .get_field(doc.root(), "status")
                .and_then(|status| doc.get_field(status, "containerStatuses"))
                .and_then(|id| doc.array(id))
                .map_or(0, |items| {
                    items
                        .iter()
                        .filter_map(|&item| {
                            doc.get_field(item, "restartCount")
                                .and_then(|id| doc.as_i64(id))
                        })
                        .sum::<i64>()
                });
            let node = field_path_value(&doc, "spec.nodeName")
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "<none>".to_owned());
            vec![
                name,
                ready,
                phase,
                restarts.to_string(),
                "1m".to_owned(),
                node,
            ]
        } else if resource == "deployments" {
            let desired = field_path_value(&doc, "spec.replicas").unwrap_or_else(|| "1".to_owned());
            let ready =
                field_path_value(&doc, "status.readyReplicas").unwrap_or_else(|| "0".to_owned());
            vec![
                name,
                format!("{ready}/{desired}"),
                desired,
                ready,
                "1m".to_owned(),
            ]
        } else {
            vec![name, "1m".to_owned()]
        };
        let cells_json: Vec<String> = cells.iter().map(|cell| json_quote(cell)).collect();
        rows.push(format!(
            "{{\"cells\":[{}],\"object\":{}}}",
            cells_json.join(","),
            raw
        ));
    }
    let meta = match continue_token {
        Some(token) => format!(
            "{{\"resourceVersion\":\"1\",\"continue\":{}}}",
            json_quote(token)
        ),
        None => "{\"resourceVersion\":\"1\"}".to_owned(),
    };
    format!(
        "{{\"apiVersion\":\"meta.k8s.io/v1\",\"kind\":\"Table\",\"metadata\":{meta},\"columnDefinitions\":[{}],\"rows\":[{}]}}",
        column_json.join(","),
        rows.join(",")
    )
}

fn is_builtin_mock_group(group: &str) -> bool {
    matches!(
        group,
        "" | "apps" | "batch" | "autoscaling" | "policy" | "extensions"
    ) || group.ends_with(".k8s.io")
}

fn apply_mock_patch(
    content_type: &str,
    existing: Option<&str>,
    patch_doc: DynDoc,
) -> Result<DynDoc, (u16, String, String)> {
    let parse_base = |raw: &str| {
        parse_json(raw.as_bytes(), ParseLimits::default())
            .map_err(|error| (422u16, "Invalid".to_owned(), error.to_string()))
    };
    if content_type.contains("apply-patch") {
        match existing {
            Some(raw) => {
                let base = parse_base(raw)?;
                apply_merge_patch(&base, &patch_doc)
                    .map_err(|error| (422, "Invalid".to_owned(), error.to_string()))
            }
            None => Ok(patch_doc),
        }
    } else if content_type.contains("strategic-merge-patch") {
        let Some(raw) = existing else {
            return Err((404, "NotFound".to_owned(), "object not found".to_owned()));
        };
        let base = parse_base(raw)?;
        apply_strategic_merge_patch(&base, &patch_doc, &SmpSchemaLookup::new())
            .map_err(|error| (422, "Invalid".to_owned(), error.to_string()))
    } else if content_type.contains("merge-patch") {
        let Some(raw) = existing else {
            return Err((404, "NotFound".to_owned(), "object not found".to_owned()));
        };
        let base = parse_base(raw)?;
        apply_merge_patch(&base, &patch_doc)
            .map_err(|error| (422, "Invalid".to_owned(), error.to_string()))
    } else if content_type.contains("json-patch") {
        let Some(raw) = existing else {
            return Err((404, "NotFound".to_owned(), "object not found".to_owned()));
        };
        let base = parse_base(raw)?;
        apply_json_patch(&base, &patch_doc)
            .map_err(|error| (422, "Invalid".to_owned(), error.to_string()))
    } else {
        Err((
            400,
            "BadRequest".to_owned(),
            format!("unsupported patch content type `{content_type}`"),
        ))
    }
}

fn normalized_stored_doc(doc: DynDoc, namespace: Option<&str>, rv: Option<&str>) -> DynDoc {
    let mut out = doc;
    if let Some(ns) = namespace {
        if doc_namespace(&out).is_none() {
            out = set_metadata_string(&out, "namespace", ns).expect("set namespace");
        }
    }
    if let Some(rv) = rv {
        out = set_metadata_string(&out, "resourceVersion", rv).expect("set rv");
    }
    out
}

fn watch_collection_response(
    state: &MockState,
    group: &str,
    version: &str,
    resource: &str,
    namespace: Option<&str>,
    label_selector: Option<&str>,
    field_selector: Option<&str>,
) -> Response<Full<Bytes>> {
    let key = ObjKey {
        group: group.to_owned(),
        version: version.to_owned(),
        resource: resource.to_owned(),
        namespace: namespace.map(str::to_owned),
        name: String::new(),
    };
    let mut lines = state.watch_events.get(&key).cloned().unwrap_or_default();
    if lines.is_empty() {
        let objects = filter_objects(
            matching_objects(state, group, version, resource, namespace),
            label_selector,
            field_selector,
        );
        for object in objects {
            lines.push(format!("{{\"type\":\"ADDED\",\"object\":{}}}", object.json));
        }
    }
    let body = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("watch response")
}

async fn handle_request(
    request: Request<Incoming>,
    server: MockServer,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = request.into_parts();
    let body_bytes = body
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    let method = parts.method.as_str().to_owned();
    let path = parts.uri.path().to_owned();
    let query = parse_query(parts.uri.query());
    let accept = parts
        .headers
        .get("accept")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let content_type = parts
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let request_target = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.to_string(), |pq| pq.as_str().to_owned());
    let authorization = parts
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let accept_encoding = parts
        .headers
        .get("accept-encoding")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    {
        let mut state = server.inner.lock().unwrap();
        state
            .requests
            .push((method.clone(), request_target.clone()));
        state.request_bodies.push((
            method.clone(),
            request_target.clone(),
            String::from_utf8_lossy(&body_bytes).into_owned(),
        ));
        state.request_content_types.push((
            method.clone(),
            request_target.clone(),
            content_type.clone(),
        ));
        state.request_headers.push((
            method.clone(),
            request_target,
            authorization,
            accept_encoding,
            accept.clone(),
        ));
    }

    let (foo_discovery, mygroup_discovery) = {
        let state = server.inner.lock().unwrap();
        (state.foo_discovery, state.mygroup_discovery)
    };
    let response = match path.as_str() {
        "/api" => json_response(200, API_VERSIONS_JSON.to_owned()),
        "/apis" => {
            let mut body = API_GROUPS_JSON.to_owned();
            if foo_discovery {
                body = body.replacen(
                    "\"groups\":[",
                    &format!("\"groups\":[{FOO_API_GROUP_JSON},"),
                    1,
                );
            }
            if mygroup_discovery {
                body = body.replacen(
                    "\"groups\":[",
                    &format!("\"groups\":[{MYGROUP_API_GROUP_JSON},"),
                    1,
                );
            }
            json_response(200, body)
        }
        "/api/v1" => json_response(200, CORE_API_RESOURCES_JSON.to_owned()),
        "/apis/apps/v1" => json_response(200, APPS_API_RESOURCES_JSON.to_owned()),
        "/apis/batch/v1" => json_response(200, BATCH_API_RESOURCES_JSON.to_owned()),
        "/apis/networking.k8s.io/v1" => {
            json_response(200, NETWORKING_API_RESOURCES_JSON.to_owned())
        }
        "/apis/rbac.authorization.k8s.io/v1" => {
            json_response(200, RBAC_API_RESOURCES_JSON.to_owned())
        }
        "/apis/foo.example.com/v1" if foo_discovery => {
            json_response(200, FOO_API_RESOURCES_JSON.to_owned())
        }
        "/apis/mygroup.example.com/v1" if mygroup_discovery => {
            json_response(200, MYGROUP_API_RESOURCES_JSON.to_owned())
        }
        "/apis/authorization.k8s.io/v1" => json_response(200, AUTHZ_API_RESOURCES_JSON.to_owned()),
        "/apis/policy/v1" => json_response(200, POLICY_API_RESOURCES_JSON.to_owned()),
        "/apis/scheduling.k8s.io/v1" => {
            json_response(200, SCHEDULING_API_RESOURCES_JSON.to_owned())
        }
        "/version" => json_response(200, VERSION_JSON.to_owned()),
        _ => match parse_owned_resource(&path) {
            ResourceRoute::NotFound => status_error(404, "NotFound", "not found"),
            ResourceRoute::Resource(route) => handle_resource(
                &server,
                &method,
                &route,
                &query,
                &accept,
                &content_type,
                &body_bytes,
            ),
        },
    };
    let mut response = response;
    {
        let state = server.inner.lock().unwrap();
        for warning in &state.warning_headers {
            if let Ok(value) = http::HeaderValue::from_str(warning) {
                response.headers_mut().append("warning", value);
            }
        }
    }
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
fn handle_resource(
    server: &MockServer,
    method: &str,
    route: &ParsedRoute,
    query: &[(String, String)],
    accept: &str,
    content_type: &str,
    body_bytes: &[u8],
) -> Response<Full<Bytes>> {
    let mut state = server.inner.lock().unwrap();
    let _subresource = route.subresource.as_deref();
    let namespace = route.namespace.as_deref();
    let label_selector = query_get(query, "labelSelector");
    let field_selector = query_get(query, "fieldSelector");
    let dry_run = query_get(query, "dryRun").is_some();
    match method {
        "GET" => {
            if let Some(name) = route.name.as_deref() {
                let key = ObjKey {
                    group: route.group.clone(),
                    version: route.version.clone(),
                    resource: route.resource.clone(),
                    namespace: route.namespace.clone(),
                    name: name.to_owned(),
                };
                let Some(stored) = state.store.get(&key).cloned() else {
                    return status_error(
                        404,
                        "NotFound",
                        &format!("{} \"{}\" not found", route.resource, name),
                    );
                };
                let live_json =
                    apply_server_defaults(state.server_defaults.as_deref(), &stored.json);
                if accept.to_ascii_lowercase().contains("table") {
                    return json_response(
                        200,
                        build_table_json(&route.resource, std::slice::from_ref(&live_json)),
                    );
                }
                return json_response(200, live_json);
            }
            if query_get(query, "watch") == Some("true") {
                return watch_collection_response(
                    &state,
                    &route.group,
                    &route.version,
                    &route.resource,
                    namespace,
                    label_selector,
                    field_selector,
                );
            }
            if let Some(raw) = state.raw_list_responses.get(&route.resource) {
                return json_response(200, raw.clone());
            }
            let objects = filter_objects(
                matching_objects(
                    &state,
                    &route.group,
                    &route.version,
                    &route.resource,
                    namespace,
                ),
                label_selector,
                field_selector,
            );
            let continue_param = query_get(query, "continue");
            if state.empty_first_table_page
                && continue_param.is_none()
                && accept.to_ascii_lowercase().contains("table")
            {
                return json_response(
                    200,
                    "{\"apiVersion\":\"meta.k8s.io/v1\",\"kind\":\"Table\",\"metadata\":{\"resourceVersion\":\"1\",\"continue\":\"offset:0\"},\"columnDefinitions\":[],\"rows\":[]}".to_owned(),
                );
            }
            let page_size = state.forced_page_size.or_else(|| {
                query_get(query, "limit")
                    .and_then(|raw| raw.parse::<usize>().ok())
                    .filter(|&limit| limit > 0 && limit < objects.len())
            });
            let (page_objects, next_continue) = if let Some(limit) = page_size {
                let offset = continue_param
                    .and_then(|tok| tok.strip_prefix("offset:"))
                    .and_then(|raw| raw.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(objects.len());
                let end = (offset + limit).min(objects.len());
                let next = (end < objects.len()).then(|| format!("offset:{end}"));
                (objects[offset..end].to_vec(), next)
            } else {
                (objects, None)
            };
            if accept.to_ascii_lowercase().contains("table") {
                let raws: Vec<String> =
                    page_objects.into_iter().map(|object| object.json).collect();
                return json_response(
                    200,
                    build_table_json_with_continue(
                        &route.resource,
                        &raws,
                        next_continue.as_deref(),
                    ),
                );
            }
            let items: Vec<String> = page_objects.into_iter().map(|object| object.json).collect();
            let meta = match next_continue.as_deref() {
                Some(token) => format!(
                    "{{\"resourceVersion\":\"1\",\"continue\":{}}}",
                    json_quote(token)
                ),
                None => "{\"resourceVersion\":\"1\"}".to_owned(),
            };
            json_response(
                200,
                format!(
                    "{{\"apiVersion\":\"v1\",\"kind\":\"List\",\"metadata\":{meta},\"items\":[{}]}}",
                    items.join(",")
                ),
            )
        }
        "POST" => {
            let Ok(doc) = parse_object_bytes(body_bytes) else {
                return status_error(400, "BadRequest", "invalid object body");
            };
            let name = doc
                .get_field(doc.root(), "metadata")
                .and_then(|meta| doc.get_field(meta, "name"))
                .and_then(|id| doc.as_str(id))
                .unwrap_or("")
                .to_owned();
            if name.is_empty() {
                if matches!(
                    route.resource.as_str(),
                    "subjectaccessreviews"
                        | "selfsubjectaccessreviews"
                        | "tokenreviews"
                        | "selfsubjectrulesreviews"
                ) {
                    let json = doc_to_json_string(&doc).expect("encode creation-only object");
                    return json_response(201, json);
                }
                return status_error(422, "Invalid", "metadata.name is required");
            }
            let key = ObjKey {
                group: route.group.clone(),
                version: route.version.clone(),
                resource: route.resource.clone(),
                namespace: route.namespace.clone(),
                name: name.clone(),
            };
            let injected_failure = state.create_failures.get_mut(&key).and_then(|failures| {
                if failures.is_empty() {
                    None
                } else {
                    Some(failures.remove(0))
                }
            });
            if let Some((code, reason, message)) = injected_failure {
                return status_error(code, &reason, &message);
            }
            if state.store.contains_key(&key) {
                return status_error(
                    409,
                    "AlreadyExists",
                    &format!("{} \"{}\" already exists", route.resource, name),
                );
            }
            state.next_rv += 1;
            let rv = state.next_rv.to_string();
            let normalized = normalized_stored_doc(doc, namespace, Some(&rv));
            let json = doc_to_json_string(&normalized).expect("encode object");
            if !dry_run {
                state.store.insert(
                    key,
                    StoredObject {
                        group: route.group.clone(),
                        version: route.version.clone(),
                        resource: route.resource.clone(),
                        namespace: route.namespace.clone(),
                        name,
                        json: json.clone(),
                    },
                );
            }
            json_response(201, json)
        }
        "PUT" => {
            let Some(name) = route.name.as_deref() else {
                return status_error(400, "BadRequest", "missing object name");
            };
            let key = ObjKey {
                group: route.group.clone(),
                version: route.version.clone(),
                resource: route.resource.clone(),
                namespace: route.namespace.clone(),
                name: name.to_owned(),
            };
            if !state.store.contains_key(&key) {
                return status_error(
                    404,
                    "NotFound",
                    &format!("{} \"{}\" not found", route.resource, name),
                );
            }
            let Ok(doc) = parse_object_bytes(body_bytes) else {
                return status_error(400, "BadRequest", "invalid object body");
            };
            state.next_rv += 1;
            let rv = state.next_rv.to_string();
            let normalized = normalized_stored_doc(doc, namespace, Some(&rv));
            let json = doc_to_json_string(&normalized).expect("encode object");
            if !dry_run {
                if let Some(stored) = state.store.get_mut(&key) {
                    stored.json.clone_from(&json);
                }
            }
            json_response(200, json)
        }
        "PATCH" => {
            let Some(name) = route.name.as_deref() else {
                return status_error(400, "BadRequest", "missing object name");
            };
            let key = ObjKey {
                group: route.group.clone(),
                version: route.version.clone(),
                resource: route.resource.clone(),
                namespace: route.namespace.clone(),
                name: name.to_owned(),
            };
            let injected_failure = state.patch_failures.get_mut(&key).and_then(|failures| {
                if failures.is_empty() {
                    None
                } else {
                    Some(failures.remove(0))
                }
            });
            if let Some((code, reason, message)) = injected_failure {
                return status_error(code, &reason, &message);
            }
            if content_type.contains("strategic-merge-patch")
                && !is_builtin_mock_group(&route.group)
            {
                return status_error(
                    415,
                    "UnsupportedMediaType",
                    "the body of the request was in an unknown format - accepted media \
                     types include: application/json-patch+json, application/merge-patch+json, \
                     application/apply-patch+yaml",
                );
            }
            let existing_json = state.store.get(&key).map(|object| object.json.clone());
            let Ok(patch_doc) = parse_object_bytes(body_bytes) else {
                return status_error(400, "BadRequest", "invalid patch body");
            };
            let merged = match apply_mock_patch(content_type, existing_json.as_deref(), patch_doc) {
                Ok(doc) => doc,
                Err((code, reason, message)) => return status_error(code, &reason, &message),
            };
            state.next_rv += 1;
            let rv = state.next_rv.to_string();
            let normalized = normalized_stored_doc(merged, namespace, Some(&rv));
            let encoded = doc_to_json_string(&normalized).expect("encode object");
            let json = apply_server_defaults(state.server_defaults.as_deref(), &encoded);
            if !dry_run {
                state.store.insert(
                    key,
                    StoredObject {
                        group: route.group.clone(),
                        version: route.version.clone(),
                        resource: route.resource.clone(),
                        namespace: route.namespace.clone(),
                        name: name.to_owned(),
                        json: json.clone(),
                    },
                );
            }
            json_response(200, json)
        }
        "DELETE" => {
            let Some(name) = route.name.as_deref() else {
                return status_error(400, "BadRequest", "missing object name");
            };
            let key = ObjKey {
                group: route.group.clone(),
                version: route.version.clone(),
                resource: route.resource.clone(),
                namespace: route.namespace.clone(),
                name: name.to_owned(),
            };
            let injected_failure = state.delete_failures.get_mut(&key).and_then(|failures| {
                if failures.is_empty() {
                    None
                } else {
                    Some(failures.remove(0))
                }
            });
            if let Some((code, reason, message)) = injected_failure {
                return status_error(code, &reason, &message);
            }
            if !state.store.contains_key(&key) {
                return status_error(
                    404,
                    "NotFound",
                    &format!("{} \"{}\" not found", route.resource, name),
                );
            }
            if !dry_run {
                state.store.remove(&key);
            }
            json_response(
                200,
                format!(
                    "{{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{{}},\"status\":\"Success\",\"details\":{{\"name\":{},\"kind\":{}}}}}",
                    json_quote(name),
                    json_quote(&route.resource)
                ),
            )
        }
        _ => status_error(405, "MethodNotAllowed", "method not allowed"),
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "kctl-cmd-core-{prefix}-{}-{counter}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

struct TestEnv {
    server: MockServer,
    _tmp: TempDir,
    ctx: CommandContext,
}

async fn setup_env() -> TestEnv {
    let (server, base_url) = MockServer::start().await;
    let tmp = TempDir::new("env");
    let kubeconfig = tmp.path().join("kubeconfig");
    let yaml = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters:\n- name: test\n  cluster:\n    server: {base_url}\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: test\n    namespace: default\nusers:\n- name: test\n  user:\n    token: test-token\n"
    );
    fs::write(&kubeconfig, yaml).expect("write kubeconfig");
    let flags = GlobalFlags {
        kubeconfig: Some(kubeconfig),
        cache_dir: Some(tmp.path().join("cache")),
        ..GlobalFlags::default()
    };
    let ctx = CommandContext::connect(&flags).await.expect("connect");
    TestEnv {
        server,
        _tmp: tmp,
        ctx,
    }
}

#[tokio::test]
async fn resolve_resource_refreshes_discovery_once_on_unknown_crd_miss() {
    let env = setup_env().await;
    assert!(env.ctx.mapper().resolve("foos").is_err());
    env.server.clear_log();
    env.server.enable_foo_discovery();

    let resource = env
        .ctx
        .resolve_resource("foos")
        .await
        .expect("refreshed foos");
    assert_eq!(resource.resource, "foos");
    assert_eq!(resource.group, "foo.example.com");
    assert_eq!(resource.version, "v1");
    assert_eq!(resource.singular_name, "foo");
    assert_eq!(resource.kind, "Foo");

    let log = env.server.request_log();
    let apis_gets = log
        .iter()
        .filter(|(method, target)| method == "GET" && target == "/apis")
        .count();
    assert_eq!(
        apis_gets, 1,
        "expected one refresh discovery /apis request: {log:?}"
    );
    assert!(
        log.iter()
            .any(|(method, target)| { method == "GET" && target == "/apis/foo.example.com/v1" })
    );

    env.server.clear_log();
    let resolved_again = env
        .ctx
        .resolve_resource("foos")
        .await
        .expect("cached refreshed foos");
    assert_eq!(resolved_again.resource, "foos");
    assert!(env.ctx.resolve_resource("bars").await.is_err());
    let log = env.server.request_log();
    assert!(
        log.is_empty(),
        "unknown miss must be one-shot without extra requests: {log:?}"
    );
}

fn copy_dir_recursive(source: &Path, target: &Path) {
    fs::create_dir_all(target).expect("create target dir");
    for entry in fs::read_dir(source).expect("read source dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        let dest = target.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &dest);
        } else {
            fs::copy(&path, &dest).expect("copy file");
        }
    }
}

fn golden_kustomize_03() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/kustomize/03-generators-hash")
}

fn pod_json(name: &str, app: &str, phase: &str, node: &str, restarts: i64, ready: bool) -> String {
    let conditions = if ready {
        "[{\"type\":\"Ready\",\"status\":\"True\"}]"
    } else {
        "[{\"type\":\"Ready\",\"status\":\"False\"}]"
    };
    let node_field = if node.is_empty() {
        String::new()
    } else {
        format!(",\"nodeName\":\"{node}\"")
    };
    format!(
        "{{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{{\"name\":\"{name}\",\"namespace\":\"default\",\"labels\":{{\"app\":\"{app}\"}}}},\"spec\":{{\"containers\":[{{\"name\":\"web\",\"image\":\"nginx:1.27\"}}]{node_field}}},\"status\":{{\"phase\":\"{phase}\",\"conditions\":{conditions},\"containerStatuses\":[{{\"name\":\"web\",\"restartCount\":{restarts}}}]}}}}"
    )
}

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

fn stored_doc(server: &MockServer, resource: &str, name: &str) -> DynDoc {
    let raw = server
        .stored_json(resource, name)
        .unwrap_or_else(|| panic!("{resource}/{name} not stored"));
    parse_json(raw.as_bytes(), ParseLimits::default()).expect("parse stored object")
}

fn node_at(doc: &DynDoc, start: kctl_dyndoc::NodeId, keys: &[&str]) -> kctl_dyndoc::NodeId {
    let mut current = start;
    for key in keys {
        current = doc
            .get_field(current, key)
            .unwrap_or_else(|| panic!("missing field `{key}`"));
    }
    current
}

fn str_at(doc: &DynDoc, keys: &[&str]) -> Option<String> {
    let node = node_at(doc, doc.root(), keys);
    doc.as_str(node).map(str::to_owned)
}

fn array_at(doc: &DynDoc, keys: &[&str]) -> Vec<kctl_dyndoc::NodeId> {
    let node = node_at(doc, doc.root(), keys);
    doc.array(node)
        .unwrap_or_else(|| panic!("field `{}` is not an array", keys.join(".")))
        .to_vec()
}

fn str_field<'a>(doc: &'a DynDoc, node: kctl_dyndoc::NodeId, key: &str) -> Option<&'a str> {
    doc.get_field(node, key).and_then(|id| doc.as_str(id))
}

#[tokio::test]
async fn apply_kustomize_golden_and_server_side_wave_order() {
    let env = setup_env().await;
    let overlay = golden_kustomize_03().join("input/overlays/prod");
    let args = ApplyArgs {
        kustomize: Some(overlay.clone()),
        ..ApplyArgs::default()
    };
    let mut out = Vec::new();
    run_apply(&env.ctx, &args, &mut out)
        .await
        .expect("apply -k golden");
    let text = text_of(&out);
    let order = [
        ("configmap/app-config-772thmfk8t created", "configmap"),
        ("secret/app-secret-mtbbb5ct57 created", "secret"),
        ("deployment/app created", "deployment"),
    ];
    let mut last_position = 0usize;
    for (needle, _) in order {
        let position = text.find(needle).unwrap_or_else(|| {
            panic!("missing status line `{needle}` in:\n{text}");
        });
        assert!(
            position >= last_position,
            "apply status out of order:\n{text}"
        );
        last_position = position;
    }

    let configmap_raw = env
        .server
        .stored_json("configmaps", "app-config-772thmfk8t")
        .expect("configmap stored");
    let configmap = parse_json(configmap_raw.as_bytes(), ParseLimits::default()).expect("parse");
    let data = configmap
        .get_field(configmap.root(), "data")
        .expect("configmap data");
    assert_eq!(
        data_field(&configmap, data, "API_BASE_URL").as_deref(),
        Some("https://api.golden.invalid")
    );
    assert_eq!(
        data_field(&configmap, data, "SHARED_KEY").as_deref(),
        Some("from-overlay-literal")
    );
    assert!(configmap.get_field(configmap.root(), "metadata").is_some());

    let secret_raw = env
        .server
        .stored_json("secrets", "app-secret-mtbbb5ct57")
        .expect("secret stored");
    let secret = parse_json(secret_raw.as_bytes(), ParseLimits::default()).expect("parse");
    assert_eq!(
        secret
            .get_field(secret.root(), "type")
            .and_then(|id| secret.as_str(id)),
        Some("Opaque")
    );

    let deployment_raw = env
        .server
        .stored_json("deployments", "app")
        .expect("deployment stored");
    assert!(deployment_raw.contains("app-config-772thmfk8t"));
    assert!(deployment_raw.contains("app-secret-mtbbb5ct57"));

    let mut second_out = Vec::new();
    run_apply(&env.ctx, &args, &mut second_out)
        .await
        .expect("second apply -k");
    let second_text = text_of(&second_out);
    assert!(
        second_text.contains("configmap/app-config-772thmfk8t unchanged"),
        "expected unchanged configmap:\n{second_text}"
    );
    assert!(
        second_text.contains("secret/app-secret-mtbbb5ct57 unchanged"),
        "expected unchanged secret:\n{second_text}"
    );
    assert!(
        second_text.contains("deployment/app unchanged"),
        "expected unchanged deployment:\n{second_text}"
    );

    // Server-side apply wave ordering: wave 0 (Namespace) must precede wave 1 (ConfigMap)
    // even when the ConfigMap appears first in the manifest stream.
    env.server.clear_log();
    let tmp = TempDir::new("ssa");
    let manifest = tmp.path().join("ssa.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ssa-cm\ndata:\n  key: value\n---\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: ssa-ns\n",
    )
    .expect("write manifest");
    let mut ssa_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            server_side: true,
            force_conflicts: true,
            ..ApplyArgs::default()
        },
        &mut ssa_out,
    )
    .await
    .expect("server-side apply");
    let ssa_text = text_of(&ssa_out);
    assert!(ssa_text.contains("configmap/ssa-cm serverside-applied"));
    assert!(ssa_text.contains("namespace/ssa-ns serverside-applied"));
    let log = env.server.request_log();
    let patch_paths: Vec<&str> = log
        .iter()
        .filter(|(method, _)| method == "PATCH")
        .map(|(_, target)| target.as_str())
        .collect();
    let ns_index = patch_paths
        .iter()
        .position(|target| target.contains("/namespaces/ssa-ns"))
        .expect("namespace PATCH request");
    let cm_index = patch_paths
        .iter()
        .position(|target| target.contains("/configmaps/ssa-cm"))
        .expect("configmap PATCH request");
    assert!(
        ns_index < cm_index,
        "namespace wave must precede workload wave: {patch_paths:?}"
    );
    assert!(env.server.stored_json("configmaps", "ssa-cm").is_some());
    assert!(env.server.stored_json("namespaces", "ssa-ns").is_some());
}

fn data_field(doc: &DynDoc, data_id: kctl_dyndoc::NodeId, key: &str) -> Option<String> {
    doc.get_field(data_id, key)
        .and_then(|id| doc.as_str(id))
        .map(str::to_owned)
}

#[tokio::test]
async fn get_formats_sorting_selectors_and_watch() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-b",
        &pod_json("pod-b", "web", "Running", "node-1", 2, true),
    );
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "api", "Pending", "node-2", 0, false),
    );

    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get table");
    let table_text = text_of(&out);
    assert!(table_text.contains("NAME"));
    assert!(table_text.contains("READY"));
    assert!(table_text.contains("STATUS"));
    assert!(table_text.contains("pod-a"));
    assert!(table_text.contains("pod-b"));
    assert!(!table_text.contains("NODE"));

    let mut wide_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Wide,
                show_labels: true,
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut wide_out,
    )
    .await
    .expect("get wide");
    let wide_text = text_of(&wide_out);
    assert!(wide_text.contains("NODE"));
    assert!(wide_text.contains("LABELS"));
    assert!(wide_text.contains("node-1"));
    assert!(wide_text.contains("pod/pod-b"));

    let mut name_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut name_out,
    )
    .await
    .expect("get name");
    let name_text = text_of(&name_out);
    assert!(name_text.contains("pod/pod-a"));
    assert!(name_text.contains("pod/pod-b"));
    env.server.seed_object(
        "apps",
        "v1",
        "deployments",
        Some("default"),
        "demo-app",
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo-app","namespace":"default"}}"#,
    );
    let mut deployment_name_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["deployments".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut deployment_name_out,
    )
    .await
    .expect("get deployments name");
    assert_eq!(text_of(&deployment_name_out), "deployment.apps/demo-app\n");

    let mut json_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("get json");
    let json_doc = parse_json(&json_out, ParseLimits::default()).expect("parse get json");
    assert_eq!(
        json_doc
            .get_field(json_doc.root(), "kind")
            .and_then(|id| json_doc.as_str(id)),
        Some("List")
    );
    let items = json_doc
        .get_field(json_doc.root(), "items")
        .and_then(|id| json_doc.array(id))
        .expect("items array");
    assert_eq!(items.len(), 2);

    let mut yaml_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Yaml,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut yaml_out,
    )
    .await
    .expect("get yaml");
    let yaml_text = text_of(&yaml_out);
    assert!(yaml_text.contains("kind: List"));
    assert!(yaml_text.contains("name: pod-a"));

    let mut jsonpath_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.items[*].metadata.name}".to_owned()),
                sort_by: Some(".metadata.name".to_owned()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut jsonpath_out,
    )
    .await
    .expect("get jsonpath");
    let jsonpath_text = text_of(&jsonpath_out);
    assert_eq!(jsonpath_text, "pod-a pod-b");

    let mut columns_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::CustomColumns(
                    "NAME:.metadata.name,PHASE:.status.phase".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut columns_out,
    )
    .await
    .expect("get custom columns");
    let columns_text = text_of(&columns_out);
    assert!(columns_text.contains("NAME"));
    assert!(columns_text.contains("PHASE"));
    assert!(columns_text.contains("Running"));

    let mut template_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::GoTemplate(
                    "{{range .items}}{{.metadata.name}} {{end}}".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut template_out,
    )
    .await
    .expect("get go-template");
    assert_eq!(text_of(&template_out), "pod-a pod-b ");

    let mut field_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            field_selector: Some("metadata.name=pod-a".to_owned()),
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut field_out,
    )
    .await
    .expect("get field selector");
    let field_text = text_of(&field_out);
    assert!(field_text.contains("pod/pod-a"));
    assert!(!field_text.contains("pod/pod-b"));

    let mut label_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            selector: Some("app=web".to_owned()),
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut label_out,
    )
    .await
    .expect("get label selector");
    let label_text = text_of(&label_out);
    assert!(label_text.contains("pod/pod-b"));
    assert!(!label_text.contains("pod/pod-a"));

    let watch_pod = pod_json("pod-watch", "web", "Running", "node-3", 0, true);
    env.server
        .add_watch_event("", "v1", "pods", Some("default"), "ADDED", &watch_pod);
    env.server
        .add_watch_event("", "v1", "pods", Some("default"), "MODIFIED", &watch_pod);
    env.server
        .add_watch_event("", "v1", "pods", Some("default"), "DELETED", &watch_pod);
    let mut watch_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut watch_out,
    )
    .await
    .expect("get watch");
    let watch_text = text_of(&watch_out);
    let occurrences = watch_text.matches("pod/pod-watch").count();
    assert!(
        occurrences >= 3,
        "expected streaming watch events in output:\n{watch_text}"
    );
}

#[tokio::test]
async fn get_list_items_inherit_api_version_and_kind_from_list_envelope() {
    let env = setup_env().await;
    env.server.set_raw_list_response(
        "deployments",
        r#"{"apiVersion":"apps/v1","kind":"DeploymentList","metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"demo","namespace":"default"}}]}"#,
    );

    let mut api_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["deployment.apps".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.items[0].apiVersion}".to_owned()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut api_out,
    )
    .await
    .expect("get deployment item apiVersion");
    assert_eq!(text_of(&api_out), "apps/v1");

    let mut kind_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["deployment.apps".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.items[0].kind}".to_owned()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut kind_out,
    )
    .await
    .expect("get deployment item kind");
    assert_eq!(text_of(&kind_out), "Deployment");
}

#[tokio::test]
async fn get_show_managed_fields_preserves_managed_fields() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-mf",
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-mf","namespace":"default","managedFields":[{"manager":"kctl-test","operation":"Update","apiVersion":"v1"}]}}"#,
    );
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            show_managed_fields: true,
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath(
                    "{.items[0].metadata.managedFields[*].manager}".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get with show-managed-fields");
    assert_eq!(text_of(&out), "kctl-test");
}

/// Runs `get pods [name]` on two pods that carry managed fields.
async fn get_managed_pods(
    name: Option<&str>,
    output: OutputOptions,
    show_managed_fields: bool,
) -> String {
    let env = setup_env().await;
    for name in ["a", "b"] {
        env.server.seed_object(
            "",
            "v1",
            "pods",
            Some("default"),
            name,
            &format!(
                r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"annotations":{{"n":"<a>&b"}},"managedFields":[{{"manager":"kctl-test","operation":"Update"}}],"name":"{name}","namespace":"default"}},"spec":{{"managedFields":1}}}}"#
            ),
        );
    }
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            names: name.map(str::to_owned).into_iter().collect(),
            output,
            show_managed_fields,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get pods");
    text_of(&out)
}

#[tokio::test]
async fn get_json_and_yaml_print_like_upstream_and_hide_managed_fields() {
    let output = |format| OutputOptions {
        format,
        ..OutputOptions::default()
    };
    // The resource version is whatever the test server assigned.
    let without_version = |text: String| -> String {
        text.split_inclusive('\n')
            .filter(|line| !line.contains("resourceVersion") || line.contains("\"\""))
            .collect()
    };

    let yaml = get_managed_pods(Some("a"), output(OutputFormat::Yaml), false).await;
    assert_eq!(
        without_version(yaml),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  annotations:\n    \"n\": <a>&b\n  name: a\n  namespace: default\nspec:\n  managedFields: 1\n"
    );

    let json = get_managed_pods(None, output(OutputFormat::Json), false).await;
    let mut expected = "{\n    \"apiVersion\": \"v1\",\n    \"items\": [\n".to_owned();
    for (name, end) in [("a", "        },\n"), ("b", "        }\n")] {
        expected.push_str("        {\n            \"apiVersion\": \"v1\",\n            \"kind\": \"Pod\",\n            \"metadata\": {\n                \"annotations\": {\n                    \"n\": \"\\u003ca\\u003e\\u0026b\"\n                },\n");
        expected.push_str("                \"name\": \"");
        expected.push_str(name);
        expected.push_str("\",\n                \"namespace\": \"default\"\n            },\n            \"spec\": {\n                \"managedFields\": 1\n            }\n");
        expected.push_str(end);
    }
    expected.push_str("    ],\n    \"kind\": \"List\",\n    \"metadata\": {\n        \"resourceVersion\": \"\"\n    }\n}\n");
    assert_eq!(without_version(json), expected);

    let list = get_managed_pods(None, output(OutputFormat::Yaml), false).await;
    assert!(!list.contains("kctl-test"), "{list}");
    assert!(
        list.ends_with("kind: List\nmetadata:\n  resourceVersion: \"\"\n"),
        "{list}"
    );
    for format in [OutputFormat::Json, OutputFormat::Yaml] {
        for name in [Some("a"), None] {
            let text = get_managed_pods(name, output(format.clone()), true).await;
            assert!(text.contains("kctl-test"), "{text}");
        }
    }
    let sorted = OutputOptions {
        sort_by: Some(".metadata.name".to_owned()),
        ..output(OutputFormat::Yaml)
    };
    assert_eq!(get_managed_pods(None, sorted, false).await, list);
}

#[tokio::test]
async fn diff_clean_after_apply_and_exit_one_after_local_change() {
    let env = setup_env().await;
    let golden = golden_kustomize_03();
    let tmp = TempDir::new("diff");
    let copy_root = tmp.path().join("case");
    copy_dir_recursive(&golden.join("input"), &copy_root);
    let overlay = copy_root.join("overlays/prod");

    let mut apply_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            kustomize: Some(overlay.clone()),
            ..ApplyArgs::default()
        },
        &mut apply_out,
    )
    .await
    .expect("apply");

    let mut diff_out = Vec::new();
    run_diff(
        &env.ctx,
        &DiffArgs {
            kustomize: Some(overlay.clone()),
            ..DiffArgs::default()
        },
        &mut diff_out,
    )
    .await
    .expect("clean diff");
    assert!(
        diff_out.is_empty(),
        "expected no diff after apply, got:\n{}",
        text_of(&diff_out)
    );

    let deployment_path = copy_root.join("base/deployment.yaml");
    let deployment = fs::read_to_string(&deployment_path).expect("read deployment");
    assert!(deployment.contains("replicas: 1"));
    fs::write(
        &deployment_path,
        deployment.replace("replicas: 1", "replicas: 3"),
    )
    .expect("write deployment");

    let mut changed_diff = Vec::new();
    let error = run_diff(
        &env.ctx,
        &DiffArgs {
            kustomize: Some(overlay),
            ..DiffArgs::default()
        },
        &mut changed_diff,
    )
    .await
    .expect_err("diff should report differences");
    assert_eq!(error.exit_code(), 1);
    assert_eq!(error.kind(), CmdErrorKind::DiffFound);
    let diff_text = text_of(&changed_diff);
    assert!(diff_text.contains("--- live"), "{diff_text}");
    assert!(diff_text.contains("+++ merged"), "{diff_text}");
    assert!(diff_text.contains("@@"), "{diff_text}");
    assert!(
        diff_text
            .lines()
            .any(|line| line.starts_with('-') && line.contains("replicas: 1")),
        "{diff_text}"
    );
    assert!(
        diff_text
            .lines()
            .any(|line| line.starts_with('+') && line.contains("replicas: 3")),
        "{diff_text}"
    );
}

#[tokio::test]
async fn diff_uses_server_side_dry_run_with_server_defaults() {
    let env = setup_env().await;
    let live = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","namespace":"default"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"demo"}},"template":{"metadata":{"labels":{"app":"demo"}},"spec":{"containers":[{"name":"web","image":"nginx:1.27"}]}}}}"#;
    env.server
        .seed_object("apps", "v1", "deployments", Some("default"), "demo", live);
    env.server.set_server_defaults(
        r#"{"spec":{"progressDeadlineSeconds":600,"revisionHistoryLimit":10,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":"25%","maxUnavailable":"25%"}}}}"#,
    );
    let tmp = TempDir::new("diff-defaults");
    let manifest = tmp.path().join("deployment.yaml");
    let yaml = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\n  namespace: default\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: demo\n  template:\n    metadata:\n      labels:\n        app: demo\n    spec:\n      containers:\n      - name: web\n        image: nginx:1.27\n";
    fs::write(&manifest, yaml).expect("write manifest");

    let mut clean_out = Vec::new();
    run_diff(
        &env.ctx,
        &DiffArgs {
            filename: Some(manifest.clone()),
            ..DiffArgs::default()
        },
        &mut clean_out,
    )
    .await
    .expect("clean diff with server defaults");
    assert!(
        clean_out.is_empty(),
        "expected no diff with server defaults, got:\n{}",
        text_of(&clean_out)
    );
    let log = env.server.request_log();
    assert!(
        log.iter()
            .any(|(method, target)| method == "GET" && target.contains("/deployments/demo")),
        "missing GET request: {log:?}"
    );
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH"
                && target.contains("/deployments/demo?")
                && target.contains("dryRun=All")
        }),
        "missing SSA dry-run PATCH request: {log:?}"
    );

    fs::write(&manifest, yaml.replace("replicas: 1", "replicas: 2"))
        .expect("write changed manifest");
    let mut changed_out = Vec::new();
    let error = run_diff(
        &env.ctx,
        &DiffArgs {
            filename: Some(manifest),
            ..DiffArgs::default()
        },
        &mut changed_out,
    )
    .await
    .expect_err("diff should report server-side difference");
    assert_eq!(error.exit_code(), 1);
    assert_eq!(error.kind(), CmdErrorKind::DiffFound);
    let diff_text = text_of(&changed_out);
    assert!(
        diff_text
            .lines()
            .any(|line| line.starts_with('-') && line.contains("replicas: 1")),
        "{diff_text}"
    );
    assert!(
        diff_text
            .lines()
            .any(|line| line.starts_with('+') && line.contains("replicas: 2")),
        "{diff_text}"
    );
}

#[tokio::test]
async fn patch_label_annotate_create_replace_delete_and_wait() {
    let env = setup_env().await;
    let pod_v1 = r#"{
      "apiVersion":"v1","kind":"Pod",
      "metadata":{"name":"pod-a","namespace":"default","labels":{"app":"web","keep":"yes"},"annotations":{"existing":"1"}},
      "spec":{"containers":[{"name":"web","image":"nginx:1.25","ports":[{"containerPort":80}]}]},
      "status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}]}
    }"#;
    env.server
        .seed_object("", "v1", "pods", Some("default"), "pod-a", pod_v1);

    let mut out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "pod-a".to_owned(),
            patch_type: PatchKind::Strategic,
            patch: Some(
                r#"{"spec":{"containers":[{"name":"web","image":"nginx:1.27"}]}}"#.to_owned(),
            ),
            ..PatchArgs::default()
        },
        &mut out,
    )
    .await
    .expect("strategic patch");
    assert_eq!(text_of(&out), "pod/pod-a patched\n");
    let stored = parse_json(
        env.server.stored_json("pods", "pod-a").unwrap().as_bytes(),
        ParseLimits::default(),
    )
    .unwrap();
    let containers = stored
        .get_field(stored.root(), "spec")
        .and_then(|spec| stored.get_field(spec, "containers"))
        .unwrap();
    let first = stored.array(containers).unwrap()[0];
    assert_eq!(
        stored
            .get_field(first, "image")
            .and_then(|id| stored.as_str(id)),
        Some("nginx:1.27")
    );
    assert!(stored.get_field(first, "ports").is_some());

    let mut merge_out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "pod-a".to_owned(),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"metadata":{"labels":{"tier":"backend"}}}"#.to_owned()),
            ..PatchArgs::default()
        },
        &mut merge_out,
    )
    .await
    .expect("merge patch");
    let stored = parse_json(
        env.server.stored_json("pods", "pod-a").unwrap().as_bytes(),
        ParseLimits::default(),
    )
    .unwrap();
    assert_eq!(
        stored
            .get_field(stored.root(), "metadata")
            .and_then(|meta| stored.get_field(meta, "labels"))
            .and_then(|labels| stored.get_field(labels, "tier"))
            .and_then(|id| stored.as_str(id)),
        Some("backend")
    );
    assert_eq!(
        stored
            .get_field(stored.root(), "metadata")
            .and_then(|meta| stored.get_field(meta, "labels"))
            .and_then(|labels| stored.get_field(labels, "keep"))
            .and_then(|id| stored.as_str(id)),
        Some("yes")
    );

    let tmp = TempDir::new("patch");
    let patch_file = tmp.path().join("json-patch.json");
    fs::write(
        &patch_file,
        r#"[{"op":"replace","path":"/spec/containers/0/image","value":"nginx:1.28"}]"#,
    )
    .unwrap();
    let mut json_patch_out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "pod-a".to_owned(),
            patch_type: PatchKind::Json,
            patch_file: Some(patch_file),
            ..PatchArgs::default()
        },
        &mut json_patch_out,
    )
    .await
    .expect("json patch");
    assert!(
        env.server
            .stored_json("pods", "pod-a")
            .unwrap()
            .contains("nginx:1.28")
    );

    // Dry-run patch must not mutate the stored object.
    let mut dry_out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "pod-a".to_owned(),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"metadata":{"labels":{"dry":"true"}}}"#.to_owned()),
            dry_run: DryRunMode::Client,
            ..PatchArgs::default()
        },
        &mut dry_out,
    )
    .await
    .expect("dry-run patch");
    assert!(text_of(&dry_out).contains("patched (dry run)"));
    assert!(
        !env.server
            .stored_json("pods", "pod-a")
            .unwrap()
            .contains("\"dry\"")
    );

    let mut label_out = Vec::new();
    run_label(
        &env.ctx,
        &MetaArgs {
            resource: "pod".to_owned(),
            names: vec!["pod-a".to_owned()],
            updates: vec!["team=core".to_owned(), "app=web".to_owned()],
            ..MetaArgs::default()
        },
        &mut label_out,
    )
    .await
    .expect("label");
    assert_eq!(text_of(&label_out), "pod/pod-a labeled\n");
    assert!(
        env.server
            .stored_json("pods", "pod-a")
            .unwrap()
            .contains("team=\\\"core\\\"")
            || env
                .server
                .stored_json("pods", "pod-a")
                .unwrap()
                .contains("\"team\":\"core\"")
    );
    let conflict = run_label(
        &env.ctx,
        &MetaArgs {
            resource: "pod".to_owned(),
            names: vec!["pod-a".to_owned()],
            updates: vec!["app=evil".to_owned()],
            overwrite: false,
            ..MetaArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("label conflict without overwrite");
    assert_eq!(conflict.kind(), CmdErrorKind::Conflict);
    run_label(
        &env.ctx,
        &MetaArgs {
            resource: "pod".to_owned(),
            names: vec!["pod-a".to_owned()],
            updates: vec!["app=evil".to_owned()],
            overwrite: true,
            ..MetaArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("label overwrite");
    assert!(
        env.server
            .stored_json("pods", "pod-a")
            .unwrap()
            .contains("evil")
    );

    let mut annotate_out = Vec::new();
    run_annotate(
        &env.ctx,
        &MetaArgs {
            resource: "pod".to_owned(),
            names: vec!["pod-a".to_owned()],
            updates: vec!["owner=platform".to_owned(), "existing-".to_owned()],
            ..MetaArgs::default()
        },
        &mut annotate_out,
    )
    .await
    .expect("annotate");
    assert_eq!(text_of(&annotate_out), "pod/pod-a annotated\n");
    let stored_annotations = parse_json(
        env.server.stored_json("pods", "pod-a").unwrap().as_bytes(),
        ParseLimits::default(),
    )
    .unwrap();
    let annotations = stored_annotations
        .get_field(stored_annotations.root(), "metadata")
        .and_then(|meta| stored_annotations.get_field(meta, "annotations"))
        .unwrap();
    assert_eq!(
        stored_annotations
            .get_field(annotations, "owner")
            .and_then(|id| stored_annotations.as_str(id)),
        Some("platform")
    );
    assert!(
        stored_annotations
            .get_field(annotations, "existing")
            .is_none()
    );

    let waiter_server = env.server.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        waiter_server.set_condition("pods", "pod-a", "Ready", "True");
    });
    let mut wait_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            names: vec!["pod-a".to_owned()],
            condition: "condition=Ready".to_owned(),
            timeout: Some(Duration::from_secs(3)),
            poll_interval: Some(Duration::from_millis(20)),
            ..WaitArgs::default()
        },
        &mut wait_out,
    )
    .await
    .expect("wait condition Ready");
    assert_eq!(text_of(&wait_out), "pod/pod-a condition met\n");

    let mut jsonpath_wait_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            names: vec!["pod-a".to_owned()],
            condition: "jsonpath={.status.phase}=Running".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(20)),
            ..WaitArgs::default()
        },
        &mut jsonpath_wait_out,
    )
    .await
    .expect("wait jsonpath");
    assert_eq!(text_of(&jsonpath_wait_out), "pod/pod-a condition met\n");

    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-slow",
        &pod_json("pod-slow", "api", "Pending", "", 0, false),
    );
    let slow_err = run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            names: vec!["pod-slow".to_owned()],
            condition: "condition=Ready=True".to_owned(),
            timeout: Some(Duration::from_millis(80)),
            poll_interval: Some(Duration::from_millis(15)),
            ..WaitArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("wait should time out");
    assert_eq!(slow_err.kind(), CmdErrorKind::Timeout);

    let deleter_server = env.server.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        deleter_server.remove_stored("pods", "pod-a");
    });
    let mut delete_wait_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod/pod-a".to_owned()],
            condition: "delete".to_owned(),
            timeout: Some(Duration::from_secs(3)),
            poll_interval: Some(Duration::from_millis(20)),
            ..WaitArgs::default()
        },
        &mut delete_wait_out,
    )
    .await
    .expect("wait delete");
    assert!(env.server.stored_json("pods", "pod-a").is_none());
    assert_eq!(text_of(&delete_wait_out), "pod/pod-a condition met\n");

    // create generators: namespace, configmap, secret
    let mut ns_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("namespace".to_owned()),
            name: Some("demo".to_owned()),
            ..CreateArgs::default()
        },
        &mut ns_out,
    )
    .await
    .expect("create namespace");
    assert!(env.server.stored_json("namespaces", "demo").is_some());
    assert!(text_of(&ns_out).contains("namespace/demo created"));

    let gen_file = tmp.path().join("literal.txt");
    fs::write(&gen_file, "from-file-value").unwrap();
    let env_file = tmp.path().join("sample.env");
    fs::write(&env_file, "ENV_A=alpha\n# comment\nENV_B=beta\n").unwrap();
    let mut cm_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-one".to_owned()),
            literals: vec!["A=1".to_owned(), "B=two".to_owned()],
            from_files: vec![format!("KEY={}", gen_file.display())],
            from_env_files: vec![env_file.display().to_string()],
            ..CreateArgs::default()
        },
        &mut cm_out,
    )
    .await
    .expect("create configmap");
    assert!(text_of(&cm_out).contains("configmap/cfg-one created"));
    let cfg = parse_json(
        env.server
            .stored_json("configmaps", "cfg-one")
            .unwrap()
            .as_bytes(),
        ParseLimits::default(),
    )
    .unwrap();
    let data = cfg.get_field(cfg.root(), "data").unwrap();
    assert_eq!(data_field(&cfg, data, "A").as_deref(), Some("1"));
    assert_eq!(
        data_field(&cfg, data, "KEY").as_deref(),
        Some("from-file-value")
    );
    assert_eq!(data_field(&cfg, data, "ENV_A").as_deref(), Some("alpha"));

    let mut secret_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("secret".to_owned()),
            name: Some("sec-one".to_owned()),
            literals: vec!["TOKEN=secret".to_owned()],
            secret_type: Some("Opaque".to_owned()),
            ..CreateArgs::default()
        },
        &mut secret_out,
    )
    .await
    .expect("create secret");
    assert!(text_of(&secret_out).contains("secret/sec-one created"));
    let secret = parse_json(
        env.server
            .stored_json("secrets", "sec-one")
            .unwrap()
            .as_bytes(),
        ParseLimits::default(),
    )
    .unwrap();
    assert_eq!(
        secret
            .get_field(secret.root(), "type")
            .and_then(|id| secret.as_str(id)),
        Some("Opaque")
    );
    assert_eq!(
        data_field(
            &secret,
            secret.get_field(secret.root(), "data").unwrap(),
            "TOKEN"
        )
        .as_deref(),
        Some(kctl_kubeconfig::encode_base64(b"secret").as_str())
    );

    // create -f and replace (PUT + --force delete/recreate)
    let create_manifest = tmp.path().join("cfg-file.yaml");
    fs::write(
        &create_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-file\ndata:\n  A: old\n",
    )
    .unwrap();
    let mut create_file_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(create_manifest.clone()),
            ..CreateArgs::default()
        },
        &mut create_file_out,
    )
    .await
    .expect("create -f");
    assert!(text_of(&create_file_out).contains("configmap/cfg-file created"));
    assert!(env.server.stored_json("configmaps", "cfg-file").is_some());

    fs::write(
        &create_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-file\ndata:\n  A: updated\n",
    )
    .unwrap();
    let mut replace_out = Vec::new();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(create_manifest.clone()),
            ..ReplaceArgs::default()
        },
        &mut replace_out,
    )
    .await
    .expect("replace");
    assert!(text_of(&replace_out).contains("configmap/cfg-file replaced"));
    assert!(
        env.server
            .stored_json("configmaps", "cfg-file")
            .unwrap()
            .contains("updated")
    );

    fs::write(
        &create_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-file\ndata:\n  A: forced\n",
    )
    .unwrap();
    let mut replace_force_out = Vec::new();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(create_manifest.clone()),
            force: true,
            ..ReplaceArgs::default()
        },
        &mut replace_force_out,
    )
    .await
    .expect("replace --force");
    assert!(text_of(&replace_force_out).contains("configmap/cfg-file replaced"));
    assert!(
        env.server
            .stored_json("configmaps", "cfg-file")
            .unwrap()
            .contains("forced")
    );

    // delete named, ignore-not-found, and delete -f
    let mut delete_out = Vec::new();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cfg-one".to_owned()],
            ..DeleteArgs::default()
        },
        &mut delete_out,
    )
    .await
    .expect("delete named");
    assert_eq!(text_of(&delete_out), "configmap \"cfg-one\" deleted\n");
    assert!(env.server.stored_json("configmaps", "cfg-one").is_none());
    let missing = run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cfg-one".to_owned()],
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("delete missing object");
    assert_eq!(missing.kind(), CmdErrorKind::NotFound);
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cfg-one".to_owned()],
            ignore_not_found: true,
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("delete ignore-not-found");
    run_delete(
        &env.ctx,
        &DeleteArgs {
            filename: Some(create_manifest),
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("delete -f");
    assert!(env.server.stored_json("configmaps", "cfg-file").is_none());

    // delete with label selector and --all
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-x",
        &pod_json("pod-x", "web", "Running", "", 0, true),
    );
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-y",
        &pod_json("pod-y", "api", "Running", "", 0, true),
    );
    let mut selector_delete_out = Vec::new();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["pods".to_owned()],
            selector: Some("app=web".to_owned()),
            ..DeleteArgs::default()
        },
        &mut selector_delete_out,
    )
    .await
    .expect("delete selector");
    let selector_text = text_of(&selector_delete_out);
    assert!(selector_text.contains("pod \"pod-x\" deleted"));
    assert!(!selector_text.contains("pod-y"));
    assert!(env.server.stored_json("pods", "pod-x").is_none());
    assert!(env.server.stored_json("pods", "pod-y").is_some());
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["pods".to_owned()],
            all: true,
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("delete --all");
    assert!(env.server.stored_json("pods", "pod-y").is_none());
    assert!(env.server.stored_json("pods", "pod-slow").is_none());
}

#[tokio::test]
async fn config_subcommands_cover_contexts_view_and_mutations() {
    let tmp = TempDir::new("config");
    let kubeconfig = tmp.path().join("config");
    let yaml = r#"apiVersion: v1
kind: Config
current-context: ctx-a
clusters:
- name: cl-a
  cluster:
    server: http://127.0.0.1:1
- name: cl-b
  cluster:
    server: http://127.0.0.1:2
      insecure-skip-tls-verify: true
contexts:
- name: ctx-a
  context:
    cluster: cl-a
    user: u-a
    namespace: ns-a
- name: ctx-b
  context:
    cluster: cl-b
    user: u-b
    namespace: ns-b
users:
- name: u-a
  user:
    token: super-secret-token
- name: u-b
  user:
    token: other-token
"#;
    // Fix indentation for insecure-skip-tls-verify field to be valid YAML.
    let yaml = yaml.replace(
        "    server: http://127.0.0.1:2\n      insecure-skip-tls-verify: true",
        "    server: http://127.0.0.1:2\n    insecure-skip-tls-verify: true",
    );
    fs::write(&kubeconfig, yaml).unwrap();

    let mut contexts_out = Vec::new();
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::GetContexts,

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut contexts_out,
    )
    .expect("get-contexts");
    let contexts_text = text_of(&contexts_out);
    assert!(contexts_text.contains("CURRENT"));
    assert!(contexts_text.contains("ctx-a"));
    assert!(contexts_text.contains("ctx-b"));
    assert!(contexts_text.lines().any(|line| line.starts_with('*')));

    let mut current_out = Vec::new();
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::CurrentContext,

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut current_out,
    )
    .expect("current-context");
    assert_eq!(text_of(&current_out), "ctx-a\n");

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::UseContext {
                name: "ctx-b".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("use-context");
    let loaded = load_from_paths([&kubeconfig]).expect("reload");
    assert_eq!(loaded.current_context.as_deref(), Some("ctx-b"));

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetContext {
                name: "ctx-c".to_owned(),
                cluster: Some("cl-b".to_owned()),
                user: Some("u-b".to_owned()),
                namespace: Some("ns-c".to_owned()),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-context");
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCluster {
                name: "cl-new".to_owned(),
                server: Some("https://example.invalid".to_owned()),
                certificate_authority: Some("/tmp/ca.crt".to_owned()),
                insecure_skip_tls_verify: Some(true),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-cluster");
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCredentials {
                name: "u-new".to_owned(),
                token: Some("new-token".to_owned()),
                username: Some("admin".to_owned()),
                password: Some("pw".to_owned()),
                client_certificate: Some("/tmp/client.crt".to_owned()),
                client_key: Some("/tmp/client.key".to_owned()),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-credentials");
    let loaded = load_from_paths([&kubeconfig]).expect("reload mutations");
    let ctx_c = loaded.contexts.get("ctx-c").expect("ctx-c");
    assert_eq!(ctx_c.cluster, "cl-b");
    assert_eq!(ctx_c.user, "u-b");
    assert_eq!(ctx_c.namespace.as_deref(), Some("ns-c"));
    let cluster_new = loaded.clusters.get("cl-new").expect("cl-new");
    assert_eq!(cluster_new.server, "https://example.invalid");
    assert_eq!(cluster_new.insecure_skip_tls_verify, Some(true));
    let user_new = loaded.users.get("u-new").expect("u-new");
    assert_eq!(
        user_new
            .token
            .as_ref()
            .map(kctl_kubeconfig::SecretString::expose_secret),
        Some("new-token")
    );
    assert_eq!(user_new.username.as_deref(), Some("admin"));

    let mut view_out = Vec::new();
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::View {
                minify: true,
                raw: false,
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut view_out,
    )
    .expect("view minify redacted");
    let view_text = text_of(&view_out);
    assert!(view_text.contains("ctx-b"));
    assert!(!view_text.contains("ctx-a"));
    assert!(view_text.contains("REDACTED"));
    assert!(!view_text.contains("super-secret-token"));

    let mut raw_view = Vec::new();
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig),
            action: ConfigAction::View {
                minify: false,
                raw: true,
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut raw_view,
    )
    .expect("view raw");
    let raw_text = text_of(&raw_view);
    assert!(raw_text.contains("super-secret-token"));
    assert!(raw_text.contains("ctx-a"));
}

#[tokio::test]
async fn patch_replace_and_get_route_subresource_paths() {
    let env = setup_env().await;
    let pod_v1 = r#"{
      "apiVersion":"v1","kind":"Pod",
      "metadata":{"name":"pod-a","namespace":"default"},
      "spec":{"containers":[{"name":"web","image":"nginx:1.25"}]},
      "status":{"phase":"Pending"}
    }"#;
    env.server
        .seed_object("", "v1", "pods", Some("default"), "pod-a", pod_v1);

    let mut out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "pod-a".to_owned(),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"status":{"phase":"Running"}}"#.to_owned()),
            subresource: Some("status".to_owned()),
            ..PatchArgs::default()
        },
        &mut out,
    )
    .await
    .expect("patch status subresource");
    assert_eq!(text_of(&out), "pod/pod-a patched\n");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH" && target.starts_with("/api/v1/namespaces/default/pods/pod-a/status")
        }),
        "missing subresource PATCH request: {log:?}"
    );
    let stored = stored_doc(&env.server, "pods", "pod-a");
    assert_eq!(
        str_at(&stored, &["status", "phase"]).as_deref(),
        Some("Running")
    );

    let mut get_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pod".to_owned()],
            names: vec!["pod-a".to_owned()],
            subresource: Some("status".to_owned()),
            ..GetArgs::default()
        },
        &mut get_out,
    )
    .await
    .expect("get status subresource");
    let get_text = text_of(&get_out);
    assert!(get_text.contains("NAME"));
    assert!(get_text.contains("pod-a"));
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "GET" && target.starts_with("/api/v1/namespaces/default/pods/pod-a/status")
        }),
        "missing subresource GET request: {log:?}"
    );

    let tmp = TempDir::new("replace-status");
    let manifest = tmp.path().join("pod.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\nspec:\n  containers:\n  - name: web\n    image: nginx:1.27\nstatus:\n  phase: Running\n",
    )
    .unwrap();
    env.server.clear_log();
    let mut replace_out = Vec::new();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(manifest),
            subresource: Some("status".to_owned()),
            ..ReplaceArgs::default()
        },
        &mut replace_out,
    )
    .await
    .expect("replace status subresource");
    assert_eq!(text_of(&replace_out), "pod/pod-a replaced\n");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PUT" && target.starts_with("/api/v1/namespaces/default/pods/pod-a/status")
        }),
        "missing subresource PUT request: {log:?}"
    );
}

#[tokio::test]
async fn create_imperative_generators_and_dry_run_modes() {
    let env = setup_env().await;

    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("deployment".to_owned()),
            name: Some("web".to_owned()),
            image: vec!["nginx:1.25".to_owned()],
            replicas: Some(2),
            port: Some(8080),
            command: vec!["/bin/sh".to_owned(), "-c".to_owned(), "echo hi".to_owned()],
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create deployment");
    assert_eq!(text_of(&out), "deployment.apps/web created\n");
    let deploy = stored_doc(&env.server, "deployments", "web");
    assert_eq!(str_at(&deploy, &["apiVersion"]).as_deref(), Some("apps/v1"));
    assert_eq!(str_at(&deploy, &["kind"]).as_deref(), Some("Deployment"));
    assert_eq!(
        str_at(&deploy, &["metadata", "labels", "app"]).as_deref(),
        Some("web")
    );
    assert_eq!(
        deploy
            .get_field(node_at(&deploy, deploy.root(), &["spec"]), "replicas")
            .and_then(|id| deploy.as_i64(id)),
        Some(2)
    );
    assert_eq!(
        str_at(&deploy, &["spec", "selector", "matchLabels", "app"]).as_deref(),
        Some("web")
    );
    let containers = array_at(&deploy, &["spec", "template", "spec", "containers"]);
    assert_eq!(containers.len(), 1);
    let container = containers[0];
    assert_eq!(str_field(&deploy, container, "name"), Some("nginx"));
    assert_eq!(str_field(&deploy, container, "image"), Some("nginx:1.25"));
    let container_ports = deploy
        .get_field(container, "ports")
        .and_then(|id| deploy.array(id))
        .expect("container ports");
    assert_eq!(
        container_ports
            .first()
            .and_then(|&port| deploy.get_field(port, "containerPort"))
            .and_then(|id| deploy.as_i64(id)),
        Some(8080)
    );
    let command_value = deploy
        .get_field(container, "command")
        .map(|id| render_node(&deploy, id))
        .unwrap_or_default();
    assert!(command_value.contains("echo hi"));

    let mut service_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::Service {
                service_type: "NodePort".to_owned(),
                name: "api".to_owned(),
                tcp: vec!["80:8080".to_owned(), "443:8443".to_owned()],
                cluster_ip: None,
                node_port: Some(30080),
                external_name: None,
            }),
            ..CreateArgs::default()
        },
        &mut service_out,
    )
    .await
    .expect("create service");
    let service = stored_doc(&env.server, "services", "api");
    assert_eq!(str_at(&service, &["kind"]).as_deref(), Some("Service"));
    assert_eq!(
        str_at(&service, &["spec", "type"]).as_deref(),
        Some("NodePort")
    );
    assert_eq!(
        str_at(&service, &["spec", "selector", "app"]).as_deref(),
        Some("api")
    );
    let service_ports = array_at(&service, &["spec", "ports"]);
    assert_eq!(service_ports.len(), 2);
    let first_port = service_ports[0];
    assert_eq!(str_field(&service, first_port, "name"), Some("80-8080"));
    assert_eq!(
        service
            .get_field(first_port, "port")
            .and_then(|id| service.as_i64(id)),
        Some(80)
    );
    assert_eq!(
        service
            .get_field(first_port, "targetPort")
            .and_then(|id| service.as_i64(id)),
        Some(8080)
    );
    assert_eq!(
        service
            .get_field(first_port, "nodePort")
            .and_then(|id| service.as_i64(id)),
        Some(30080)
    );

    let mut external_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("service-externalname".to_owned()),
            name: Some("ext".to_owned()),
            external_name: Some("example.com".to_owned()),
            ..CreateArgs::default()
        },
        &mut external_out,
    )
    .await
    .expect("create externalname service");
    let external = stored_doc(&env.server, "services", "ext");
    assert_eq!(
        str_at(&external, &["spec", "type"]).as_deref(),
        Some("ExternalName")
    );
    assert_eq!(
        str_at(&external, &["spec", "externalName"]).as_deref(),
        Some("example.com")
    );

    let mut job_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::Job {
                name: "job-one".to_owned(),
                image: Some("busybox".to_owned()),
                from: None,
                command: vec!["/bin/sh".to_owned(), "-c".to_owned(), "echo hi".to_owned()],
            }),
            ..CreateArgs::default()
        },
        &mut job_out,
    )
    .await
    .expect("create job");
    let job = stored_doc(&env.server, "jobs", "job-one");
    assert_eq!(str_at(&job, &["apiVersion"]).as_deref(), Some("batch/v1"));
    assert_eq!(str_at(&job, &["kind"]).as_deref(), Some("Job"));
    assert_eq!(
        str_at(&job, &["spec", "template", "spec", "restartPolicy"]).as_deref(),
        Some("Never")
    );
    let job_containers = array_at(&job, &["spec", "template", "spec", "containers"]);
    assert_eq!(job_containers.len(), 1);
    let job_container = job_containers[0];
    assert_eq!(str_field(&job, job_container, "name"), Some("job-one"));
    assert_eq!(str_field(&job, job_container, "image"), Some("busybox"));
    let job_command = job
        .get_field(job_container, "command")
        .map(|id| render_node(&job, id))
        .unwrap_or_default();
    assert!(job_command.contains("echo hi"));

    env.server.seed_object(
        "batch",
        "v1",
        "cronjobs",
        Some("default"),
        "source-cron",
        r#"{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"source-cron","namespace":"default"},"spec":{"schedule":"0 * * * *","jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"worker","image":"busybox"}],"restartPolicy":"OnFailure"}}}}}}"#,
    );
    let mut job_from_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::Job {
                name: "from-job".to_owned(),
                image: None,
                from: Some("cronjob/source-cron".to_owned()),
                command: Vec::new(),
            }),
            ..CreateArgs::default()
        },
        &mut job_from_out,
    )
    .await
    .expect("create job from cronjob");
    let from_job = stored_doc(&env.server, "jobs", "from-job");
    assert_eq!(
        str_at(&from_job, &["spec", "template", "spec", "restartPolicy"]).as_deref(),
        Some("OnFailure")
    );
    let from_containers = array_at(&from_job, &["spec", "template", "spec", "containers"]);
    assert_eq!(
        str_field(&from_job, from_containers[0], "image"),
        Some("busybox")
    );

    let mut cron_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("cronjob".to_owned()),
            name: Some("cron-one".to_owned()),
            image: vec!["busybox".to_owned()],
            schedule: Some("*/5 * * * *".to_owned()),
            restart: Some("Never".to_owned()),
            command: vec!["date".to_owned()],
            ..CreateArgs::default()
        },
        &mut cron_out,
    )
    .await
    .expect("create cronjob");
    let cron = stored_doc(&env.server, "cronjobs", "cron-one");
    assert_eq!(str_at(&cron, &["apiVersion"]).as_deref(), Some("batch/v1"));
    assert_eq!(str_at(&cron, &["kind"]).as_deref(), Some("CronJob"));
    assert_eq!(
        str_at(&cron, &["spec", "schedule"]).as_deref(),
        Some("*/5 * * * *")
    );
    assert_eq!(
        str_at(
            &cron,
            &[
                "spec",
                "jobTemplate",
                "spec",
                "template",
                "spec",
                "restartPolicy"
            ]
        )
        .as_deref(),
        Some("Never")
    );
    let cron_containers = array_at(
        &cron,
        &[
            "spec",
            "jobTemplate",
            "spec",
            "template",
            "spec",
            "containers",
        ],
    );
    assert_eq!(
        str_field(&cron, cron_containers[0], "name"),
        Some("cron-one")
    );
    assert_eq!(
        str_field(&cron, cron_containers[0], "image"),
        Some("busybox")
    );

    let mut sa_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::ServiceAccount {
                name: "sa-one".to_owned(),
            }),
            ..CreateArgs::default()
        },
        &mut sa_out,
    )
    .await
    .expect("create serviceaccount");
    let sa = stored_doc(&env.server, "serviceaccounts", "sa-one");
    assert_eq!(str_at(&sa, &["kind"]).as_deref(), Some("ServiceAccount"));

    let mut ingress_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::Ingress {
                name: "ing-one".to_owned(),
                class_name: Some("nginx".to_owned()),
                rules: vec![
                    "example.com/foo*=svc:8080".to_owned(),
                    "example.com/bar=other:9090".to_owned(),
                ],
                default_backend: Some("defaultsvc:80".to_owned()),
            }),
            ..CreateArgs::default()
        },
        &mut ingress_out,
    )
    .await
    .expect("create ingress");
    let ingress = stored_doc(&env.server, "ingresses", "ing-one");
    assert_eq!(
        str_at(&ingress, &["apiVersion"]).as_deref(),
        Some("networking.k8s.io/v1")
    );
    assert_eq!(str_at(&ingress, &["kind"]).as_deref(), Some("Ingress"));
    assert_eq!(
        str_at(&ingress, &["spec", "ingressClassName"]).as_deref(),
        Some("nginx")
    );
    assert_eq!(
        str_at(&ingress, &["spec", "defaultBackend", "service", "name"]).as_deref(),
        Some("defaultsvc")
    );
    let ingress_rules = array_at(&ingress, &["spec", "rules"]);
    assert_eq!(ingress_rules.len(), 1);
    assert_eq!(
        str_field(&ingress, ingress_rules[0], "host"),
        Some("example.com")
    );
    let paths = ingress
        .get_field(ingress_rules[0], "http")
        .and_then(|http| ingress.get_field(http, "paths"))
        .and_then(|node| ingress.array(node))
        .expect("ingress paths");
    assert_eq!(paths.len(), 2);
    assert_eq!(str_field(&ingress, paths[0], "path"), Some("/foo"));
    assert_eq!(str_field(&ingress, paths[0], "pathType"), Some("Prefix"));
    assert_eq!(str_field(&ingress, paths[1], "path"), Some("/bar"));
    assert_eq!(str_field(&ingress, paths[1], "pathType"), Some("Exact"));

    let mut role_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::Role {
                name: "pod-reader".to_owned(),
                verbs: vec!["get".to_owned(), "list".to_owned()],
                resources: vec!["pods".to_owned(), "deployments.apps".to_owned()],
                resource_names: vec!["foo".to_owned()],
            }),
            ..CreateArgs::default()
        },
        &mut role_out,
    )
    .await
    .expect("create role");
    let role = stored_doc(&env.server, "roles", "pod-reader");
    assert_eq!(
        str_at(&role, &["apiVersion"]).as_deref(),
        Some("rbac.authorization.k8s.io/v1")
    );
    assert_eq!(str_at(&role, &["kind"]).as_deref(), Some("Role"));
    let role_rules = array_at(&role, &["rules"]);
    assert_eq!(role_rules.len(), 2);
    let core_rule = role_rules
        .iter()
        .copied()
        .find(|&rule| render_node(&role, node_at(&role, rule, &["apiGroups"])) == r#"[""]"#)
        .expect("core rule");
    assert_eq!(
        render_node(&role, node_at(&role, core_rule, &["resources"])),
        r#"["pods"]"#
    );
    assert_eq!(
        render_node(&role, node_at(&role, core_rule, &["verbs"])),
        r#"["get","list"]"#
    );
    assert_eq!(
        render_node(&role, node_at(&role, core_rule, &["resourceNames"])),
        r#"["foo"]"#
    );

    let mut cluster_role_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::ClusterRole {
                name: "node-reader".to_owned(),
                verbs: vec!["get".to_owned()],
                resources: vec!["nodes".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
                aggregation_rule: Vec::new(),
            }),
            ..CreateArgs::default()
        },
        &mut cluster_role_out,
    )
    .await
    .expect("create clusterrole");
    let cluster_role = stored_doc(&env.server, "clusterroles", "node-reader");
    assert_eq!(
        str_at(&cluster_role, &["kind"]).as_deref(),
        Some("ClusterRole")
    );
    assert!(
        cluster_role
            .get_field(cluster_role.root(), "metadata")
            .and_then(|meta| cluster_role.get_field(meta, "namespace"))
            .is_none()
    );

    let mut binding_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::RoleBinding {
                name: "rb".to_owned(),
                role: Some("pod-reader".to_owned()),
                cluster_role: None,
                service_accounts: vec!["team:sa".to_owned()],
                users: vec!["alice".to_owned()],
                groups: vec!["devs".to_owned()],
            }),
            ..CreateArgs::default()
        },
        &mut binding_out,
    )
    .await
    .expect("create rolebinding");
    let binding = stored_doc(&env.server, "rolebindings", "rb");
    assert_eq!(
        str_at(&binding, &["roleRef", "apiGroup"]).as_deref(),
        Some("rbac.authorization.k8s.io")
    );
    assert_eq!(
        str_at(&binding, &["roleRef", "kind"]).as_deref(),
        Some("Role")
    );
    assert_eq!(
        str_at(&binding, &["roleRef", "name"]).as_deref(),
        Some("pod-reader")
    );
    let subjects = array_at(&binding, &["subjects"]);
    assert_eq!(subjects.len(), 3);
    assert_eq!(str_field(&binding, subjects[0], "kind"), Some("User"));
    assert_eq!(str_field(&binding, subjects[0], "name"), Some("alice"));
    assert_eq!(str_field(&binding, subjects[1], "kind"), Some("Group"));
    assert_eq!(
        str_field(&binding, subjects[2], "kind"),
        Some("ServiceAccount")
    );
    assert_eq!(str_field(&binding, subjects[2], "name"), Some("sa"));
    assert_eq!(str_field(&binding, subjects[2], "namespace"), Some("team"));

    let mut cluster_binding_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::ClusterRoleBinding {
                name: "crb".to_owned(),
                role: None,
                cluster_role: Some("node-reader".to_owned()),
                service_accounts: vec!["ops:sa2".to_owned()],
                users: Vec::new(),
                groups: vec!["admins".to_owned()],
            }),
            ..CreateArgs::default()
        },
        &mut cluster_binding_out,
    )
    .await
    .expect("create clusterrolebinding");
    let cluster_binding = stored_doc(&env.server, "clusterrolebindings", "crb");
    assert_eq!(
        str_at(&cluster_binding, &["kind"]).as_deref(),
        Some("ClusterRoleBinding")
    );
    assert_eq!(
        str_at(&cluster_binding, &["roleRef", "kind"]).as_deref(),
        Some("ClusterRole")
    );
    assert_eq!(
        str_at(&cluster_binding, &["roleRef", "name"]).as_deref(),
        Some("node-reader")
    );

    let mut dry_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::ServiceAccount {
                name: "dry-sa".to_owned(),
            }),
            dry_run: DryRunMode::Client,
            ..CreateArgs::default()
        },
        &mut dry_out,
    )
    .await
    .expect("dry-run client create");
    assert_eq!(
        text_of(&dry_out),
        "serviceaccount/dry-sa created (dry run)\n"
    );
    assert!(
        env.server
            .stored_json("serviceaccounts", "dry-sa")
            .is_none()
    );

    env.server.clear_log();
    let mut server_dry_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::Deployment {
                name: "srv-dry".to_owned(),
                image: vec!["nginx".to_owned()],
                replicas: None,
                port: None,
                command: Vec::new(),
            }),
            dry_run: DryRunMode::Server,
            ..CreateArgs::default()
        },
        &mut server_dry_out,
    )
    .await
    .expect("dry-run server create");
    assert!(text_of(&server_dry_out).contains("deployment.apps/srv-dry created (server dry run)"));
    assert!(env.server.stored_json("deployments", "srv-dry").is_none());
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST"
                && target.starts_with("/apis/apps/v1/namespaces/default/deployments?")
                && target.contains("dryRun=All")
        }),
        "missing server dry-run create request: {log:?}"
    );
}

#[tokio::test]
async fn config_extended_subcommands_cover_mutations_and_property_paths() {
    let tmp = TempDir::new("config-extended");
    let kubeconfig = tmp.path().join("config");
    fs::write(
        &kubeconfig,
        r#"apiVersion: v1
kind: Config
current-context: ctx-a
clusters:
- name: cl-a
  cluster:
    server: http://127.0.0.1:1
- name: cl-b
  cluster:
    server: http://127.0.0.1:2
contexts:
- name: ctx-a
  context:
    cluster: cl-a
    user: u-a
- name: ctx-b
  context:
    cluster: cl-b
    user: u-b
    namespace: ns-b
users:
- name: u-a
  user:
    token: token-a
- name: u-b
  user:
    token: token-b
"#,
    )
    .unwrap();

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::RenameContext {
                old_name: "ctx-a".to_owned(),
                new_name: "ctx-z".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("rename-context");
    let loaded = load_from_paths([&kubeconfig]).expect("reload rename");
    assert_eq!(loaded.current_context.as_deref(), Some("ctx-z"));
    assert!(loaded.contexts.contains_key("ctx-z"));
    assert!(!loaded.contexts.contains_key("ctx-a"));

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::Set {
                property: "clusters.cl-b.server".to_owned(),
                value: "https://new.invalid".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("config set cluster server");
    let loaded = load_from_paths([&kubeconfig]).expect("reload set cluster");
    assert_eq!(
        loaded
            .clusters
            .get("cl-b")
            .map(|cluster| cluster.server.as_str()),
        Some("https://new.invalid")
    );

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::Set {
                property: "preferences.colors".to_owned(),
                value: "true".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("config set preferences");
    let loaded = load_from_paths([&kubeconfig]).expect("reload set preferences");
    assert_eq!(loaded.preferences.colors, Some(true));

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::Set {
                property: "users.u-a.token".to_owned(),
                value: "new-token".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("config set token");
    let loaded = load_from_paths([&kubeconfig]).expect("reload set token");
    assert_eq!(
        loaded
            .users
            .get("u-a")
            .and_then(|user| user.token.as_ref())
            .map(kctl_kubeconfig::SecretString::expose_secret),
        Some("new-token")
    );

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::Unset {
                property: "current-context".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("config unset current-context");
    let loaded = load_from_paths([&kubeconfig]).expect("reload unset current");
    assert!(loaded.current_context.is_none());

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::Unset {
                property: "contexts.ctx-b.namespace".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("config unset namespace");
    let loaded = load_from_paths([&kubeconfig]).expect("reload unset namespace");
    assert!(
        loaded
            .contexts
            .get("ctx-b")
            .and_then(|context| context.namespace.as_deref())
            .is_none()
    );

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::UseContext {
                name: "ctx-z".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("use-context restore");
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetContextCurrent {
                cluster: None,
                user: None,
                namespace: Some("ns-current".to_owned()),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-context --current");
    let loaded = load_from_paths([&kubeconfig]).expect("reload current context");
    assert_eq!(loaded.current_context.as_deref(), Some("ctx-z"));
    assert_eq!(
        loaded
            .contexts
            .get("ctx-z")
            .and_then(|context| context.namespace.as_deref()),
        Some("ns-current")
    );

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::DeleteContext {
                name: "ctx-b".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("delete-context");
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::DeleteCluster {
                name: "cl-a".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("delete-cluster");
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::DeleteUser {
                name: "u-b".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("delete-user");
    let loaded = load_from_paths([&kubeconfig]).expect("reload deletes");
    assert!(!loaded.contexts.contains_key("ctx-b"));
    assert!(!loaded.clusters.contains_key("cl-a"));
    assert!(!loaded.users.contains_key("u-b"));
    let missing = run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig),
            action: ConfigAction::DeleteCluster {
                name: "cl-a".to_owned(),
            },

            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect_err("delete missing cluster");
    assert_eq!(missing.kind(), CmdErrorKind::Kubeconfig);
}

#[tokio::test]
async fn apply_prune_requires_selector_and_preserves_applied_objects() {
    let env = setup_env().await;
    let tmp = TempDir::new("prune");
    let manifest = tmp.path().join("configmap.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: new-cm\n  labels:\n    app: web\ndata:\n  A: new\n",
    )
    .unwrap();
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "old-cm",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"old-cm","namespace":"default","labels":{"app":"web"},"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{}"}},"data":{"A":"old"}}"#,
    );
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "keep-cm",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"keep-cm","namespace":"default","labels":{"app":"web"}},"data":{"A":"keep"}}"#,
    );
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "other-cm",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"other-cm","namespace":"default","labels":{"app":"other"},"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{}"}},"data":{"A":"other"}}"#,
    );

    let missing_selector = run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            prune: true,
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("prune without selector must fail");
    assert_eq!(missing_selector.kind(), CmdErrorKind::Usage);

    let mut dry_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            prune: true,
            selector: Some("app=web".to_owned()),
            dry_run: DryRunMode::Client,
            ..ApplyArgs::default()
        },
        &mut dry_out,
    )
    .await
    .expect("apply prune dry-run");
    let dry_text = text_of(&dry_out);
    assert!(dry_text.contains("configmap/new-cm created (dry run)"));
    assert!(dry_text.contains("configmap/old-cm pruned (dry run)"));
    assert!(env.server.stored_json("configmaps", "new-cm").is_none());
    assert!(env.server.stored_json("configmaps", "old-cm").is_some());

    let mut apply_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            prune: true,
            selector: Some("app=web".to_owned()),
            prune_allowlist: vec!["core/v1/ConfigMap".to_owned()],
            ..ApplyArgs::default()
        },
        &mut apply_out,
    )
    .await
    .expect("apply prune");
    let apply_text = text_of(&apply_out);
    assert!(apply_text.contains("configmap/new-cm created"));
    assert!(apply_text.contains("configmap/old-cm pruned"));
    assert!(env.server.stored_json("configmaps", "new-cm").is_some());
    assert!(env.server.stored_json("configmaps", "old-cm").is_none());
    assert!(env.server.stored_json("configmaps", "keep-cm").is_some());
    assert!(env.server.stored_json("configmaps", "other-cm").is_some());
}

#[tokio::test]
async fn get_multi_kind_prefixes_tables_and_jsonpath_as_json_wraps_array() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-b",
        &pod_json("pod-b", "web", "Running", "node-1", 0, true),
    );
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "api", "Running", "node-2", 0, true),
    );
    env.server.seed_object(
        "apps",
        "v1",
        "deployments",
        Some("default"),
        "demo",
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","namespace":"default"},"spec":{"replicas":1},"status":{"readyReplicas":1}}"#,
    );
    env.server.seed_object(
        "",
        "v1",
        "services",
        Some("default"),
        "svc-one",
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-one","namespace":"default"},"spec":{"type":"ClusterIP","ports":[{"port":80}]}}"#,
    );

    let mut multi_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["deployments,services".to_owned()],
            ..GetArgs::default()
        },
        &mut multi_out,
    )
    .await
    .expect("multi-kind get");
    let multi_text = text_of(&multi_out);
    assert!(
        multi_text.contains("deployment.apps/demo"),
        "missing deployment.apps prefix:\n{multi_text}"
    );
    assert!(
        multi_text.contains("service/svc-one"),
        "missing service prefix:\n{multi_text}"
    );
    assert!(
        multi_text.contains("\n\nNAME"),
        "missing blank line between table outputs:\n{multi_text}"
    );

    let mut json_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPathAsJson("{.items[*].metadata.name}".to_owned()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("jsonpath-as-json");
    let json_text = text_of(&json_out);
    assert!(json_text.starts_with("[\n"));
    assert!(json_text.ends_with("]\n"));
    let parsed =
        parse_json(json_text.as_bytes(), ParseLimits::default()).expect("parse jsonpath-as-json");
    let items = parsed
        .array(parsed.root())
        .expect("jsonpath-as-json should be an array");
    assert_eq!(items.len(), 2);
}

#[tokio::test]
async fn info_api_resources_api_versions_and_version() {
    let env = setup_env().await;

    let mut resources_out = Vec::new();
    run_api_resources(&env.ctx, &ApiResourcesArgs::default(), &mut resources_out)
        .expect("api-resources");
    let resources_text = text_of(&resources_out);
    assert!(resources_text.contains("NAME"));
    assert!(resources_text.contains("SHORTNAMES"));
    assert!(resources_text.contains("APIVERSION"));
    assert!(resources_text.contains("NAMESPACED"));
    assert!(resources_text.contains("KIND"));
    assert!(resources_text.contains("pods"));
    assert!(resources_text.contains("deployments"));
    assert!(resources_text.contains("apps/v1"));

    let mut namespaced_out = Vec::new();
    run_api_resources(
        &env.ctx,
        &ApiResourcesArgs {
            namespaced: Some(true),
            ..ApiResourcesArgs::default()
        },
        &mut namespaced_out,
    )
    .expect("api-resources namespaced");
    let namespaced_text = text_of(&namespaced_out);
    assert!(namespaced_text.contains("pods"));
    assert!(
        !namespaced_text
            .lines()
            .any(|line| line.starts_with("namespaces "))
    );

    let mut cluster_scoped_out = Vec::new();
    run_api_resources(
        &env.ctx,
        &ApiResourcesArgs {
            namespaced: Some(false),
            ..ApiResourcesArgs::default()
        },
        &mut cluster_scoped_out,
    )
    .expect("api-resources non-namespaced");
    let cluster_scoped_text = text_of(&cluster_scoped_out);
    assert!(
        cluster_scoped_text
            .lines()
            .any(|line| line.starts_with("namespaces "))
    );
    assert!(
        !cluster_scoped_text
            .lines()
            .any(|line| line.starts_with("pods "))
    );
    assert!(
        !cluster_scoped_text
            .lines()
            .any(|line| line.starts_with("deployments "))
    );

    let mut core_group_out = Vec::new();
    run_api_resources(
        &env.ctx,
        &ApiResourcesArgs {
            api_group: Some(String::new()),
            ..ApiResourcesArgs::default()
        },
        &mut core_group_out,
    )
    .expect("api-resources core group");
    let core_group_text = text_of(&core_group_out);
    assert!(
        core_group_text
            .lines()
            .any(|line| line.starts_with("pods "))
    );
    assert!(
        core_group_text
            .lines()
            .any(|line| line.starts_with("namespaces "))
    );
    assert!(
        !core_group_text
            .lines()
            .any(|line| line.starts_with("deployments "))
    );

    let mut core_cluster_out = Vec::new();
    run_api_resources(
        &env.ctx,
        &ApiResourcesArgs {
            namespaced: Some(false),
            api_group: Some(String::new()),
            ..ApiResourcesArgs::default()
        },
        &mut core_cluster_out,
    )
    .expect("api-resources core non-namespaced");
    let core_cluster_text = text_of(&core_cluster_out);
    assert!(
        core_cluster_text
            .lines()
            .any(|line| line.starts_with("namespaces "))
    );
    assert!(
        !core_cluster_text
            .lines()
            .any(|line| line.starts_with("pods "))
    );
    assert!(
        !core_cluster_text
            .lines()
            .any(|line| line.contains("rbac.authorization.k8s.io"))
    );

    let mut group_out = Vec::new();
    run_api_resources(
        &env.ctx,
        &ApiResourcesArgs {
            api_group: Some("apps".to_owned()),
            ..ApiResourcesArgs::default()
        },
        &mut group_out,
    )
    .expect("api-resources group");
    let group_text = text_of(&group_out);
    assert!(group_text.contains("deployments"));
    assert!(!group_text.contains("pods"));

    let mut no_headers_out = Vec::new();
    run_api_resources(
        &env.ctx,
        &ApiResourcesArgs {
            api_group: Some("apps".to_owned()),
            no_headers: true,
            output: ApiResourcesFormat::Name,
            ..ApiResourcesArgs::default()
        },
        &mut no_headers_out,
    )
    .expect("api-resources name");
    assert_eq!(text_of(&no_headers_out), "deployments.apps\n");

    let mut wide_out = Vec::new();
    run_api_resources(
        &env.ctx,
        &ApiResourcesArgs {
            api_group: Some("apps".to_owned()),
            output: ApiResourcesFormat::Wide,
            ..ApiResourcesArgs::default()
        },
        &mut wide_out,
    )
    .expect("api-resources wide");
    assert!(text_of(&wide_out).contains("VERBS"));

    let mut versions_out = Vec::new();
    run_api_versions(&env.ctx, &mut versions_out).expect("api-versions");
    let versions_text = text_of(&versions_out);
    let version_lines: Vec<&str> = versions_text.lines().collect();
    assert!(version_lines.contains(&"v1"));
    assert!(version_lines.contains(&"apps/v1"));
    assert!(version_lines.windows(2).all(|pair| pair[0] <= pair[1]));

    let mut client_version = Vec::new();
    run_version(
        &env.ctx,
        &VersionArgs {
            client_only: true,
            ..VersionArgs::default()
        },
        &mut client_version,
    )
    .await
    .expect("version client");
    let client_text = text_of(&client_version);
    assert!(client_text.contains("Client Version: v"));
    assert!(client_text.contains("Kustomize Version: v5.8.1"));
    assert!(!client_text.contains("Server Version"));

    let mut server_version = Vec::new();
    run_version(
        &env.ctx,
        &VersionArgs {
            client_only: false,
            ..VersionArgs::default()
        },
        &mut server_version,
    )
    .await
    .expect("version server");
    let server_text = text_of(&server_version);
    assert!(server_text.contains("Client Version: v"));
    assert!(server_text.contains("Kustomize Version: v5.8.1"));
    assert!(server_text.contains("Server Version: v1.30.0"));

    let offline = CommandContext::offline("default");
    let mut offline_out = Vec::new();
    run_api_resources(
        &offline,
        &ApiResourcesArgs {
            output: ApiResourcesFormat::Name,
            ..ApiResourcesArgs::default()
        },
        &mut offline_out,
    )
    .expect("offline api-resources");
    assert!(text_of(&offline_out).contains("pods"));

    // kustomize wrapper emits canonical YAML for the golden overlay.
    let mut kustomize_out = Vec::new();
    run_kustomize(
        &KustomizeArgs {
            dir: Some(golden_kustomize_03().join("input/overlays/prod")),
            load_restrictor: None,
        },
        &mut kustomize_out,
    )
    .expect("kustomize");
    let kustomize_text = text_of(&kustomize_out);
    assert!(kustomize_text.contains("kind: ConfigMap"));
    assert!(kustomize_text.contains("app-config-772thmfk8t"));
    assert!(kustomize_text.contains("kind: Deployment"));
}

#[tokio::test]
async fn get_raw_delete_timeout_and_create_save_config() {
    let env = setup_env().await;

    env.server.clear_log();
    let mut api_v1_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            raw: Some("/api/v1".to_owned()),
            ..GetArgs::default()
        },
        &mut api_v1_out,
    )
    .await
    .expect("get --raw /api/v1");
    assert_eq!(text_of(&api_v1_out), CORE_API_RESOURCES_JSON);

    let mut version_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            raw: Some("/version".to_owned()),
            ..GetArgs::default()
        },
        &mut version_out,
    )
    .await
    .expect("get --raw /version");
    assert_eq!(text_of(&version_out), VERSION_JSON);
    let log = env.server.request_log();
    assert!(
        log.iter()
            .any(|(method, target)| method == "GET" && target == "/api/v1"),
        "missing raw /api/v1 request: {log:?}"
    );
    assert!(
        log.iter()
            .any(|(method, target)| method == "GET" && target == "/version"),
        "missing raw /version request: {log:?}"
    );

    let bad_raw = run_get(
        &env.ctx,
        &GetArgs {
            raw: Some("api/v1".to_owned()),
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("raw path without leading slash");
    assert_eq!(bad_raw.kind(), CmdErrorKind::Usage);

    // delete --timeout 30s passes timeoutSeconds and removes the object.
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-timeout",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg-timeout","namespace":"default"},"data":{"A":"1"}}"#,
    );
    env.server.clear_log();
    let mut delete_out = Vec::new();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cfg-timeout".to_owned()],
            timeout: Some("30s".to_owned()),
            ..DeleteArgs::default()
        },
        &mut delete_out,
    )
    .await
    .expect("delete --timeout 30s");
    assert_eq!(text_of(&delete_out), "configmap \"cfg-timeout\" deleted\n");
    assert!(
        env.server
            .stored_json("configmaps", "cfg-timeout")
            .is_none()
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE"
                && target.starts_with("/api/v1/namespaces/default/configmaps/cfg-timeout")
                && target.contains("timeoutSeconds=30")
        }),
        "missing delete timeoutSeconds query: {log:?}"
    );

    // `0s` is accepted as no timeout.
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-zero-timeout",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg-zero-timeout","namespace":"default"},"data":{"A":"1"}}"#,
    );
    env.server.clear_log();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cfg-zero-timeout".to_owned()],
            timeout: Some("0s".to_owned()),
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("delete --timeout 0s");
    assert!(
        env.server
            .stored_json("configmaps", "cfg-zero-timeout")
            .is_none()
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE"
                && target.starts_with("/api/v1/namespaces/default/configmaps/cfg-zero-timeout")
                && !target.contains("timeoutSeconds")
        }),
        "0s timeout should not send timeoutSeconds: {log:?}"
    );

    // Invalid duration syntax is a clean usage error and leaves the object intact.
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-bad-timeout",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg-bad-timeout","namespace":"default"},"data":{"A":"1"}}"#,
    );
    let bad_timeout = run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cfg-bad-timeout".to_owned()],
            timeout: Some("not-a-duration".to_owned()),
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("invalid timeout");
    assert_eq!(bad_timeout.kind(), CmdErrorKind::Usage);
    assert!(
        env.server
            .stored_json("configmaps", "cfg-bad-timeout")
            .is_some()
    );

    // create --save-config stamps the canonical manifest JSON.
    let tmp = TempDir::new("save-config");
    let create_manifest = tmp.path().join("cfg-save.yaml");
    fs::write(
        &create_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-save\ndata:\n  A: saved\n",
    )
    .unwrap();
    let mut create_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(create_manifest.clone()),
            save_config: true,
            ..CreateArgs::default()
        },
        &mut create_out,
    )
    .await
    .expect("create --save-config");
    assert_eq!(text_of(&create_out), "configmap/cfg-save created\n");
    let created = stored_doc(&env.server, "configmaps", "cfg-save");
    let last_applied = str_at(
        &created,
        &[
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/last-applied-configuration",
        ],
    )
    .expect("last-applied annotation");
    assert!(!last_applied.contains("last-applied-configuration"));
    let annotation_doc =
        parse_json(last_applied.as_bytes(), ParseLimits::default()).expect("parse annotation");
    assert_eq!(
        str_at(&annotation_doc, &["kind"]).as_deref(),
        Some("ConfigMap")
    );
    assert_eq!(
        str_at(&annotation_doc, &["metadata", "name"]).as_deref(),
        Some("cfg-save")
    );
    assert_eq!(
        str_at(&annotation_doc, &["data", "A"]).as_deref(),
        Some("saved")
    );

    // replace --save-config stamps the updated manifest JSON too.
    let replace_manifest = tmp.path().join("cfg-save-replace.yaml");
    fs::write(
        &replace_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-save\ndata:\n  A: replaced\n",
    )
    .unwrap();
    let mut replace_out = Vec::new();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(replace_manifest),
            save_config: true,
            ..ReplaceArgs::default()
        },
        &mut replace_out,
    )
    .await
    .expect("replace --save-config");
    assert_eq!(text_of(&replace_out), "configmap/cfg-save replaced\n");
    let replaced = stored_doc(&env.server, "configmaps", "cfg-save");
    let replaced_applied = str_at(
        &replaced,
        &[
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/last-applied-configuration",
        ],
    )
    .expect("replaced last-applied annotation");
    let replaced_annotation =
        parse_json(replaced_applied.as_bytes(), ParseLimits::default()).expect("parse annotation");
    assert_eq!(
        str_at(&replaced_annotation, &["data", "A"]).as_deref(),
        Some("replaced")
    );
}

#[tokio::test]
async fn create_configmap_from_file_splits_text_and_binary_data() {
    let env = setup_env().await;
    let tmp = TempDir::new("binary-configmap");
    let binary_path = tmp.path().join("blob.bin");
    let binary_bytes = [0xff_u8, 0xfe, 0x00, 0x01, 0x80];
    fs::write(&binary_path, binary_bytes).unwrap();
    let text_path = tmp.path().join("note.txt");
    fs::write(&text_path, "plain text").unwrap();

    let mut binary_only_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-binary-only".to_owned()),
            from_files: vec![format!("BLOB={}", binary_path.display())],
            ..CreateArgs::default()
        },
        &mut binary_only_out,
    )
    .await
    .expect("create binary-only configmap");
    assert_eq!(
        text_of(&binary_only_out),
        "configmap/cfg-binary-only created\n"
    );
    let binary_only = stored_doc(&env.server, "configmaps", "cfg-binary-only");
    assert!(
        binary_only.get_field(binary_only.root(), "data").is_none(),
        "binary-only configmap must omit data"
    );
    let binary_data = binary_only
        .get_field(binary_only.root(), "binaryData")
        .expect("binaryData field");
    assert_eq!(
        data_field(&binary_only, binary_data, "BLOB").as_deref(),
        Some("//4AAYA=")
    );

    let mut mixed_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-mixed".to_owned()),
            literals: vec!["LITERAL=yes".to_owned()],
            from_files: vec![
                format!("BLOB={}", binary_path.display()),
                format!("TEXT={}", text_path.display()),
            ],
            ..CreateArgs::default()
        },
        &mut mixed_out,
    )
    .await
    .expect("create mixed configmap");
    let mixed = stored_doc(&env.server, "configmaps", "cfg-mixed");
    let mixed_data = mixed
        .get_field(mixed.root(), "data")
        .expect("mixed data field");
    assert_eq!(
        data_field(&mixed, mixed_data, "TEXT").as_deref(),
        Some("plain text")
    );
    assert_eq!(
        data_field(&mixed, mixed_data, "LITERAL").as_deref(),
        Some("yes")
    );
    assert!(mixed.get_field(mixed_data, "BLOB").is_none());
    let mixed_binary = mixed
        .get_field(mixed.root(), "binaryData")
        .expect("mixed binaryData field");
    assert_eq!(
        data_field(&mixed, mixed_binary, "BLOB").as_deref(),
        Some("//4AAYA=")
    );

    let mut text_only_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-text-only".to_owned()),
            from_files: vec![format!("TEXT={}", text_path.display())],
            ..CreateArgs::default()
        },
        &mut text_only_out,
    )
    .await
    .expect("create text-only configmap");
    let text_only = stored_doc(&env.server, "configmaps", "cfg-text-only");
    assert!(
        text_only
            .get_field(text_only.root(), "binaryData")
            .is_none()
    );
    let text_data = text_only
        .get_field(text_only.root(), "data")
        .expect("text-only data field");
    assert_eq!(
        data_field(&text_only, text_data, "TEXT").as_deref(),
        Some("plain text")
    );
}

#[tokio::test]
async fn get_from_manifest_honors_output_formats_and_subresource() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-a",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-a","namespace":"default"},"data":{"A":"a"}}"#,
    );
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-b",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-b","namespace":"default"},"data":{"B":"b"}}"#,
    );
    let tmp = TempDir::new("get-from-manifest");
    let manifest = tmp.path().join("configmaps.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-a\ndata:\n  A: a\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-b\n  namespace: default\ndata:\n  B: b\n",
    )
    .unwrap();

    let mut table_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest.clone()),
            ..GetArgs::default()
        },
        &mut table_out,
    )
    .await
    .expect("get -f table");
    let table_text = text_of(&table_out);
    assert!(table_text.contains("NAME"));
    assert!(table_text.contains("cm-a"));
    assert!(table_text.contains("cm-b"));

    let mut wide_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest.clone()),
            output: OutputOptions {
                format: OutputFormat::Wide,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut wide_out,
    )
    .await
    .expect("get -f wide");
    let wide_text = text_of(&wide_out);
    assert!(wide_text.contains("cm-a"));
    assert!(wide_text.contains("cm-b"));

    let mut json_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest.clone()),
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("get -f json");
    let json_doc = parse_json(&json_out, ParseLimits::default()).expect("parse get -f json");
    assert_eq!(str_at(&json_doc, &["kind"]).as_deref(), Some("List"));
    let items = json_doc
        .get_field(json_doc.root(), "items")
        .and_then(|id| json_doc.array(id))
        .expect("items array");
    assert_eq!(items.len(), 2);
    let names: Vec<String> = items
        .iter()
        .filter_map(|&item| {
            json_doc
                .get_field(item, "metadata")
                .and_then(|metadata| json_doc.get_field(metadata, "name"))
                .and_then(|id| json_doc.as_str(id))
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(names, vec!["cm-a".to_owned(), "cm-b".to_owned()]);

    let mut yaml_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest.clone()),
            output: OutputOptions {
                format: OutputFormat::Yaml,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut yaml_out,
    )
    .await
    .expect("get -f yaml");
    let yaml_text = text_of(&yaml_out);
    assert!(yaml_text.contains("kind: List"));
    assert!(yaml_text.contains("name: cm-a"));
    assert!(yaml_text.contains("name: cm-b"));

    let mut jsonpath_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest.clone()),
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.items[*].metadata.name}".to_owned()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut jsonpath_out,
    )
    .await
    .expect("get -f jsonpath");
    assert_eq!(text_of(&jsonpath_out), "cm-a cm-b");

    let mut template_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest.clone()),
            output: OutputOptions {
                format: OutputFormat::GoTemplate(
                    "{{range .items}}{{.metadata.name}} {{end}}".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut template_out,
    )
    .await
    .expect("get -f go-template");
    assert_eq!(text_of(&template_out), "cm-a cm-b ");

    let mut name_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest.clone()),
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut name_out,
    )
    .await
    .expect("get -f name");
    assert_eq!(text_of(&name_out), "configmap/cm-a\nconfigmap/cm-b\n");

    env.server.clear_log();
    let mut subresource_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest),
            subresource: Some("status".to_owned()),
            ..GetArgs::default()
        },
        &mut subresource_out,
    )
    .await
    .expect("get -f subresource");
    assert!(text_of(&subresource_out).contains("cm-a"));
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "GET"
                && target.starts_with("/api/v1/namespaces/default/configmaps/cm-a/status")
        }),
        "missing subresource GET for get -f: {log:?}"
    );
}

#[tokio::test]
async fn wait_prints_status_lines_create_delete_and_filtered_jsonpath() {
    assert_eq!(
        WaitCondition::parse(r#"jsonpath={.items[?(@.k=="v")].name}=ok"#).expect("parse filter"),
        WaitCondition::JsonPath {
            expr: r#"{.items[?(@.k=="v")].name}"#.to_owned(),
            expected: "ok".to_owned(),
        }
    );
    assert_eq!(
        WaitCondition::parse(r#"jsonpath={.status.conditions[?(@.type=='Ready')].status}=True"#)
            .expect("parse single-quoted filter"),
        WaitCondition::JsonPath {
            expr: r#"{.status.conditions[?(@.type=='Ready')].status}"#.to_owned(),
            expected: "True".to_owned(),
        }
    );
    assert_eq!(
        WaitCondition::parse(
            r#"jsonpath=spec.template.spec.containers[?(@.name=="busybox")].image=busybox"#
        )
        .expect("parse unbraced filtered jsonpath"),
        WaitCondition::JsonPath {
            expr: r#"{.spec.template.spec.containers[?(@.name=="busybox")].image}"#.to_owned(),
            expected: "busybox".to_owned(),
        }
    );
    assert_eq!(
        WaitCondition::parse(r#"jsonpath={.status.phase}"#).expect("parse non-empty jsonpath"),
        WaitCondition::JsonPath {
            expr: "{.status.phase}".to_owned(),
            expected: String::new(),
        }
    );
    assert_eq!(
        WaitCondition::parse("create").expect("parse create"),
        WaitCondition::Create
    );

    let env = setup_env().await;
    let web = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web","namespace":"default"},"spec":{"containers":[{"name":"web","image":"nginx:1.27"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]},"items":[{"k":"v","name":"ok"}]}"#;
    env.server
        .seed_object("", "v1", "pods", Some("default"), "web", web);

    let mut condition_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod/web".to_owned()],
            condition: "condition=Ready".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut condition_out,
    )
    .await
    .expect("wait condition");
    assert_eq!(text_of(&condition_out), "pod/web condition met\n");

    let mut folded_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod/web".to_owned()],
            condition: "condition=ready=true".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut folded_out,
    )
    .await
    .expect("wait condition case-insensitive");
    assert_eq!(text_of(&folded_out), "pod/web condition met\n");

    let mut jsonpath_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod/web".to_owned()],
            condition: r#"jsonpath={.items[?(@.k=="v")].name}=ok"#.to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut jsonpath_out,
    )
    .await
    .expect("wait filtered jsonpath");
    assert_eq!(text_of(&jsonpath_out), "pod/web condition met\n");

    env.server.remove_stored("pods", "web");
    env.server.clear_log();
    let creator_server = env.server.clone();
    let created_json = web.to_owned();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        creator_server.seed_object("", "v1", "pods", Some("default"), "web", &created_json);
    });
    let mut create_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            names: vec!["web".to_owned()],
            condition: "create".to_owned(),
            timeout: Some(Duration::from_secs(3)),
            poll_interval: Some(Duration::from_millis(20)),
            ..WaitArgs::default()
        },
        &mut create_out,
    )
    .await
    .expect("wait create");
    assert_eq!(text_of(&create_out), "pod/web condition met\n");
    let create_gets = env
        .server
        .request_log()
        .iter()
        .filter(|(method, target)| {
            method == "GET" && target.starts_with("/api/v1/namespaces/default/pods/web")
        })
        .count();
    assert!(
        create_gets >= 2,
        "expected create wait to poll through 404 before succeeding: {create_gets}"
    );

    let deleter_server = env.server.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        deleter_server.remove_stored("pods", "web");
    });
    let mut delete_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod/web".to_owned()],
            condition: "delete".to_owned(),
            timeout: Some(Duration::from_secs(3)),
            poll_interval: Some(Duration::from_millis(20)),
            ..WaitArgs::default()
        },
        &mut delete_out,
    )
    .await
    .expect("wait delete");
    assert_eq!(text_of(&delete_out), "pod/web condition met\n");
    assert!(env.server.stored_json("pods", "web").is_none());
}

#[tokio::test]
async fn version_structured_output_json_and_yaml() {
    let env = setup_env().await;
    let mut json_out = Vec::new();
    run_version(
        &env.ctx,
        &VersionArgs {
            output: Some("json".to_owned()),
            ..VersionArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("version -o json");
    let json_doc = parse_json(&json_out, ParseLimits::default()).expect("parse version json");
    assert_eq!(
        str_at(&json_doc, &["clientVersion", "major"]).as_deref(),
        Some("0")
    );
    assert_eq!(
        str_at(&json_doc, &["clientVersion", "minor"]).as_deref(),
        Some("1")
    );
    assert_eq!(
        str_at(&json_doc, &["clientVersion", "gitVersion"]).as_deref(),
        Some(format!("v{}", env!("CARGO_PKG_VERSION")).as_str())
    );
    assert_eq!(
        str_at(&json_doc, &["clientVersion", "compiler"]).as_deref(),
        Some("rustc")
    );
    assert_eq!(
        str_at(&json_doc, &["clientVersion", "platform"]).as_deref(),
        Some(format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH).as_str())
    );
    assert_eq!(
        str_at(&json_doc, &["serverVersion", "gitVersion"]).as_deref(),
        Some("v1.30.0")
    );
    assert_eq!(
        str_at(&json_doc, &["serverVersion", "major"]).as_deref(),
        Some("1")
    );
    assert_eq!(
        str_at(&json_doc, &["kustomizeVersion"]).as_deref(),
        Some("v5.8.1")
    );

    let mut client_json_out = Vec::new();
    run_version(
        &env.ctx,
        &VersionArgs {
            client_only: true,
            output: Some("json".to_owned()),
        },
        &mut client_json_out,
    )
    .await
    .expect("version --client -o json");
    let client_doc =
        parse_json(&client_json_out, ParseLimits::default()).expect("parse client version json");
    assert!(
        client_doc
            .get_field(client_doc.root(), "clientVersion")
            .is_some()
    );
    assert!(
        client_doc
            .get_field(client_doc.root(), "serverVersion")
            .is_none(),
        "--client -o json must omit serverVersion"
    );
    assert_eq!(
        str_at(&client_doc, &["kustomizeVersion"]).as_deref(),
        Some("v5.8.1")
    );

    let mut yaml_out = Vec::new();
    run_version(
        &env.ctx,
        &VersionArgs {
            output: Some("yaml".to_owned()),
            ..VersionArgs::default()
        },
        &mut yaml_out,
    )
    .await
    .expect("version -o yaml");
    let yaml_text = text_of(&yaml_out);
    assert!(yaml_text.contains("clientVersion:"));
    assert!(yaml_text.contains("serverVersion:"));
    assert!(yaml_text.contains("kustomizeVersion:"));
    assert!(yaml_text.contains("v5.8.1"));
    assert!(yaml_text.contains("v1.30.0"));
    assert!(yaml_text.ends_with('\n'));

    let mut client_yaml_out = Vec::new();
    run_version(
        &env.ctx,
        &VersionArgs {
            client_only: true,
            output: Some("yaml".to_owned()),
        },
        &mut client_yaml_out,
    )
    .await
    .expect("version --client -o yaml");
    let client_yaml = text_of(&client_yaml_out);
    assert!(client_yaml.contains("clientVersion:"));
    assert!(client_yaml.contains("kustomizeVersion:"));
    assert!(client_yaml.contains("v5.8.1"));
    assert!(!client_yaml.contains("serverVersion:"));

    let invalid = run_version(
        &env.ctx,
        &VersionArgs {
            output: Some("xml".to_owned()),
            ..VersionArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("invalid version output");
    assert_eq!(invalid.kind(), CmdErrorKind::Usage);
}

#[tokio::test]
async fn field_validation_normalization_and_record_annotations() {
    let env = setup_env().await;
    let tmp = TempDir::new("validate-record");
    let create_manifest = tmp.path().join("cfg-create.yaml");
    fs::write(
        &create_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-record\ndata:\n  A: one\n",
    )
    .unwrap();
    env.server.clear_log();
    let mut create_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(create_manifest.clone()),
            field_validation: Some("strict".to_owned()),
            record: true,
            record_command: Some("kubectl create -f manifest".to_owned()),
            ..CreateArgs::default()
        },
        &mut create_out,
    )
    .await
    .expect("create with validate and record");
    assert_eq!(text_of(&create_out), "configmap/cfg-record created\n");
    let created = stored_doc(&env.server, "configmaps", "cfg-record");
    assert_eq!(
        str_at(
            &created,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        )
        .as_deref(),
        Some("kubectl create -f manifest")
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST" && target.contains("fieldValidation=Strict")
        }),
        "missing strict fieldValidation query on create: {log:?}"
    );

    env.server.clear_log();
    let mut create_ignore_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-ignore".to_owned()),
            literals: vec!["A=value".to_owned()],
            field_validation: Some("false".to_owned()),
            ..CreateArgs::default()
        },
        &mut create_ignore_out,
    )
    .await
    .expect("create with --validate=false");
    assert!(env.server.stored_json("configmaps", "cfg-ignore").is_some());
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST" && target.contains("fieldValidation=Ignore")
        }),
        "missing Ignore fieldValidation query on create: {log:?}"
    );

    env.server.clear_log();
    let mut create_warn_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-warn".to_owned()),
            field_validation: Some("Warn".to_owned()),
            ..CreateArgs::default()
        },
        &mut create_warn_out,
    )
    .await
    .expect("create with --validate=Warn");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST" && target.contains("fieldValidation=Warn")
        }),
        "missing Warn fieldValidation query on create: {log:?}"
    );

    env.server.clear_log();
    let invalid_validation = run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-bad-validation".to_owned()),
            field_validation: Some("bogus".to_owned()),
            ..CreateArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("invalid --validate");
    assert_eq!(invalid_validation.kind(), CmdErrorKind::Usage);
    assert!(
        env.server
            .stored_json("configmaps", "cfg-bad-validation")
            .is_none()
    );

    let replace_manifest = tmp.path().join("cfg-replace.yaml");
    fs::write(
        &replace_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-record\ndata:\n  A: two\n",
    )
    .unwrap();
    env.server.clear_log();
    let mut replace_out = Vec::new();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(replace_manifest),
            field_validation: Some("strict".to_owned()),
            record: true,
            ..ReplaceArgs::default()
        },
        &mut replace_out,
    )
    .await
    .expect("replace with validate and record");
    assert_eq!(text_of(&replace_out), "configmap/cfg-record replaced\n");
    let replaced = stored_doc(&env.server, "configmaps", "cfg-record");
    assert_eq!(
        str_at(
            &replaced,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        )
        .as_deref(),
        Some("kubectl")
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PUT" && target.contains("fieldValidation=Strict")
        }),
        "missing strict fieldValidation query on replace: {log:?}"
    );

    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-patch",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg-patch","namespace":"default"},"data":{}}"#,
    );
    env.server.clear_log();
    let mut patch_out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "configmap".to_owned(),
            name: "cfg-patch".to_owned(),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"data":{"A":"patched"}}"#.to_owned()),
            field_validation: Some("strict".to_owned()),
            record: true,
            record_command: Some("kubectl patch cm/cfg-patch".to_owned()),
            ..PatchArgs::default()
        },
        &mut patch_out,
    )
    .await
    .expect("patch with validate and record");
    let patched = stored_doc(&env.server, "configmaps", "cfg-patch");
    assert_eq!(
        str_at(
            &patched,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        )
        .as_deref(),
        Some("kubectl patch cm/cfg-patch")
    );
    assert_eq!(str_at(&patched, &["data", "A"]).as_deref(), Some("patched"));
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH" && target.contains("fieldValidation=Strict")
        }),
        "missing strict fieldValidation query on patch: {log:?}"
    );

    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-json-patch",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg-json-patch","namespace":"default"},"data":{}}"#,
    );
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "configmap".to_owned(),
            name: "cfg-json-patch".to_owned(),
            patch_type: PatchKind::Json,
            patch: Some(r#"[{"op":"add","path":"/data/A","value":"json"}]"#.to_owned()),
            record: true,
            record_command: Some("ignored for json patch".to_owned()),
            ..PatchArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("json patch with record skips cleanly");
    let json_patched = stored_doc(&env.server, "configmaps", "cfg-json-patch");
    assert_eq!(
        str_at(&json_patched, &["data", "A"]).as_deref(),
        Some("json")
    );
    assert!(
        json_patched
            .get_field(json_patched.root(), "metadata")
            .and_then(|metadata| json_patched.get_field(metadata, "annotations"))
            .is_none(),
        "json patch --record must skip annotation cleanly"
    );

    let apply_manifest = tmp.path().join("cfg-apply.yaml");
    fs::write(
        &apply_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-apply\ndata:\n  A: applied\n",
    )
    .unwrap();
    env.server.clear_log();
    let mut apply_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(apply_manifest),
            field_validation: Some("true".to_owned()),
            record: true,
            record_command: Some("kubectl apply -f manifest".to_owned()),
            ..ApplyArgs::default()
        },
        &mut apply_out,
    )
    .await
    .expect("apply with validate and record");
    assert_eq!(text_of(&apply_out), "configmap/cfg-apply created\n");
    let applied = stored_doc(&env.server, "configmaps", "cfg-apply");
    assert_eq!(
        str_at(
            &applied,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        )
        .as_deref(),
        Some("kubectl apply -f manifest")
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST" && target.contains("fieldValidation=Strict")
        }),
        "missing strict fieldValidation query on apply create: {log:?}"
    );
}

#[tokio::test]
async fn wait_supports_all_selector_file_multiple_targets_and_empty_delete() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-b",
        &pod_json("pod-b", "web", "Running", "node-2", 0, true),
    );
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-api",
        &pod_json("pod-api", "api", "Running", "node-1", 0, true),
    );
    let other_pod = pod_json("pod-other", "web", "Running", "node-3", 0, true)
        .replace("\"namespace\":\"default\"", "\"namespace\":\"other\"");
    env.server
        .seed_object("", "v1", "pods", Some("other"), "pod-other", &other_pod);

    let mut multi_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod/pod-a".to_owned(), "pod/pod-b".to_owned()],
            condition: "condition=Ready=True".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut multi_out,
    )
    .await
    .expect("wait multiple type/name targets");
    let multi_text = text_of(&multi_out);
    assert!(multi_text.contains("pod/pod-a condition met"));
    assert!(multi_text.contains("pod/pod-b condition met"));

    let mut all_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            all: true,
            condition: "condition=Ready=True".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut all_out,
    )
    .await
    .expect("wait --all");
    let all_text = text_of(&all_out);
    assert!(all_text.contains("pod/pod-a condition met"));
    assert!(all_text.contains("pod/pod-b condition met"));
    assert!(all_text.contains("pod/pod-api condition met"));
    assert!(!all_text.contains("pod-other"));

    let mut all_ns_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            all: true,
            all_namespaces: true,
            condition: "condition=Ready=True".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut all_ns_out,
    )
    .await
    .expect("wait --all -A");
    let all_ns_text = text_of(&all_ns_out);
    assert!(
        all_ns_text.contains("pod/pod-other condition met"),
        "expected cross-namespace pod in output:\n{all_ns_text}"
    );

    let mut selector_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            selector: Some("app=web".to_owned()),
            condition: "condition=Ready=True".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut selector_out,
    )
    .await
    .expect("wait -l");
    let selector_text = text_of(&selector_out);
    assert!(selector_text.contains("pod/pod-a condition met"));
    assert!(selector_text.contains("pod/pod-b condition met"));
    assert!(!selector_text.contains("pod-api"));
    assert!(!selector_text.contains("pod-other"));

    let tmp = TempDir::new("wait-file");
    let manifest = tmp.path().join("pods.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n  namespace: default\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-b\n  namespace: default\n",
    )
    .unwrap();
    let mut file_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            filename: Some(manifest),
            condition: "condition=Ready=True".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut file_out,
    )
    .await
    .expect("wait -f");
    let file_text = text_of(&file_out);
    assert!(file_text.contains("pod/pod-a condition met"));
    assert!(file_text.contains("pod/pod-b condition met"));

    let mut empty_delete_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["deployment".to_owned()],
            all: true,
            condition: "delete".to_owned(),
            timeout: Some(Duration::from_millis(100)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut empty_delete_out,
    )
    .await
    .expect("wait --all delete with no targets");
    assert!(empty_delete_out.is_empty());

    let mut empty_selector_delete_out = Vec::new();
    run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            selector: Some("app=missing".to_owned()),
            condition: "delete".to_owned(),
            timeout: Some(Duration::from_millis(100)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut empty_selector_delete_out,
    )
    .await
    .expect("wait -l delete with no targets");
    assert!(empty_selector_delete_out.is_empty());
}

#[tokio::test]
async fn get_ignore_not_found_skips_named_and_manifest_misses() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-present",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-present","namespace":"default"}}"#,
    );

    let error = run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cm-missing".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("missing named resource must fail without ignore-not-found");
    assert_eq!(error.kind(), CmdErrorKind::NotFound);

    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cm-missing".to_owned()],
            ignore_not_found: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get --ignore-not-found");
    assert!(out.is_empty());

    let tmp = TempDir::new("get-ignore-manifest");
    let manifest = tmp.path().join("configmaps.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-present\n  namespace: default\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-missing\n  namespace: default\n",
    )
    .unwrap();
    let mut manifest_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest),
            ignore_not_found: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut manifest_out,
    )
    .await
    .expect("get -f --ignore-not-found");
    assert_eq!(text_of(&manifest_out), "configmap/cm-present\n");
}

#[tokio::test]
async fn repeatable_manifest_sources_apply_to_create_and_get() {
    let env = setup_env().await;
    let tmp = TempDir::new("extra-files");
    let first = tmp.path().join("first.yaml");
    let second = tmp.path().join("second.yaml");
    fs::write(
        &first,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-first\ndata:\n  A: one\n",
    )
    .unwrap();
    fs::write(
        &second,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-second\ndata:\n  B: two\n",
    )
    .unwrap();

    let mut create_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(first.clone()),
            extra_filenames: vec![second.clone()],
            ..CreateArgs::default()
        },
        &mut create_out,
    )
    .await
    .expect("create with repeatable -f");
    let create_text = text_of(&create_out);
    assert!(create_text.contains("configmap/cm-first created"));
    assert!(create_text.contains("configmap/cm-second created"));
    assert!(env.server.stored_json("configmaps", "cm-first").is_some());
    assert!(env.server.stored_json("configmaps", "cm-second").is_some());

    let mut get_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(first),
            extra_filenames: vec![second],
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut get_out,
    )
    .await
    .expect("get with repeatable -f");
    let get_text = text_of(&get_out);
    assert!(get_text.contains("configmap/cm-first"));
    assert!(get_text.contains("configmap/cm-second"));
}

#[tokio::test]
async fn create_configmap_from_directory_routes_text_binary_and_skips_hidden_and_subdirs() {
    let env = setup_env().await;
    let tmp = TempDir::new("configmap-from-dir");
    let dir = tmp.path().join("bundle");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("alpha.txt"), "hello directory").unwrap();
    let binary_bytes = [0xff_u8, 0xfe, 0x00, 0x01, 0x80];
    fs::write(dir.join("blob.bin"), binary_bytes).unwrap();
    fs::write(dir.join(".hidden"), "do not include").unwrap();
    let nested = dir.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("inner.txt"), "skip nested").unwrap();

    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-dir".to_owned()),
            from_files: vec![dir.display().to_string()],
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create configmap from directory");
    assert_eq!(text_of(&out), "configmap/cfg-dir created\n");
    let doc = stored_doc(&env.server, "configmaps", "cfg-dir");
    let data = doc.get_field(doc.root(), "data").expect("data field");
    assert_eq!(
        data_field(&doc, data, "alpha.txt").as_deref(),
        Some("hello directory")
    );
    assert!(data_field(&doc, data, ".hidden").is_none());
    assert!(data_field(&doc, data, "nested/inner.txt").is_none());
    assert!(data_field(&doc, data, "inner.txt").is_none());
    assert!(data_field(&doc, data, "blob.bin").is_none());
    let binary_data = doc
        .get_field(doc.root(), "binaryData")
        .expect("binaryData field");
    assert_eq!(
        data_field(&doc, binary_data, "blob.bin").as_deref(),
        Some(kctl_kubeconfig::encode_base64(&binary_bytes).as_str())
    );
}

#[tokio::test]
async fn create_manifest_selector_filters_documents() {
    let env = setup_env().await;
    let tmp = TempDir::new("create-selector");
    let manifest = tmp.path().join("multi.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-match\n  labels:\n    unique-label: bingbang\n    tier: frontend\ndata:\n  A: one\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-other\n  labels:\n    unique-label: nope\ndata:\n  B: two\n",
    )
    .unwrap();

    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(manifest.clone()),
            selector: Some("unique-label=bingbang".to_owned()),
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create with selector");
    assert_eq!(text_of(&out), "configmap/cm-match created\n");
    assert!(env.server.stored_json("configmaps", "cm-match").is_some());
    assert!(env.server.stored_json("configmaps", "cm-other").is_none());

    let mut combined_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(manifest.clone()),
            selector: Some("unique-label in (bingbang,nope),tier!=backend,tier".to_owned()),
            dry_run: DryRunMode::Client,
            ..CreateArgs::default()
        },
        &mut combined_out,
    )
    .await
    .expect("create with combined selector on dry-run");
    assert_eq!(
        text_of(&combined_out),
        "configmap/cm-match created (dry run)\n"
    );

    let mut malformed_out = Vec::new();
    let error = run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(manifest),
            selector: Some("unique-label in (bingbang".to_owned()),
            ..CreateArgs::default()
        },
        &mut malformed_out,
    )
    .await
    .expect_err("malformed selector");
    assert_eq!(error.kind(), CmdErrorKind::Usage);
}

#[tokio::test]
async fn create_secret_client_dry_run_output_respects_explicit_namespace() {
    let env = setup_env().await;

    let mut default_namespace_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("secret".to_owned()),
            name: Some("mysecret".to_owned()),
            literals: vec!["token=abc".to_owned()],
            dry_run: DryRunMode::Client,
            output: Some("jsonpath={.metadata.namespace}".to_owned()),
            ..CreateArgs::default()
        },
        &mut default_namespace_out,
    )
    .await
    .expect("create secret dry-run without namespace");
    assert_eq!(text_of(&default_namespace_out), "");

    let mut explicit_namespace_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("secret".to_owned()),
            name: Some("mysecret".to_owned()),
            literals: vec!["token=abc".to_owned()],
            namespace: Some("user-specified".to_owned()),
            dry_run: DryRunMode::Client,
            output: Some("jsonpath={.metadata.namespace}".to_owned()),
            ..CreateArgs::default()
        },
        &mut explicit_namespace_out,
    )
    .await
    .expect("create secret dry-run with namespace");
    assert_eq!(text_of(&explicit_namespace_out), "user-specified");

    let mut json_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("secret".to_owned()),
            name: Some("mysecret".to_owned()),
            literals: vec!["token=abc".to_owned()],
            namespace: Some("user-specified".to_owned()),
            dry_run: DryRunMode::Client,
            output: Some("json".to_owned()),
            ..CreateArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("create secret dry-run json");
    let doc = parse_json(&json_out, ParseLimits::default()).expect("parse dry-run json");
    assert_eq!(
        str_at(&doc, &["metadata", "namespace"]).as_deref(),
        Some("user-specified")
    );
    assert_eq!(str_at(&doc, &["kind"]).as_deref(), Some("Secret"));
    assert!(env.server.stored_json("secrets", "mysecret").is_none());

    let mut live_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("cfg-output".to_owned()),
            literals: vec!["A=1".to_owned()],
            output: Some("json".to_owned()),
            ..CreateArgs::default()
        },
        &mut live_out,
    )
    .await
    .expect("create configmap json output");
    let live_doc = parse_json(&live_out, ParseLimits::default()).expect("parse live json");
    assert_eq!(str_at(&live_doc, &["kind"]).as_deref(), Some("ConfigMap"));
    assert_eq!(
        str_at(&live_doc, &["metadata", "name"]).as_deref(),
        Some("cfg-output")
    );
    assert!(str_at(&live_doc, &["metadata", "resourceVersion"]).is_some());
    assert!(env.server.stored_json("configmaps", "cfg-output").is_some());
}

#[tokio::test]
async fn create_secret_docker_registry_and_tls_subtypes() {
    let env = setup_env().await;

    let mut docker_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("secret".to_owned()),
            secret_subtype: Some("docker-registry".to_owned()),
            name: Some("regcred".to_owned()),
            docker_server: Some("https://registry.example.com".to_owned()),
            docker_username: Some("alice".to_owned()),
            docker_password: Some("s3cr3t".to_owned()),
            docker_email: Some("alice@example.com".to_owned()),
            ..CreateArgs::default()
        },
        &mut docker_out,
    )
    .await
    .expect("create secret docker-registry");
    assert!(text_of(&docker_out).contains("secret/regcred created"));
    let docker_secret = stored_doc(&env.server, "secrets", "regcred");
    assert_eq!(
        str_at(&docker_secret, &["type"]).as_deref(),
        Some("kubernetes.io/dockerconfigjson")
    );
    let docker_data = node_at(&docker_secret, docker_secret.root(), &["data"]);
    let encoded = data_field(&docker_secret, docker_data, ".dockerconfigjson")
        .expect("missing .dockerconfigjson");
    let decoded = kctl_kubeconfig::decode_base64(&encoded).expect("decode .dockerconfigjson");
    let config = parse_json(&decoded, ParseLimits::default()).expect("parse docker config");
    let server_key = "https://registry.example.com";
    assert_eq!(
        str_at(&config, &["auths", server_key, "username"]).as_deref(),
        Some("alice")
    );
    assert_eq!(
        str_at(&config, &["auths", server_key, "password"]).as_deref(),
        Some("s3cr3t")
    );
    assert_eq!(
        str_at(&config, &["auths", server_key, "auth"]).as_deref(),
        Some(kctl_kubeconfig::encode_base64(b"alice:s3cr3t").as_str())
    );
    assert_eq!(
        str_at(&config, &["auths", server_key, "email"]).as_deref(),
        Some("alice@example.com")
    );

    let tmp = TempDir::new("secret-tls");
    let cert_path = tmp.path().join("tls.crt");
    let key_path = tmp.path().join("tls.key");
    fs::write(&cert_path, b"certificate-bytes").expect("write cert");
    fs::write(&key_path, b"private-key-bytes").expect("write key");
    let mut tls_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("secret".to_owned()),
            secret_subtype: Some("tls".to_owned()),
            name: Some("tls-secret".to_owned()),
            cert: Some(cert_path),
            key: Some(key_path),
            output: Some("template={{.metadata.name}}:".to_owned()),
            ..CreateArgs::default()
        },
        &mut tls_out,
    )
    .await
    .expect("create secret tls");
    assert_eq!(text_of(&tls_out), "tls-secret:");
    let tls_secret = stored_doc(&env.server, "secrets", "tls-secret");
    assert_eq!(
        str_at(&tls_secret, &["type"]).as_deref(),
        Some("kubernetes.io/tls")
    );
    let tls_data = node_at(&tls_secret, tls_secret.root(), &["data"]);
    assert_eq!(
        data_field(&tls_secret, tls_data, "tls.crt").as_deref(),
        Some(kctl_kubeconfig::encode_base64(b"certificate-bytes").as_str())
    );
    assert_eq!(
        data_field(&tls_secret, tls_data, "tls.key").as_deref(),
        Some(kctl_kubeconfig::encode_base64(b"private-key-bytes").as_str())
    );

    let mut missing_key_out = Vec::new();
    let error = run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("secret".to_owned()),
            secret_subtype: Some("tls".to_owned()),
            name: Some("tls-missing-key".to_owned()),
            cert: Some(tmp.path().join("tls.crt")),
            ..CreateArgs::default()
        },
        &mut missing_key_out,
    )
    .await
    .expect_err("tls without key");
    assert_eq!(error.kind(), CmdErrorKind::Usage);
}

#[tokio::test]
async fn delete_cluster_scoped_resource_prints_qualified_name() {
    let env = setup_env().await;
    env.server.seed_object(
        "rbac.authorization.k8s.io",
        "v1",
        "clusterroles",
        None,
        "pod-admin",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"pod-admin"}}"#,
    );

    let mut out = Vec::new();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["clusterrole".to_owned()],
            names: vec!["pod-admin".to_owned()],
            ..DeleteArgs::default()
        },
        &mut out,
    )
    .await
    .expect("delete clusterrole");
    assert_eq!(
        text_of(&out),
        "clusterrole.rbac.authorization.k8s.io \"pod-admin\" deleted\n"
    );
    assert!(
        env.server
            .stored_json("clusterroles", "pod-admin")
            .is_none()
    );
}

#[tokio::test]
async fn delete_raw_writes_response_body_verbatim_and_hits_exact_path() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "tester-update-cm",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"tester-update-cm","namespace":"default"},"data":{"key1":"config1"}}"#,
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            raw: Some("/api/v1/namespaces/default/configmaps/tester-update-cm".to_owned()),
            ..DeleteArgs::default()
        },
        &mut out,
    )
    .await
    .expect("delete --raw");
    assert_eq!(
        text_of(&out),
        r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","details":{"name":"tester-update-cm","kind":"configmaps"}}"#
    );
    assert!(
        env.server
            .stored_json("configmaps", "tester-update-cm")
            .is_none()
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE" && target == "/api/v1/namespaces/default/configmaps/tester-update-cm"
        }),
        "missing delete --raw request: {log:?}"
    );

    let bad_raw = run_delete(
        &env.ctx,
        &DeleteArgs {
            raw: Some("api/v1/namespaces/default/configmaps/tester-update-cm".to_owned()),
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("raw path without leading slash");
    assert_eq!(bad_raw.kind(), CmdErrorKind::Usage);
}

#[tokio::test]
async fn create_and_replace_raw_forward_body_and_verbatim_response() {
    let env = setup_env().await;
    let tmp = TempDir::new("raw");
    let create_file = tmp.path().join("configmap.yaml");
    fs::write(
        &create_file,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: tester-update-cm\ndata:\n  key1: config1\n",
    )
    .expect("write create raw input");
    env.server.clear_log();
    let mut create_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            raw: Some("/api/v1/namespaces/default/configmaps".to_owned()),
            filename: Some(create_file),
            ..CreateArgs::default()
        },
        &mut create_out,
    )
    .await
    .expect("create --raw");
    let created =
        parse_json(&create_out, ParseLimits::default()).expect("parse raw create response");
    assert_eq!(str_at(&created, &["kind"]).as_deref(), Some("ConfigMap"));
    assert_eq!(
        str_at(&created, &["metadata", "name"]).as_deref(),
        Some("tester-update-cm")
    );
    assert!(
        env.server
            .stored_json("configmaps", "tester-update-cm")
            .is_some()
    );
    assert!(env.server.request_log().iter().any(|(method, target)| {
        method == "POST" && target == "/api/v1/namespaces/default/configmaps"
    }));

    let replace_file = tmp.path().join("configmap-update.json");
    fs::write(
        &replace_file,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"tester-update-cm","namespace":"default"},"data":{"key1":"config2"}}"#,
    )
    .expect("write replace raw input");
    env.server.clear_log();
    let mut replace_out = Vec::new();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            raw: Some("/api/v1/namespaces/default/configmaps/tester-update-cm".to_owned()),
            filename: Some(replace_file),
            ..ReplaceArgs::default()
        },
        &mut replace_out,
    )
    .await
    .expect("replace --raw");
    let replaced =
        parse_json(&replace_out, ParseLimits::default()).expect("parse raw replace response");
    assert_eq!(
        str_at(&replaced, &["data", "key1"]).as_deref(),
        Some("config2")
    );
    let stored = stored_doc(&env.server, "configmaps", "tester-update-cm");
    assert_eq!(
        str_at(&stored, &["data", "key1"]).as_deref(),
        Some("config2")
    );
    assert!(env.server.request_log().iter().any(|(method, target)| {
        method == "PUT" && target == "/api/v1/namespaces/default/configmaps/tester-update-cm"
    }));

    let bad_path = run_replace(
        &env.ctx,
        &ReplaceArgs {
            raw: Some("api/v1/namespaces/default/configmaps/tester-update-cm".to_owned()),
            filename: None,
            ..ReplaceArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("raw path without leading slash");
    assert_eq!(bad_path.kind(), CmdErrorKind::Usage);
    let missing_file = run_create(
        &env.ctx,
        &CreateArgs {
            raw: Some("/api/v1/namespaces/default/configmaps".to_owned()),
            ..CreateArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("raw without filename");
    assert_eq!(missing_file.kind(), CmdErrorKind::Usage);
}

#[tokio::test]
async fn create_clusterrole_supports_non_resource_urls_and_aggregation_rule() {
    let env = setup_env().await;
    let mut url_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("clusterrole".to_owned()),
            name: Some("url-reader".to_owned()),
            verbs: vec!["get".to_owned()],
            non_resource_urls: vec!["/logs/*".to_owned(), "/healthz/*".to_owned()],
            ..CreateArgs::default()
        },
        &mut url_out,
    )
    .await
    .expect("create clusterrole --non-resource-url");
    let url_role = stored_doc(&env.server, "clusterroles", "url-reader");
    let rules = array_at(&url_role, &["rules"]);
    assert_eq!(rules.len(), 1);
    let rule = rules[0];
    assert_eq!(
        render_node(&url_role, node_at(&url_role, rule, &["verbs"])),
        r#"["get"]"#
    );
    assert_eq!(
        render_node(&url_role, node_at(&url_role, rule, &["nonResourceURLs"])),
        r#"["/logs/*","/healthz/*"]"#
    );

    let mut aggregation_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("clusterrole".to_owned()),
            name: Some("aggregation-reader".to_owned()),
            aggregation_rule: vec!["foo1=foo2,foo3=foo4".to_owned()],
            ..CreateArgs::default()
        },
        &mut aggregation_out,
    )
    .await
    .expect("create clusterrole --aggregation-rule");
    let aggregation_role = stored_doc(&env.server, "clusterroles", "aggregation-reader");
    let selectors = array_at(
        &aggregation_role,
        &["aggregationRule", "clusterRoleSelectors"],
    );
    assert_eq!(selectors.len(), 1);
    let labels = node_at(&aggregation_role, selectors[0], &["matchLabels"]);
    assert_eq!(
        aggregation_role
            .get_field(labels, "foo1")
            .and_then(|id| aggregation_role.as_str(id)),
        Some("foo2")
    );
    assert_eq!(
        aggregation_role
            .get_field(labels, "foo3")
            .and_then(|id| aggregation_role.as_str(id)),
        Some("foo4")
    );
}

#[tokio::test]
async fn get_empty_list_prints_no_header_and_supports_json() {
    let env = setup_env().await;
    env.server.enable_foo_discovery();
    let mut table_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["foos".to_owned()],
            ..GetArgs::default()
        },
        &mut table_out,
    )
    .await
    .expect("get empty foos list");
    assert!(
        table_out.is_empty(),
        "empty table list must not print headers: {:?}",
        text_of(&table_out)
    );

    let mut json_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["foos".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("get empty foos json");
    let json_doc = parse_json(&json_out, ParseLimits::default()).expect("parse empty json list");
    assert_eq!(str_at(&json_doc, &["kind"]).as_deref(), Some("List"));
    assert_eq!(array_at(&json_doc, &["items"]).len(), 0);
}

#[tokio::test]
async fn patch_replace_and_apply_render_json_output() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-patch-output",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg-patch-output","namespace":"default"},"data":{"A":"old"}}"#,
    );
    let mut patch_out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "configmap".to_owned(),
            name: "cfg-patch-output".to_owned(),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"data":{"A":"patched"}}"#.to_owned()),
            output: Some("json".to_owned()),
            ..PatchArgs::default()
        },
        &mut patch_out,
    )
    .await
    .expect("patch -o json");
    let patched = parse_json(&patch_out, ParseLimits::default()).expect("parse patch json output");
    assert_eq!(str_at(&patched, &["kind"]).as_deref(), Some("ConfigMap"));
    assert_eq!(str_at(&patched, &["data", "A"]).as_deref(), Some("patched"));
    assert!(!text_of(&patch_out).contains("cfg-patch-output patched"));

    let tmp = TempDir::new("output-json");
    let replace_manifest = tmp.path().join("replace.yaml");
    fs::write(
        &replace_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-replace-output\ndata:\n  A: replaced\n",
    )
    .expect("write replace manifest");
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-replace-output",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg-replace-output","namespace":"default"},"data":{"A":"old"}}"#,
    );
    let mut replace_out = Vec::new();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(replace_manifest),
            output: Some("json".to_owned()),
            ..ReplaceArgs::default()
        },
        &mut replace_out,
    )
    .await
    .expect("replace -o json");
    let replaced =
        parse_json(&replace_out, ParseLimits::default()).expect("parse replace json output");
    assert_eq!(
        str_at(&replaced, &["metadata", "name"]).as_deref(),
        Some("cfg-replace-output")
    );
    assert_eq!(
        str_at(&replaced, &["data", "A"]).as_deref(),
        Some("replaced")
    );

    let apply_manifest = tmp.path().join("apply.yaml");
    fs::write(
        &apply_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-apply-output\ndata:\n  A: applied\n",
    )
    .expect("write apply manifest");
    let mut apply_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(apply_manifest),
            output: Some("json".to_owned()),
            ..ApplyArgs::default()
        },
        &mut apply_out,
    )
    .await
    .expect("apply -o json");
    let applied = parse_json(&apply_out, ParseLimits::default()).expect("parse apply json output");
    assert_eq!(
        str_at(&applied, &["metadata", "name"]).as_deref(),
        Some("cfg-apply-output")
    );
    assert_eq!(str_at(&applied, &["data", "A"]).as_deref(), Some("applied"));
    assert!(!text_of(&apply_out).contains("cfg-apply-output created"));
}

#[tokio::test]
async fn wait_unbraced_jsonpath_parses_and_missing_fields_keep_polling() {
    assert_eq!(
        WaitCondition::parse("jsonpath=.status.readyReplicas=1").expect("parse readyReplicas"),
        WaitCondition::JsonPath {
            expr: "{.status.readyReplicas}".to_owned(),
            expected: "1".to_owned(),
        }
    );
    assert_eq!(
        WaitCondition::parse("jsonpath=.status.unavailableReplicas=1")
            .expect("parse unavailableReplicas"),
        WaitCondition::JsonPath {
            expr: "{.status.unavailableReplicas}".to_owned(),
            expected: "1".to_owned(),
        }
    );
    let compiled = kctl_query::JsonPath::compile("{.status.readyReplicas}").expect("compile path");
    let doc = parse_json(
        br#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"ready"},"status":{"readyReplicas":1}}"#,
        ParseLimits::default(),
    )
    .expect("parse doc");
    let mut scratch = kctl_query::QueryScratch::new();
    let mut buffer = ScratchBuf::new();
    compiled
        .eval(&doc, &mut scratch, &mut buffer)
        .expect("eval unbraced jsonpath");
    assert_eq!(buffer.as_str(), "1");

    let env = setup_env().await;
    let fresh = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"fresh","namespace":"default"},"spec":{"replicas":1}}"#;
    env.server
        .seed_object("apps", "v1", "deployments", Some("default"), "fresh", fresh);

    let mut out = Vec::new();
    let error = run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["deployment/fresh".to_owned()],
            condition: "jsonpath=.status.readyReplicas=1".to_owned(),
            timeout: Some(Duration::from_millis(80)),
            poll_interval: Some(Duration::from_millis(10)),
            ..WaitArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("missing jsonpath field must keep polling until timeout");
    assert_eq!(error.kind(), CmdErrorKind::Timeout);
    assert!(text_of(&out).is_empty());
    let gets = env
        .server
        .request_log()
        .iter()
        .filter(|(method, target)| {
            method == "GET"
                && target.starts_with("/apis/apps/v1/namespaces/default/deployments/fresh")
        })
        .count();
    assert!(
        gets >= 2,
        "expected wait to keep polling when jsonpath field is absent: {gets}"
    );
}

#[tokio::test]
async fn create_raw_rejects_edit_and_create_manifest_without_name_succeeds() {
    let env = setup_env().await;
    let raw_edit = run_create(
        &env.ctx,
        &CreateArgs {
            raw: Some("/api/v1/namespaces".to_owned()),
            edit: true,
            ..CreateArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("create --raw --edit must fail");
    assert_eq!(raw_edit.kind(), CmdErrorKind::Usage);
    assert!(
        raw_edit
            .detail()
            .contains("raw and --edit are mutually exclusive"),
        "{}",
        raw_edit.detail()
    );

    let tmp = TempDir::new("sar");
    let manifest = tmp.path().join("sar-v1.json");
    fs::write(
        &manifest,
        r#"{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "bob",
    "groups": ["the-group"],
    "resourceAttributes": {
      "namespace": "ns",
      "verb": "create",
      "group": "autoscaling",
      "resource": "horizontalpodautoscalers"
    }
  }
}
"#,
    )
    .unwrap();
    env.server.clear_log();
    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(manifest),
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create nameless SubjectAccessReview");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST"
                && target.starts_with("/apis/authorization.k8s.io/v1/subjectaccessreviews")
        }),
        "missing SubjectAccessReview POST: {log:?}"
    );
}

#[tokio::test]
async fn create_kustomize_applies_generated_resources() {
    let env = setup_env().await;
    let overlay = golden_kustomize_03().join("input/overlays/prod");
    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            kustomize: Some(overlay),
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create -k");
    let text = text_of(&out);
    assert!(
        text.contains("configmap/app-config-772thmfk8t created"),
        "{text}"
    );
    assert!(
        text.contains("secret/app-secret-mtbbb5ct57 created"),
        "{text}"
    );
    assert!(text.contains("deployment.apps/app created"), "{text}");
    assert!(
        env.server
            .stored_json("configmaps", "app-config-772thmfk8t")
            .is_some()
    );
    assert!(
        env.server
            .stored_json("secrets", "app-secret-mtbbb5ct57")
            .is_some()
    );
    assert!(env.server.stored_json("deployments", "app").is_some());
}

#[tokio::test]
async fn create_recursive_manifest_continues_past_missing_kind_error() {
    let env = setup_env().await;
    let tmp = TempDir::new("recursive-kind");
    let dir = tmp.path().join("manifests");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("01-missing-kind.yaml"),
        "apiVersion: v1\nmetadata:\n  name: nameless-kind\n",
    )
    .unwrap();
    fs::write(
        dir.join("02-configmap.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-still-created\ndata:\n  A: one\n",
    )
    .unwrap();
    let error = run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(dir),
            filename_recursive: true,
            ..CreateArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("missing kind must report error");
    assert!(
        error
            .detail()
            .contains("error validating data: kind not set"),
        "{}",
        error.detail()
    );
    assert!(
        env.server
            .stored_json("configmaps", "cm-still-created")
            .is_some()
    );
}

#[tokio::test]
async fn get_multiple_named_resources_wraps_structured_output_in_list() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "nodes",
        None,
        "127.0.0.1",
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"127.0.0.1"}}"#,
    );
    env.server.seed_object(
        "",
        "v1",
        "services",
        Some("default"),
        "kubernetes",
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"kubernetes","namespace":"default"},"spec":{"clusterIP":"10.0.0.1"}}"#,
    );

    let mut template_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec![
                "nodes/127.0.0.1".to_owned(),
                "service/kubernetes".to_owned(),
            ],
            output: OutputOptions {
                format: OutputFormat::GoTemplate(
                    "{{range.items}}{{.metadata.name}}:{{end}}".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut template_out,
    )
    .await
    .expect("get multiple named with go-template");
    assert_eq!(text_of(&template_out), "127.0.0.1:kubernetes:");

    let mut json_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec![
                "nodes/127.0.0.1".to_owned(),
                "service/kubernetes".to_owned(),
            ],
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("get multiple named with json");
    let list = parse_json(&json_out, ParseLimits::default()).expect("parse json list");
    assert_eq!(str_at(&list, &["kind"]).as_deref(), Some("List"));
    assert_eq!(str_at(&list, &["apiVersion"]).as_deref(), Some("v1"));
    let items = array_at(&list, &["items"]);
    assert_eq!(items.len(), 2);
}

#[tokio::test]
async fn config_set_raw_bytes_and_view_output_formats() {
    let tmp = TempDir::new("config-raw-bytes");
    let kubeconfig = tmp.path().join("config");
    fs::write(
        &kubeconfig,
        r#"apiVersion: v1
kind: Config
current-context: test-context
clusters:
- name: test-cluster
  cluster:
    server: https://example.invalid
contexts:
- name: test-context
  context:
    cluster: test-cluster
    user: test-user
users:
- name: test-user
  user:
    token: test-token
"#,
    )
    .unwrap();
    let raw_value = "raw-certificate-bytes";
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::Set {
                property: "clusters.test-cluster.certificate-authority-data".to_owned(),
                value: raw_value.to_owned(),
            },
            output: None,
            set_raw_bytes: true,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("config set --set-raw-bytes");
    let encoded = kctl_kubeconfig::encode_base64(raw_value.as_bytes());

    let mut view_out = Vec::new();
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::View {
                minify: false,
                raw: true,
            },
            output: Some(
                r#"jsonpath={.clusters[?(@.name == "test-cluster")].cluster.certificate-authority-data}"#
                    .to_owned(),
            ),
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut view_out,
    )
    .expect("config view -o jsonpath");
    assert_eq!(text_of(&view_out), encoded);

    let mut json_view = Vec::new();
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig),
            action: ConfigAction::View {
                minify: false,
                raw: true,
            },
            output: Some("json".to_owned()),
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut json_view,
    )
    .expect("config view -o json");
    let doc = parse_json(&json_view, ParseLimits::default()).expect("parse config view json");
    assert_eq!(str_at(&doc, &["kind"]).as_deref(), Some("Config"));
}

fn target_has_query_param(target: &str, expected: &str) -> bool {
    target
        .split_once('?')
        .is_some_and(|(_path, query)| query.split('&').any(|param| param == expected))
}

#[tokio::test]
async fn apply_field_manager_defaults_and_subresource_status() {
    let env = setup_env().await;
    let tmp = TempDir::new("apply-field-manager");
    let csa_manifest = tmp.path().join("csa.yaml");
    fs::write(
        &csa_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-csa-fm\n  namespace: default\ndata:\n  A: one\n",
    )
    .unwrap();
    env.server.clear_log();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(csa_manifest.clone()),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("client-side apply default field manager");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST"
                && target.contains("/configmaps")
                && target_has_query_param(target, "fieldManager=kubectl-client-side-apply")
        }),
        "missing CSA fieldManager on create: {log:?}"
    );

    fs::write(
        &csa_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-csa-fm\n  namespace: default\ndata:\n  A: two\n",
    )
    .unwrap();
    env.server.clear_log();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(csa_manifest),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("client-side apply patch default field manager");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH"
                && target.contains("/configmaps/cm-csa-fm")
                && target_has_query_param(target, "fieldManager=kubectl-client-side-apply")
        }),
        "missing CSA fieldManager on patch: {log:?}"
    );

    let ssa_manifest = tmp.path().join("ssa.yaml");
    fs::write(
        &ssa_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-ssa-fm\n  namespace: default\ndata:\n  A: one\n",
    )
    .unwrap();
    env.server.clear_log();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(ssa_manifest),
            server_side: true,
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("server-side apply default field manager");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH"
                && target.contains("/configmaps/cm-ssa-fm")
                && target_has_query_param(target, "fieldManager=kubectl")
        }),
        "missing SSA fieldManager: {log:?}"
    );

    let create_manifest = tmp.path().join("create.yaml");
    fs::write(
        &create_manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-create-fm\n  namespace: default\ndata:\n  A: one\n",
    )
    .unwrap();
    env.server.clear_log();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(create_manifest),
            ..CreateArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("create default field manager");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST"
                && target.contains("/configmaps")
                && target_has_query_param(target, "fieldManager=kubectl-create")
        }),
        "missing create fieldManager: {log:?}"
    );

    let pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-status","namespace":"default"},"spec":{"containers":[{"name":"web","image":"nginx:1.27"}]},"status":{"phase":"Pending"}}"#;
    env.server
        .seed_object("", "v1", "pods", Some("default"), "pod-status", pod);
    let status_manifest = tmp.path().join("pod-status.yaml");
    fs::write(
        &status_manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-status\n  namespace: default\nstatus:\n  phase: Running\n",
    )
    .unwrap();
    env.server.clear_log();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(status_manifest),
            server_side: true,
            subresource: Some("status".to_owned()),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("server-side apply status subresource");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH"
                && target.starts_with("/api/v1/namespaces/default/pods/pod-status/status")
        }),
        "missing subresource PATCH request: {log:?}"
    );
}

#[tokio::test]
async fn apply_last_applied_subcommands_and_dry_run_modes() {
    let env = setup_env().await;
    let tmp = TempDir::new("apply-last-applied");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-last\n  namespace: default\ndata:\n  A: applied\n",
    )
    .unwrap();
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-last",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-last","namespace":"default"},"data":{"A":"live"}}"#,
    );

    let error = run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            subcommand: Some(ApplySubcommand::SetLastApplied),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("missing annotation requires --create-annotation");
    assert_eq!(error.kind(), CmdErrorKind::Usage);
    assert!(
        error
            .to_string()
            .contains("no last-applied-configuration annotation found on resource: cm-last"),
        "{error}"
    );

    env.server.clear_log();
    let mut client_dry_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            subcommand: Some(ApplySubcommand::SetLastApplied),
            create_annotation: true,
            dry_run: DryRunMode::Client,
            ..ApplyArgs::default()
        },
        &mut client_dry_out,
    )
    .await
    .expect("set-last-applied client dry-run");
    assert_eq!(
        text_of(&client_dry_out),
        "configmap/cm-last configured (dry run)\n"
    );
    let log = env.server.request_log();
    assert!(
        !log.iter().any(|(method, _target)| method == "PATCH"),
        "client dry-run must not PATCH: {log:?}"
    );

    env.server.clear_log();
    let mut server_dry_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            subcommand: Some(ApplySubcommand::SetLastApplied),
            create_annotation: true,
            dry_run: DryRunMode::Server,
            ..ApplyArgs::default()
        },
        &mut server_dry_out,
    )
    .await
    .expect("set-last-applied server dry-run");
    assert_eq!(
        text_of(&server_dry_out),
        "configmap/cm-last configured (server dry run)\n"
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH"
                && target.contains("/configmaps/cm-last")
                && target.contains("dryRun=All")
        }),
        "server dry-run must PATCH with dryRun=All: {log:?}"
    );
    let live = stored_doc(&env.server, "configmaps", "cm-last");
    assert!(
        live.get_field(live.root(), "metadata")
            .and_then(|metadata| live.get_field(metadata, "annotations"))
            .is_none(),
        "server dry-run must not persist the annotation"
    );

    env.server.clear_log();
    let mut live_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            subcommand: Some(ApplySubcommand::SetLastApplied),
            create_annotation: true,
            ..ApplyArgs::default()
        },
        &mut live_out,
    )
    .await
    .expect("set-last-applied live patch");
    assert_eq!(text_of(&live_out), "configmap/cm-last configured\n");
    let live = stored_doc(&env.server, "configmaps", "cm-last");
    let annotation = str_at(
        &live,
        &[
            "metadata",
            "annotations",
            "kubectl.kubernetes.io/last-applied-configuration",
        ],
    )
    .expect("last-applied annotation stored");
    assert!(annotation.contains("\"name\":\"cm-last\""), "{annotation}");
    assert!(annotation.contains("\"A\":\"applied\""), "{annotation}");
    assert!(
        !annotation.contains("kubectl.kubernetes.io/last-applied-configuration"),
        "last-applied annotation must not embed itself: {annotation}"
    );

    let mut view_yaml = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            subcommand: Some(ApplySubcommand::ViewLastApplied),
            ..ApplyArgs::default()
        },
        &mut view_yaml,
    )
    .await
    .expect("view-last-applied yaml");
    let yaml_text = text_of(&view_yaml);
    assert!(yaml_text.contains("name: cm-last"), "{yaml_text}");
    assert!(yaml_text.contains("A: applied"), "{yaml_text}");

    let mut view_json = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            subcommand: Some(ApplySubcommand::ViewLastApplied),
            output: Some("json".to_owned()),
            ..ApplyArgs::default()
        },
        &mut view_json,
    )
    .await
    .expect("view-last-applied json");
    let viewed = parse_json(&view_json, ParseLimits::default()).expect("parse view-last-applied");
    assert_eq!(
        str_at(&viewed, &["metadata", "name"]).as_deref(),
        Some("cm-last")
    );
    assert_eq!(str_at(&viewed, &["data", "A"]).as_deref(), Some("applied"));
}

#[tokio::test]
async fn get_ignore_not_found_suppresses_empty_list_message_and_plain_error() {
    let env = setup_env().await;
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            ignore_not_found: true,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get --ignore-not-found on empty list");
    assert!(
        out.is_empty(),
        "expected quiet output, got: {:?}",
        text_of(&out)
    );

    let error =
        CmdError::plain("invalid image name \"InvalidImageName\": invalid reference format");
    assert_eq!(error.kind(), CmdErrorKind::Plain);
    assert_eq!(
        error.to_string(),
        "invalid image name \"InvalidImageName\": invalid reference format"
    );
}

#[tokio::test]
async fn config_embed_certs_stores_base64_data_and_clears_file_paths() {
    let tmp = TempDir::new("config-embed-certs");
    let kubeconfig = tmp.path().join("config");
    fs::write(
        &kubeconfig,
        "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n",
    )
    .unwrap();
    let ca_path = tmp.path().join("ca.crt");
    let cert_path = tmp.path().join("client.crt");
    let key_path = tmp.path().join("client.key");
    let ca_bytes = b"-----BEGIN CERTIFICATE-----\nCA-BYTES\n-----END CERTIFICATE-----\n".to_vec();
    let cert_bytes =
        b"-----BEGIN CERTIFICATE-----\nCLIENT-CERT\n-----END CERTIFICATE-----\n".to_vec();
    let key_bytes =
        b"-----BEGIN PRIVATE KEY-----\nCLIENT-KEY\n-----END PRIVATE KEY-----\n".to_vec();
    fs::write(&ca_path, &ca_bytes).unwrap();
    fs::write(&cert_path, &cert_bytes).unwrap();
    fs::write(&key_path, &key_bytes).unwrap();

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCluster {
                name: "embed-cluster".to_owned(),
                server: Some("https://embed.invalid".to_owned()),
                certificate_authority: Some(ca_path.display().to_string()),
                insecure_skip_tls_verify: None,
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: true,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-cluster --embed-certs");
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCredentials {
                name: "embed-user".to_owned(),
                token: None,
                username: None,
                password: None,
                client_certificate: Some(cert_path.display().to_string()),
                client_key: Some(key_path.display().to_string()),
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: true,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-credentials --embed-certs");

    let loaded = load_from_paths([&kubeconfig]).expect("reload embedded certs");
    let cluster = loaded.clusters.get("embed-cluster").expect("embed-cluster");
    assert!(cluster.certificate_authority.is_none());
    assert_eq!(
        cluster
            .certificate_authority_data
            .as_ref()
            .map(kctl_kubeconfig::SecretBytes::expose_secret),
        Some(ca_bytes.as_slice())
    );
    let user = loaded.users.get("embed-user").expect("embed-user");
    assert!(user.client_certificate.is_none());
    assert!(user.client_key.is_none());
    assert_eq!(
        user.client_certificate_data
            .as_ref()
            .map(kctl_kubeconfig::SecretBytes::expose_secret),
        Some(cert_bytes.as_slice())
    );
    assert_eq!(
        user.client_key_data
            .as_ref()
            .map(kctl_kubeconfig::SecretBytes::expose_secret),
        Some(key_bytes.as_slice())
    );

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCluster {
                name: "embed-cluster".to_owned(),
                server: None,
                certificate_authority: Some("/tmp/explicit/ca.crt".to_owned()),
                insecure_skip_tls_verify: None,
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-cluster path clears embedded data");
    let loaded = load_from_paths([&kubeconfig]).expect("reload path cluster");
    let cluster = loaded.clusters.get("embed-cluster").expect("embed-cluster");
    assert_eq!(
        cluster.certificate_authority.as_deref(),
        Some("/tmp/explicit/ca.crt")
    );
    assert!(cluster.certificate_authority_data.is_none());
}

#[tokio::test]
async fn create_defaults_strict_field_validation_and_reports_upstream_invalid_option() {
    let env = setup_env().await;
    env.server.clear_log();
    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("strict-default".to_owned()),
            literals: vec!["A=one".to_owned()],
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create defaults to strict field validation");
    assert_eq!(text_of(&out), "configmap/strict-default created\n");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "POST" && target.contains("fieldValidation=Strict")
        }),
        "create must default fieldValidation=Strict: {log:?}"
    );

    let error = run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("configmap".to_owned()),
            name: Some("bad-validate-option".to_owned()),
            field_validation: Some("foo".to_owned()),
            ..CreateArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("invalid --validate option");
    assert_eq!(error.kind(), CmdErrorKind::Usage);
    assert_eq!(error.detail(), "invalid - validate option \"foo\"");
}

#[tokio::test]
async fn create_role_validates_resource_tokens_and_preserves_group_subresource_specs() {
    let env = setup_env().await;
    let ctx = CommandContext::from_client_and_mapper(
        Some(env.ctx.client().expect("mock client").clone()),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    );
    for (resource, expected) in [
        (
            "invalid-resource",
            "the server doesn't have a resource type \"invalid-resource\"",
        ),
        (
            "deployments.invalid-group",
            "the server doesn't have a resource type \"deployments\" in group \"invalid-group\"",
        ),
        (
            "rs.invalid-group/scale",
            "the server doesn't have a resource type \"rs\" in group \"invalid-group\"",
        ),
    ] {
        let error = run_create(
            &ctx,
            &CreateArgs {
                subcommand: Some(CreateSubcommand::Role {
                    name: "bad-role".to_owned(),
                    verbs: vec!["get".to_owned()],
                    resources: vec![resource.to_owned()],
                    resource_names: Vec::new(),
                }),
                ..CreateArgs::default()
            },
            &mut Vec::new(),
        )
        .await
        .expect_err("invalid role resource");
        assert_eq!(error.kind(), CmdErrorKind::Usage);
        assert_eq!(error.detail(), expected);
    }

    let mut out = Vec::new();
    run_create(
        &ctx,
        &CreateArgs {
            subcommand: Some(CreateSubcommand::Role {
                name: "valid-role".to_owned(),
                verbs: vec!["get".to_owned()],
                resources: vec![
                    "pods/status".to_owned(),
                    "replicasets.apps/scale".to_owned(),
                ],
                resource_names: Vec::new(),
            }),
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("valid role resources");
    assert_eq!(
        text_of(&out),
        "role.rbac.authorization.k8s.io/valid-role created\n"
    );
    let role = stored_doc(&env.server, "roles", "valid-role");
    let rules = array_at(&role, &["rules"]);
    assert_eq!(rules.len(), 2);
    let core_rule = rules
        .iter()
        .copied()
        .find(|&rule| render_node(&role, node_at(&role, rule, &["apiGroups"])) == r#"[""]"#)
        .expect("core rule");
    assert_eq!(
        render_node(&role, node_at(&role, core_rule, &["resources"])),
        r#"["pods/status"]"#
    );
    let apps_rule = rules
        .iter()
        .copied()
        .find(|&rule| render_node(&role, node_at(&role, rule, &["apiGroups"])) == r#"["apps"]"#)
        .expect("apps rule");
    assert_eq!(
        render_node(&role, node_at(&role, apps_rule, &["resources"])),
        r#"["replicasets/scale"]"#
    );
}

#[tokio::test]
async fn get_watch_request_timeout_exits_cleanly_when_stream_stays_open() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind watch server");
    let addr = listener.local_addr().expect("watch server addr");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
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
                for _ in 0..100 {
                    if stop_thread.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                return;
            }
            let body = r#"{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":"1"},"items":[]}"#;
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
    let client = kctl_client::KubeClient::from_config(
        kctl_client::ResolvedClientConfig {
            server: format!("http://{addr}"),
            namespace: "default".to_owned(),
            ..Default::default()
        },
        kctl_client::ClientOptions::default(),
    )
    .expect("watch client");
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    )
    .with_request_timeout_secs(Some(1));
    let mut out = Vec::new();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                output: OutputOptions {
                    format: OutputFormat::Name,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        ),
    )
    .await
    .expect("get --watch must exit after request timeout");
    assert!(
        result.is_ok(),
        "watch timeout must exit cleanly: {result:?}"
    );
    stop.store(true, Ordering::SeqCst);
    handle.join().expect("watch server thread");
}

#[tokio::test]
async fn get_nodes_all_namespaces_omits_namespace_column() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "nodes",
        None,
        "node-1",
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-1"}}"#,
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["nodes".to_owned()],
            all_namespaces: true,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get nodes --all-namespaces");
    let text = text_of(&out);
    assert!(
        !text.contains("NAMESPACE"),
        "cluster-scoped --all-namespaces must not print NAMESPACE: {text}"
    );
    assert!(text.starts_with("NAME"), "expected NAME header: {text}");
}

#[tokio::test]
async fn create_manifest_strips_resource_version_and_uid_before_post() {
    let env = setup_env().await;
    let tmp = TempDir::new("create-strip");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-strip\n  namespace: default\n  resourceVersion: \"99\"\n  uid: uid-old\ndata:\n  A: new\n",
    )
    .expect("write manifest");
    env.server.clear_log();
    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(manifest),
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create -f must strip resourceVersion and uid");
    assert!(text_of(&out).contains("configmap/cm-strip created"));
    let bodies = env.server.request_body_log();
    let post_body = bodies
        .iter()
        .find(|(method, target, _body)| {
            method == "POST" && target.starts_with("/api/v1/namespaces/default/configmaps")
        })
        .map(|(_method, _target, body)| body.clone())
        .expect("POST body");
    let doc = parse_json(post_body.as_bytes(), ParseLimits::default()).expect("parse POST body");
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert!(doc.get_field(metadata, "resourceVersion").is_none());
    assert!(doc.get_field(metadata, "uid").is_none());
}

#[tokio::test]
async fn apply_force_grace_period_strips_stale_fields_on_recreate() {
    let env = setup_env().await;
    let existing = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-force-grace","namespace":"default"},"data":{"A":"old"}}"#;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-force-grace",
        existing,
    );
    let tmp = TempDir::new("apply-force-grace");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-force-grace\n  namespace: default\n  resourceVersion: \"99\"\n  uid: uid-old\n  creationTimestamp: \"2024-01-01T00:00:00Z\"\n  generation: 3\nstatus:\n  phase: old\ndata:\n  A: new\n",
    )
    .expect("write manifest");
    env.server.fail_next_patch(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-force-grace",
        409,
        "Conflict",
        "injected patch failure",
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            force: true,
            grace_period: Some(10),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("apply --force --grace-period");
    assert!(text_of(&out).contains("configmap/cm-force-grace configured"));
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE"
                && target.starts_with("/api/v1/namespaces/default/configmaps/cm-force-grace")
                && target_has_query_param(target, "gracePeriodSeconds=10")
        }),
        "apply --force delete must forward gracePeriodSeconds=10: {log:?}"
    );
    let bodies = env.server.request_body_log();
    let post_body = bodies
        .iter()
        .find(|(method, target, _body)| {
            method == "POST" && target.starts_with("/api/v1/namespaces/default/configmaps")
        })
        .map(|(_method, _target, body)| body.clone())
        .expect("POST body");
    let doc = parse_json(post_body.as_bytes(), ParseLimits::default()).expect("parse POST body");
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    for field in ["resourceVersion", "uid", "creationTimestamp", "generation"] {
        assert!(
            doc.get_field(metadata, field).is_none(),
            "recreate POST must strip metadata.{field}: {post_body}"
        );
    }
    assert!(
        doc.get_field(doc.root(), "status").is_none(),
        "recreate POST must strip status: {post_body}"
    );
}

#[tokio::test]
async fn get_watch_chunk_size_one_omits_limit_on_watch_request() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    env.server.clear_log();
    let ctx = env.ctx.with_request_timeout_secs(Some(1));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            chunk_size: Some(1),
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get --watch --chunk-size=1 must exit cleanly");
    let log = env.server.request_log();
    let watch_targets: Vec<&str> = log
        .iter()
        .filter(|(method, target)| {
            method == "GET"
                && target.starts_with("/api/v1/namespaces/default/pods")
                && target_has_query_param(target, "watch=true")
        })
        .map(|(_, target)| target.as_str())
        .collect();
    assert!(!watch_targets.is_empty(), "missing watch request: {log:?}");
    for target in &watch_targets {
        assert!(
            !target.contains("limit="),
            "watch request must not pass limit: {target}"
        );
    }
    let watch_accepts: Vec<String> = env
        .server
        .request_header_log()
        .into_iter()
        .filter(|(method, target, _auth, _encoding, _accept)| {
            method == "GET"
                && target.starts_with("/api/v1/namespaces/default/pods")
                && target_has_query_param(target, "watch=true")
        })
        .map(|(_method, _target, _auth, _encoding, accept)| accept)
        .collect();
    assert!(
        !watch_accepts.is_empty(),
        "missing watch request headers for JSON accept check"
    );
    for accept in watch_accepts {
        assert_eq!(accept, "application/json");
    }
}

#[tokio::test]
async fn get_named_watch_limits_the_collection_to_one_object() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    for watch_only in [false, true] {
        env.server.clear_log();
        let args = GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: !watch_only,
            watch_only,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        };
        run_get(&env.ctx, &args, &mut Vec::new())
            .await
            .expect("watch named pod");
        let log = env.server.request_log();
        assert!(
            log.iter().any(|(_, url)| {
                url.starts_with("/api/v1/namespaces/default/pods?")
                    && target_has_query_param(url, "watch=true")
                    && target_has_query_param(url, "fieldSelector=metadata.name%3Dpod-a")
            }),
            "{log:?}"
        );
    }
    let args = GetArgs {
        resources: vec!["pods/pod-a".to_owned(), "pods/pod-b".to_owned()],
        watch_only: true,
        ..GetArgs::default()
    };
    let error = run_get(&env.ctx, &args, &mut Vec::new()).await.unwrap_err();
    assert!(
        error.to_string().contains("2 resources were found"),
        "{error}"
    );
}

#[tokio::test]
async fn get_watch_only_suppresses_initial_list_and_hands_off_watch() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get --watch-only");
    assert_eq!(
        text_of(&out),
        "pod/pod-a\n",
        "--watch-only must suppress initial list output and emit only watch events"
    );
    let log = env.server.request_log();
    let pod_requests: Vec<&(String, String)> = log
        .iter()
        .filter(|(method, target)| {
            method == "GET" && target.starts_with("/api/v1/namespaces/default/pods")
        })
        .collect();
    assert_eq!(
        pod_requests.len(),
        2,
        "--watch-only must perform initial list followed by watch: {log:?}"
    );
    assert!(
        !target_has_query_param(&pod_requests[0].1, "watch=true"),
        "first request must be initial list: {pod_requests:?}"
    );
    assert!(
        target_has_query_param(&pod_requests[1].1, "watch=true"),
        "second request must be watch: {pod_requests:?}"
    );
}

async fn start_watch_status_mock(
    handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
) -> (
    CommandContext,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind watch status mock");
    let addr = listener.local_addr().expect("watch status mock addr");
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let requests_clone = Arc::clone(&requests);
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let requests_conn = Arc::clone(&requests_clone);
            let handler_conn = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let requests_req = Arc::clone(&requests_conn);
                    let handler_req = Arc::clone(&handler_conn);
                    async move {
                        let target = req
                            .uri()
                            .path_and_query()
                            .map_or_else(|| req.uri().to_string(), |pq| pq.as_str().to_owned());
                        let accept = req
                            .headers()
                            .get("accept")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        requests_req.lock().unwrap().push(target.clone());
                        let (status, body) = handler_req(&target, &accept);
                        Ok::<_, Infallible>(json_response(status, body))
                    }
                });
                let _result = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let client = kctl_client::KubeClient::from_config(
        kctl_client::ResolvedClientConfig {
            server: format!("http://{addr}"),
            namespace: "default".to_owned(),
            ..Default::default()
        },
        kctl_client::ClientOptions::default(),
    )
    .expect("watch status mock client");
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    );
    (ctx, requests, handle)
}

#[tokio::test]
async fn get_zero_chunk_size_omits_limit_query() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            chunk_size: Some(0),
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get with chunk-size 0");
    assert_eq!(text_of(&out), "pod/pod-a\n");
    let log = env.server.request_log();
    let list_targets: Vec<&str> = log
        .iter()
        .filter(|(method, target)| {
            method == "GET" && target.starts_with("/api/v1/namespaces/default/pods")
        })
        .map(|(_, target)| target.as_str())
        .collect();
    assert!(!list_targets.is_empty(), "missing list request: {log:?}");
    for target in &list_targets {
        assert!(
            !target.contains("limit="),
            "chunk-size=0 must omit limit query: {target}"
        );
    }

    env.server.clear_log();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            chunk_size: Some(2),
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("get with positive chunk-size");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "GET" && target_has_query_param(target, "limit=2")
        }),
        "positive chunk-size must send limit query: {log:?}"
    );
}

#[tokio::test]
async fn delete_selector_all_namespaces_uses_item_namespace() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("ns-a"),
        "cm-a",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-a","namespace":"ns-a","labels":{"app":"web"}},"data":{"A":"a"}}"#,
    );
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("ns-b"),
        "cm-b",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-b","namespace":"ns-b","labels":{"app":"web"}},"data":{"B":"b"}}"#,
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmaps".to_owned()],
            selector: Some("app=web".to_owned()),
            all_namespaces: true,
            ..DeleteArgs::default()
        },
        &mut out,
    )
    .await
    .expect("delete selector across namespaces");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE" && target.starts_with("/api/v1/namespaces/ns-a/configmaps/cm-a")
        }),
        "missing ns-a DELETE request: {log:?}"
    );
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE" && target.starts_with("/api/v1/namespaces/ns-b/configmaps/cm-b")
        }),
        "missing ns-b DELETE request: {log:?}"
    );
    assert!(env.server.stored_json("configmaps", "cm-a").is_none());
    assert!(env.server.stored_json("configmaps", "cm-b").is_none());
}

#[tokio::test]
async fn patch_client_dry_run_output_fetches_and_merges_live_object() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "valid-pod",
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"valid-pod","namespace":"default"},"spec":{"containers":[{"name":"web","image":"nginx:1.27"}]}}"#,
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "valid-pod".to_owned(),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"patched":"value3"}"#.to_owned()),
            dry_run: DryRunMode::Client,
            output: Some("go-template={{ .metadata.name }}:".to_owned()),
            ..PatchArgs::default()
        },
        &mut out,
    )
    .await
    .expect("patch dry-run client template output");
    assert_eq!(text_of(&out), "valid-pod:");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "GET" && target.starts_with("/api/v1/namespaces/default/pods/valid-pod")
        }),
        "missing live GET request for dry-run patch output: {log:?}"
    );
    assert!(
        !log.iter().any(|(method, _target)| method == "PATCH"),
        "client dry-run must not PATCH: {log:?}"
    );
    assert!(
        !env.server
            .stored_json("pods", "valid-pod")
            .expect("stored pod")
            .contains("\"patched\"")
    );
}

#[tokio::test]
async fn wait_selector_without_matches_polls_until_timeout() {
    let env = setup_env().await;
    env.server.clear_log();
    let started = std::time::Instant::now();
    let error = run_wait(
        &env.ctx,
        &WaitArgs {
            resources: vec!["pod".to_owned()],
            selector: Some("app=missing".to_owned()),
            condition: "condition=InvalidCondition".to_owned(),
            timeout: Some(Duration::from_secs(1)),
            poll_interval: Some(Duration::from_millis(50)),
            ..WaitArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("selector wait with no matches must time out");
    let elapsed = started.elapsed();
    assert_eq!(error.kind(), CmdErrorKind::Timeout);
    assert!(
        error
            .detail()
            .contains("timed out waiting for the condition"),
        "unexpected error detail: {}",
        error.detail()
    );
    assert!(
        elapsed >= Duration::from_millis(900),
        "selector wait returned too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "selector wait took too long: {elapsed:?}"
    );
    let list_requests = env
        .server
        .request_log()
        .iter()
        .filter(|(method, target)| {
            method == "GET" && target.starts_with("/api/v1/namespaces/default/pods")
        })
        .count();
    assert!(
        list_requests >= 2,
        "selector wait must keep polling for targets: {list_requests}"
    );
}

#[tokio::test]
async fn get_default_chunk_size_sends_limit_500() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    env.server.clear_log();
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get with default chunk-size");
    assert_eq!(text_of(&out), "pod/pod-a\n");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "GET"
                && target.starts_with("/api/v1/namespaces/default/pods")
                && target_has_query_param(target, "limit=500")
        }),
        "default chunk-size must send limit=500: {log:?}"
    );
}

#[tokio::test]
async fn delete_now_sends_grace_period_one() {
    let env = setup_env().await;
    let cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-now","namespace":"default"},"data":{"A":"one"}}"#;
    env.server
        .seed_object("", "v1", "configmaps", Some("default"), "cm-now", cm);
    env.server.clear_log();
    let mut out = Vec::new();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cm-now".to_owned()],
            now: true,
            ..DeleteArgs::default()
        },
        &mut out,
    )
    .await
    .expect("delete --now");
    assert_eq!(text_of(&out), "configmap \"cm-now\" deleted\n");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE"
                && target.starts_with("/api/v1/namespaces/default/configmaps/cm-now")
                && target_has_query_param(target, "gracePeriodSeconds=1")
        }),
        "delete --now must send gracePeriodSeconds=1: {log:?}"
    );

    let cm2 = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-now-explicit","namespace":"default"},"data":{"A":"one"}}"#;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-now-explicit",
        cm2,
    );
    env.server.clear_log();
    run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["configmap".to_owned()],
            names: vec!["cm-now-explicit".to_owned()],
            now: true,
            grace_period: Some(5),
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("delete --now with explicit grace period");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE"
                && target.starts_with("/api/v1/namespaces/default/configmaps/cm-now-explicit")
                && target_has_query_param(target, "gracePeriodSeconds=5")
        }),
        "explicit grace-period must win over --now: {log:?}"
    );
}

#[tokio::test]
async fn apply_force_deletes_and_recreates_on_conflict_and_invalid() {
    for (code, reason, name) in [
        (409u16, "Conflict", "cm-force-conflict"),
        (422u16, "Invalid", "cm-force-invalid"),
    ] {
        let env = setup_env().await;
        let existing = format!(
            r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"{name}","namespace":"default"}},"data":{{"A":"old"}}}}"#
        );
        env.server
            .seed_object("", "v1", "configmaps", Some("default"), name, &existing);
        let tmp = TempDir::new("apply-force");
        let manifest = tmp.path().join("cm.yaml");
        fs::write(
            &manifest,
            format!(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}\n  namespace: default\ndata:\n  A: new\n"
            ),
        )
        .expect("write manifest");
        env.server.fail_next_patch(
            "",
            "v1",
            "configmaps",
            Some("default"),
            name,
            code,
            reason,
            "injected patch failure",
        );
        env.server.clear_log();
        let mut out = Vec::new();
        run_apply(
            &env.ctx,
            &ApplyArgs {
                filename: Some(manifest),
                force: true,
                ..ApplyArgs::default()
            },
            &mut out,
        )
        .await
        .expect("apply --force should delete and recreate");
        let text = text_of(&out);
        assert!(
            text.contains(&format!("configmap/{name} configured")),
            "expected configured status line, got: {text}"
        );
        let stored = env
            .server
            .stored_json("configmaps", name)
            .expect("recreated object stored");
        assert!(stored.contains("\"A\":\"new\""), "stored object: {stored}");
        assert!(
            stored.contains("kubectl.kubernetes.io/last-applied-configuration"),
            "recreated object must carry last-applied annotation: {stored}"
        );
        let log = env.server.request_log();
        let patch_index = log
            .iter()
            .position(|(method, target)| {
                method == "PATCH"
                    && target.starts_with(&format!("/api/v1/namespaces/default/configmaps/{name}"))
            })
            .expect("PATCH request");
        let delete_index = log
            .iter()
            .position(|(method, target)| {
                method == "DELETE"
                    && target.starts_with(&format!("/api/v1/namespaces/default/configmaps/{name}"))
            })
            .expect("DELETE request");
        let post_index = log
            .iter()
            .position(|(method, target)| {
                method == "POST" && target.starts_with("/api/v1/namespaces/default/configmaps")
            })
            .expect("POST request");
        assert!(
            patch_index < delete_index && delete_index < post_index,
            "force must PATCH then DELETE then POST: {log:?}"
        );
    }
}

#[tokio::test]
async fn apply_without_force_returns_conflict_without_deleting() {
    let env = setup_env().await;
    let existing = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-no-force","namespace":"default"},"data":{"A":"old"}}"#;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-no-force",
        existing,
    );
    let tmp = TempDir::new("apply-no-force");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-no-force\n  namespace: default\ndata:\n  A: new\n",
    )
    .expect("write manifest");
    env.server.fail_next_patch(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-no-force",
        409,
        "Conflict",
        "injected conflict",
    );
    env.server.clear_log();
    let error = run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("apply without force must fail");
    assert_eq!(error.kind(), CmdErrorKind::Conflict);
    let log = env.server.request_log();
    assert!(
        !log.iter()
            .any(|(method, _target)| method == "DELETE" || method == "POST"),
        "apply without force must not delete or recreate: {log:?}"
    );
    let stored = env
        .server
        .stored_json("configmaps", "cm-no-force")
        .expect("existing object still stored");
    assert!(stored.contains("\"A\":\"old\""), "stored object: {stored}");
}

#[tokio::test]
async fn global_flags_user_and_cluster_forward_to_resolved_context() {
    let (server_a, url_a) = MockServer::start().await;
    let (server_b, url_b) = MockServer::start().await;
    let tmp = TempDir::new("global-user-cluster");
    let kubeconfig = tmp.path().join("kubeconfig");
    let yaml = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: ctx-a\nclusters:\n- name: cluster-a\n  cluster:\n    server: {url_a}\n- name: cluster-b\n  cluster:\n    server: {url_b}\ncontexts:\n- name: ctx-a\n  context:\n    cluster: cluster-a\n    user: user-a\n    namespace: ns-a\n- name: ctx-b\n  context:\n    cluster: cluster-b\n    user: user-b\n    namespace: ns-b\nusers:\n- name: user-a\n  user:\n    token: token-a\n- name: user-b\n  user:\n    token: token-b\n"
    );
    fs::write(&kubeconfig, yaml).expect("write kubeconfig");
    let flags = GlobalFlags {
        kubeconfig: Some(kubeconfig),
        cache_dir: Some(tmp.path().join("cache")),
        cluster: Some("cluster-b".to_owned()),
        user: Some("user-b".to_owned()),
        ..GlobalFlags::default()
    };
    let ctx = CommandContext::connect(&flags).await.expect("connect");
    let client = ctx.client().expect("connected client");
    assert_eq!(client.base_url(), url_b);
    assert_eq!(ctx.default_namespace(), "ns-a");
    assert_eq!(
        client.resolved_config().user_name.as_deref(),
        Some("user-b")
    );
    assert!(server_a.request_log().is_empty());
    let log = server_b.request_header_log();
    assert!(
        !log.is_empty(),
        "expected discovery requests on overridden cluster"
    );
    assert!(
        log.iter().all(
            |(_method, _target, authorization, _accept_encoding, _accept)| {
                authorization.is_none()
            },
        ),
        "a token must not be sent over plain HTTP: {log:?}"
    );
}

/// Upstream kubectl v1.37.3 logs in only over TLS, wherever the credentials come from.
#[tokio::test]
async fn credentials_are_not_sent_over_plain_http() {
    let (server, base_url) = MockServer::start().await;
    let tmp = TempDir::new("plain-http-credentials");
    let ran = tmp.path().join("plugin-ran");
    fs::write(tmp.path().join("token"), "file-token").unwrap();
    let users = [
        "{token: secret}".to_owned(),
        "{tokenFile: token}".to_owned(),
        "{username: admin, password: secret}".to_owned(),
        format!(
            "{{exec: {{apiVersion: client.authentication.k8s.io/v1, interactiveMode: Never, command: touch, args: [\"{}\"]}}}}",
            ran.display()
        ),
    ];
    for (index, user) in users.iter().enumerate() {
        for token in [None, Some("flag-token".to_owned())] {
            let kubeconfig = tmp.path().join("kubeconfig");
            fs::write(
                &kubeconfig,
                format!(
                    "apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters:\n- {{name: c, cluster: {{server: \"{base_url}\"}}}}\ncontexts:\n- {{name: c, context: {{cluster: c, user: u}}}}\nusers:\n- name: u\n  user: {user}\n"
                ),
            )
            .unwrap();
            let flags = GlobalFlags {
                kubeconfig: Some(kubeconfig),
                cache_dir: Some(
                    tmp.path()
                        .join(format!("cache-{index}-{}", token.is_some())),
                ),
                token,
                ..GlobalFlags::default()
            };
            let ctx = CommandContext::connect(&flags).await.expect("connect");
            run_delete(&ctx, &delete_positionals(&["pod", "a"]), &mut Vec::new())
                .await
                .expect_err("no such pod");
            let log = server.request_header_log();
            assert!(log.iter().any(|(method, ..)| method == "DELETE"));
            for (method, target, authorization, ..) in log {
                assert_eq!(authorization, None, "{method} {target} {user}");
            }
        }
    }
    assert!(!ran.exists(), "the exec plugin must not run");
}

#[tokio::test]
async fn global_flag_disable_compression_omits_accept_encoding() {
    let (server, base_url) = MockServer::start().await;
    let tmp = TempDir::new("global-disable-compression");
    let kubeconfig = tmp.path().join("kubeconfig");
    let yaml = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters:\n- name: test\n  cluster:\n    server: {base_url}\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: test\n    namespace: default\nusers:\n- name: test\n  user:\n    token: test-token\n"
    );
    fs::write(&kubeconfig, yaml).expect("write kubeconfig");
    let flags = GlobalFlags {
        kubeconfig: Some(kubeconfig),
        cache_dir: Some(tmp.path().join("cache")),
        disable_compression: true,
        ..GlobalFlags::default()
    };
    let ctx = CommandContext::connect(&flags).await.expect("connect");
    assert!(ctx.client().is_some());
    let log = server.request_header_log();
    assert!(!log.is_empty(), "expected discovery requests");
    assert!(
        log.iter().all(
            |(_method, _target, _authorization, accept_encoding, _accept)| {
                accept_encoding.is_none()
            }
        ),
        "disable-compression must omit Accept-Encoding: {log:?}"
    );

    let normal_env = setup_env().await;
    let normal_log = normal_env.server.request_header_log();
    assert!(
        normal_log.iter().any(
            |(_method, _target, _authorization, accept_encoding, _accept)| accept_encoding
                .as_deref()
                .is_some_and(|value| value.contains("gzip"))
        ),
        "default compression should send Accept-Encoding: gzip: {normal_log:?}"
    );
}

#[tokio::test]
async fn get_server_print_false_uses_json_accept_and_sorts_locally() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default"},"spec":{"containers":[{"name":"zeta","image":"nginx"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}"#,
    );
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-b",
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"default"},"spec":{"containers":[{"name":"alpha","image":"nginx"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}"#,
    );
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            sort_by: Some("{spec.containers[0].name}".to_owned()),
            server_print: false,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get server-print=false sorted");
    let headers = env.server.request_header_log();
    let pod_accepts: Vec<String> = headers
        .iter()
        .filter(
            |(_method, target, _authorization, _accept_encoding, _accept)| {
                target.starts_with("/api/v1/namespaces/default/pods")
            },
        )
        .map(|(_method, _target, _authorization, _accept_encoding, accept)| accept.clone())
        .collect();
    assert!(
        !pod_accepts.is_empty(),
        "expected a pods list request in header log: {headers:?}"
    );
    assert!(
        pod_accepts.iter().all(|accept| {
            accept.eq_ignore_ascii_case("application/json")
                && !accept.to_ascii_lowercase().contains("table")
        }),
        "server-print=false must request plain JSON without Table accept: {pod_accepts:?}"
    );
    let text = text_of(&out);
    assert!(text.contains("NAME"), "expected table output:\n{text}");
    let alpha_index = text.find("pod-b").expect("pod-b row");
    let zeta_index = text.find("pod-a").expect("pod-a row");
    assert!(
        alpha_index < zeta_index,
        "expected local sort by container name to place pod-b before pod-a:\n{text}"
    );
}

#[tokio::test]
async fn create_quota_priorityclass_and_pdb_client_dry_run() {
    let env = setup_env().await;

    let mut quota_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("resourcequota".to_owned()),
            name: Some("quota-a".to_owned()),
            hard: vec!["pods=10".to_owned(), "requests.cpu=2".to_owned()],
            scopes: vec!["BestEffort".to_owned()],
            dry_run: DryRunMode::Client,
            output: Some("go-template={{.metadata.name}}:".to_owned()),
            ..CreateArgs::default()
        },
        &mut quota_out,
    )
    .await
    .expect("create quota dry-run");
    assert_eq!(text_of(&quota_out), "quota-a:");

    let mut quota_json = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("quota".to_owned()),
            name: Some("quota-a".to_owned()),
            hard: vec!["pods=10".to_owned(), "requests.cpu=2".to_owned()],
            scopes: vec!["BestEffort".to_owned()],
            dry_run: DryRunMode::Client,
            output: Some("json".to_owned()),
            ..CreateArgs::default()
        },
        &mut quota_json,
    )
    .await
    .expect("create quota json");
    let quota_doc =
        parse_json(&quota_json, ParseLimits::default()).expect("parse quota dry-run json");
    assert_eq!(str_at(&quota_doc, &["apiVersion"]).as_deref(), Some("v1"));
    assert_eq!(
        str_at(&quota_doc, &["kind"]).as_deref(),
        Some("ResourceQuota")
    );
    assert_eq!(str_at(&quota_doc, &["hard", "pods"]).as_deref(), Some("10"));
    assert_eq!(
        str_at(&quota_doc, &["hard", "requests.cpu"]).as_deref(),
        Some("2")
    );
    assert_eq!(
        render_node(
            &quota_doc,
            node_at(&quota_doc, quota_doc.root(), &["scopes"])
        ),
        r#"["BestEffort"]"#
    );

    let mut pc_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("priorityclass".to_owned()),
            name: Some("pc-a".to_owned()),
            value: 500,
            global_default: true,
            description: Some("high priority".to_owned()),
            preemption_policy: Some("Never".to_owned()),
            dry_run: DryRunMode::Client,
            output: Some("go-template={{.metadata.name}}:".to_owned()),
            ..CreateArgs::default()
        },
        &mut pc_out,
    )
    .await
    .expect("create priorityclass dry-run");
    assert_eq!(text_of(&pc_out), "pc-a:");

    let mut pc_json = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("pc".to_owned()),
            name: Some("pc-a".to_owned()),
            value: 500,
            global_default: true,
            description: Some("high priority".to_owned()),
            preemption_policy: Some("Never".to_owned()),
            dry_run: DryRunMode::Client,
            output: Some("json".to_owned()),
            ..CreateArgs::default()
        },
        &mut pc_json,
    )
    .await
    .expect("create priorityclass json");
    let pc_doc = parse_json(&pc_json, ParseLimits::default()).expect("parse priorityclass json");
    assert_eq!(
        str_at(&pc_doc, &["apiVersion"]).as_deref(),
        Some("scheduling.k8s.io/v1")
    );
    assert_eq!(str_at(&pc_doc, &["kind"]).as_deref(), Some("PriorityClass"));
    assert_eq!(
        pc_doc.as_i64(node_at(&pc_doc, pc_doc.root(), &["value"])),
        Some(500)
    );
    assert!(
        pc_doc
            .get_field(pc_doc.root(), "metadata")
            .and_then(|metadata| pc_doc.get_field(metadata, "namespace"))
            .is_none()
    );
    assert_eq!(
        str_at(&pc_doc, &["description"]).as_deref(),
        Some("high priority")
    );
    assert_eq!(
        str_at(&pc_doc, &["preemptionPolicy"]).as_deref(),
        Some("Never")
    );

    let mut pdb_out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("poddisruptionbudget".to_owned()),
            name: Some("foo".to_owned()),
            selector: Some("foo".to_owned()),
            min_available: Some("1".to_owned()),
            dry_run: DryRunMode::Client,
            output: Some("go-template={{.metadata.name}}:".to_owned()),
            ..CreateArgs::default()
        },
        &mut pdb_out,
    )
    .await
    .expect("create pdb dry-run");
    assert_eq!(text_of(&pdb_out), "foo:");

    let mut pdb_json = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            generator: Some("pdb".to_owned()),
            name: Some("foo".to_owned()),
            selector: Some("foo,app=web".to_owned()),
            min_available: Some("1".to_owned()),
            max_unavailable: Some("50%".to_owned()),
            dry_run: DryRunMode::Client,
            output: Some("json".to_owned()),
            ..CreateArgs::default()
        },
        &mut pdb_json,
    )
    .await
    .expect("create pdb json");
    let pdb_doc = parse_json(&pdb_json, ParseLimits::default()).expect("parse pdb json");
    assert_eq!(
        str_at(&pdb_doc, &["apiVersion"]).as_deref(),
        Some("policy/v1")
    );
    assert_eq!(
        str_at(&pdb_doc, &["kind"]).as_deref(),
        Some("PodDisruptionBudget")
    );
    assert_eq!(
        str_at(&pdb_doc, &["spec", "selector", "matchLabels", "foo"]).as_deref(),
        Some("")
    );
    assert_eq!(
        str_at(&pdb_doc, &["spec", "selector", "matchLabels", "app"]).as_deref(),
        Some("web")
    );
    assert_eq!(
        pdb_doc.as_i64(node_at(&pdb_doc, pdb_doc.root(), &["spec", "minAvailable"])),
        Some(1)
    );
    assert_eq!(
        str_at(&pdb_doc, &["spec", "maxUnavailable"]).as_deref(),
        Some("50%")
    );
}

#[tokio::test]
async fn delete_rejects_all_with_selector() {
    let env = setup_env().await;
    let error = run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["pods".to_owned()],
            all: true,
            selector: Some("name=valid-pod".to_owned()),
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("--all with --selector must fail");
    assert_eq!(error.kind(), CmdErrorKind::Usage);
    assert_eq!(
        error.detail(),
        "cannot set --all and other filters at the same time"
    );
}

/// `delete` with these positional arguments, split as the command line parser splits them.
fn delete_positionals(positionals: &[&str]) -> DeleteArgs {
    let all_pairs = positionals.iter().all(|arg| arg.contains('/'));
    let types = if all_pairs { positionals.len() } else { 1 };
    let (resources, names) = positionals.split_at(types);
    DeleteArgs {
        resources: resources.iter().map(|&arg| arg.to_owned()).collect(),
        names: names.iter().map(|&arg| arg.to_owned()).collect(),
        wait: false,
        ..DeleteArgs::default()
    }
}

/// Runs `delete` with pods `a` and `b` and service `a` present, and returns the DELETE paths sent.
async fn delete_and_log(env: &TestEnv, args: &DeleteArgs) -> (Result<(), CmdError>, Vec<String>) {
    for (resource, kind, name) in [
        ("pods", "Pod", "a"),
        ("pods", "Pod", "b"),
        ("services", "Service", "a"),
    ] {
        let json = format!(
            r#"{{"apiVersion":"v1","kind":"{kind}","metadata":{{"name":"{name}","namespace":"default"}}}}"#
        );
        env.server
            .seed_object("", "v1", resource, Some("default"), name, &json);
    }
    env.server.clear_log();
    let result = run_delete(&env.ctx, args, &mut Vec::new()).await;
    let deleted = env
        .server
        .request_log()
        .into_iter()
        .filter(|(method, _)| method == "DELETE")
        .map(|(_, target)| target.split('?').next().unwrap_or_default().to_owned())
        .collect();
    (result, deleted)
}

const TOO_MANY_SLASHES: &str = "arguments in resource/name form may not have more than one slash";
const NOT_ONE_PAIR: &str = "arguments in resource/name form must have a single resource and name";
const MIXED_FORMS: &str = "there is no need to specify a resource type as a separate argument when passing arguments in resource/name form (e.g. 'kubectl get resource/<resource_name>' instead of 'kubectl get resource resource/<resource_name>'";
const NAME_WITH_SELECTOR: &str = "name cannot be provided when a selector is specified";
const PAIR_WITH_SELECTOR: &str =
    "selectors and the all flag cannot be used when passing resource/name arguments";
const NAME_ACROSS_NAMESPACES: &str = "a resource cannot be retrieved by name across all namespaces";

/// Expected errors are what upstream kubectl v1.37.3 prints for the same command.
#[tokio::test]
async fn delete_rejects_malformed_arguments_before_any_request() {
    let env = setup_env().await;
    let cases: &[(&[&str], &str)] = &[
        (&["pod/a,pod/b"], TOO_MANY_SLASHES),
        (&["pod/a/b"], TOO_MANY_SLASHES),
        (&["pod/a", "pod/a/b"], TOO_MANY_SLASHES),
        (&["pod,svc", "a/b"], TOO_MANY_SLASHES),
        (&["pod", "a", "pod/b"], MIXED_FORMS),
        (&["pod/a", "b"], MIXED_FORMS),
        (&["pod/"], NOT_ONE_PAIR),
        (&["/a"], NOT_ONE_PAIR),
        (&["pod,svc/a"], NOT_ONE_PAIR),
        (&["pod,", "a"], NOT_ONE_PAIR),
        (
            &[" pod ", "a"],
            "the server doesn't have a resource type \" pod \"",
        ),
        (
            &["pod, svc", "a"],
            "the server doesn't have a resource type \" svc\"",
        ),
        (&["", "a"], "the server doesn't have a resource type \"\""),
        (&["all", "a"], "you must specify only one resource"),
        // An empty name would otherwise address, and delete, the whole collection.
        (&["pod", ""], "resource name may not be empty"),
        (&["pod", "a", ""], "resource name may not be empty"),
        (
            &["pod", ".."],
            "invalid resource name \"..\": [may not be '..']",
        ),
        (
            &["pod", "a%b"],
            "invalid resource name \"a%b\": [may not contain '%']",
        ),
    ];
    for (positionals, message) in cases {
        let (result, deleted) = delete_and_log(&env, &delete_positionals(positionals)).await;
        assert_eq!(deleted, Vec::<String>::new(), "{positionals:?}");
        let error = result.expect_err("malformed arguments must fail");
        assert_eq!(error.to_string(), *message, "{positionals:?}");
        assert_eq!(error.exit_code(), 1, "{positionals:?}");
    }
    // Unknown types, including categories used as a type or spelled in another case.
    for positionals in [&["all/a"][..], &["ALL", "a"], &["pod/a", "bogus/b"]] {
        let (result, deleted) = delete_and_log(&env, &delete_positionals(positionals)).await;
        assert_eq!(deleted, Vec::<String>::new(), "{positionals:?}");
        let error = result.expect_err("unknown type must fail").to_string();
        assert!(
            error.contains("the server doesn't have a resource type"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn delete_sends_one_request_per_named_object() {
    let env = setup_env().await;
    let cases: &[(&[&str], &[&str])] = &[
        (&["pod/a"], &["pods/a"]),
        (&["pod", "a", "b"], &["pods/a", "pods/b"]),
        (&["pod/a", "svc/a"], &["pods/a", "services/a"]),
        (&["pod,pod", "a"], &["pods/a"]),
        (&["pod,svc", "a"], &["pods/a", "services/a"]),
    ];
    for (positionals, objects) in cases {
        let (result, deleted) = delete_and_log(&env, &delete_positionals(positionals)).await;
        result.expect("delete");
        let expected: Vec<String> = objects
            .iter()
            .map(|object| format!("/api/v1/namespaces/default/{object}"))
            .collect();
        assert_eq!(deleted, expected, "{positionals:?}");
    }
}

#[tokio::test]
async fn delete_rejects_arguments_that_conflict_with_flags() {
    let env = setup_env().await;
    let tmp = TempDir::new("delete-args");
    let manifest = tmp.path().join("pod.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n",
    )
    .unwrap();
    type SetFlag<'a> = &'a dyn Fn(&mut DeleteArgs);
    let all: SetFlag<'_> = &|args| args.all = true;
    let selector: SetFlag<'_> = &|args| args.selector = Some("app=web".to_owned());
    let blank_selector: SetFlag<'_> = &|args| args.selector = Some(" ".to_owned());
    let all_namespaces: SetFlag<'_> = &|args| args.all_namespaces = true;
    let filename: SetFlag<'_> = &|args| args.filename = Some(manifest.clone());
    let cases: &[(&[&str], SetFlag<'_>, &str)] = &[
        (&["pod", "a"], all, NAME_WITH_SELECTOR),
        (&["pod", "a"], selector, NAME_WITH_SELECTOR),
        (&["pod/a"], all, PAIR_WITH_SELECTOR),
        (&["pod/a"], selector, PAIR_WITH_SELECTOR),
        (
            &["pod"],
            blank_selector,
            "usage error: resource(s) were provided, but no name, --all, or -l selector was specified",
        ),
        (&["pod", "a"], all_namespaces, NAME_ACROSS_NAMESPACES),
        (&["pod/a"], all_namespaces, NAME_ACROSS_NAMESPACES),
        (
            &["pod", "a"],
            filename,
            "when paths, URLs, or stdin is provided as input, you may not specify resource arguments as well",
        ),
        (
            &["pod/a"],
            filename,
            "resource/name arguments cannot be provided when a path is specified",
        ),
    ];
    for (positionals, set_flag, message) in cases {
        let mut args = delete_positionals(positionals);
        set_flag(&mut args);
        let (result, deleted) = delete_and_log(&env, &args).await;
        assert_eq!(deleted, Vec::<String>::new(), "{positionals:?}: {message}");
        let error = result.expect_err("conflicting arguments must fail");
        assert_eq!(error.to_string(), *message, "{positionals:?}");
    }

    // Repeated types are listed, and their objects deleted, once.
    let mut args = delete_positionals(&["pod,po"]);
    args.all = true;
    let (result, deleted) = delete_and_log(&env, &args).await;
    result.expect("delete --all");
    assert_eq!(
        deleted,
        [
            "/api/v1/namespaces/default/pods/a",
            "/api/v1/namespaces/default/pods/b"
        ]
    );
}

/// Runs `get` on the given positional arguments with pods `a`, `b` and service `a` present.
async fn get_and_log(env: &TestEnv, args: &GetArgs) -> (Result<(), CmdError>, String, Vec<String>) {
    for (resource, kind, name) in [
        ("pods", "Pod", "a"),
        ("pods", "Pod", "b"),
        ("services", "Service", "a"),
    ] {
        let json = format!(
            r#"{{"apiVersion":"v1","kind":"{kind}","metadata":{{"name":"{name}","namespace":"default"}}}}"#
        );
        env.server
            .seed_object("", "v1", resource, Some("default"), name, &json);
    }
    env.server.clear_log();
    let mut out = Vec::new();
    let result = run_get(&env.ctx, args, &mut out).await;
    let requested = env
        .server
        .request_log()
        .into_iter()
        .map(|(_, target)| target.split('?').next().unwrap_or_default().to_owned())
        .filter(|path| !matches!(path.as_str(), "/api" | "/apis" | "/api/v1"))
        .filter(|path| !path.starts_with("/apis/"))
        .collect();
    (result, text_of(&out), requested)
}

fn get_positionals(args: &[&str]) -> GetArgs {
    let (first, rest) = args.split_first().expect("a type");
    GetArgs {
        resources: vec![(*first).to_owned()],
        names: rest.iter().map(|arg| (*arg).to_owned()).collect(),
        ..GetArgs::default()
    }
}

/// Expected errors are what upstream kubectl v1.37.3 prints for the same arguments.
#[tokio::test]
async fn get_refuses_arguments_upstream_refuses_before_any_request() {
    let env = setup_env().await;
    let mixed = "there is no need to specify a resource type as a separate argument when passing arguments in resource/name form (e.g. 'kubectl get resource/<resource_name>' instead of 'kubectl get resource resource/<resource_name>'";
    let selecting = |args: &[&str]| GetArgs {
        selector: Some("app=a".to_owned()),
        ..get_positionals(args)
    };
    let in_namespace = |args: &[&str], namespace: &str| GetArgs {
        namespace: Some(namespace.to_owned()),
        ..get_positionals(args)
    };
    for (args, message) in [
        (get_positionals(&["pod", "a/b"]), mixed),
        (get_positionals(&["pod", "a", "svc/a"]), mixed),
        (get_positionals(&["pod/a/b"]), TOO_MANY_SLASHES),
        (get_positionals(&["pod/a,pod/b"]), TOO_MANY_SLASHES),
        (get_positionals(&["pod/"]), NOT_ONE_PAIR),
        (get_positionals(&["/a"]), NOT_ONE_PAIR),
        (
            get_positionals(&["pod", ""]),
            "resource name may not be empty",
        ),
        (
            get_positionals(&["pod", ".."]),
            "invalid resource name \"..\": [may not be '..']",
        ),
        (
            get_positionals(&["pod/a%b"]),
            "invalid resource name \"a%b\": [may not contain '%']",
        ),
        (
            in_namespace(&["pods"], ".."),
            "invalid namespace \"..\": [may not be '..']",
        ),
        (
            in_namespace(&["pod", "a"], "a/b"),
            "invalid namespace \"a/b\": [may not contain '/']",
        ),
        (
            selecting(&["pod", "a"]),
            "name cannot be provided when a selector is specified",
        ),
        (
            selecting(&["pod/a"]),
            "selectors and the all flag cannot be used when passing resource/name arguments",
        ),
    ] {
        let (result, out, requested) = get_and_log(&env, &args).await;
        assert_eq!(requested, Vec::<String>::new(), "{args:?}");
        assert_eq!(out, "", "{args:?}");
        let error = result.expect_err("upstream refuses this");
        assert_eq!(error.to_string(), message, "{args:?}");
        assert_eq!(error.exit_code(), 1);
    }
}

/// Upstream v1.37.3 prints everything it could get, then every error, and exits 1.
#[tokio::test]
async fn get_prints_what_it_got_before_reporting_errors() {
    let env = setup_env().await;
    let missing = "Error from server (NotFound): pods \"missing\" not found";

    let (result, out, requested) =
        get_and_log(&env, &get_positionals(&["pod", "missing", "a", ".."])).await;
    let error = result.expect_err("two of three failed");
    assert_eq!(
        error.to_string(),
        format!("{missing}\ninvalid resource name \"..\": [may not be '..']")
    );
    assert_eq!(error.exit_code(), 1);
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(out.contains("\na "), "{out}");
    assert_eq!(
        requested,
        [
            "/api/v1/namespaces/default/pods/missing",
            "/api/v1/namespaces/default/pods/a"
        ]
    );

    // Several objects were asked for, so JSON output stays a list.
    let mut json = get_positionals(&["pod", "missing", "a"]);
    json.output.format = OutputFormat::Json;
    let (result, out, _) = get_and_log(&env, &json).await;
    assert_eq!(result.expect_err("missing").to_string(), missing);
    let doc = parse_json(out.as_bytes(), ParseLimits::default()).expect("JSON");
    let items = doc.get_field(doc.root(), "items").expect("a list");
    assert_eq!(doc.array(items).map(<[_]>::len), Some(1));

    // One object was asked for: nothing but the error.
    let mut json = get_positionals(&["pod", "missing"]);
    json.output.format = OutputFormat::Json;
    let (result, out, _) = get_and_log(&env, &json).await;
    assert_eq!(result.expect_err("missing").to_string(), missing);
    assert_eq!(out, "");

    // One file counts as one object for JSON output, and as its contents for a table.
    let tmp = TempDir::new("get-partial");
    let path = tmp.path().join("pods.yaml");
    let pod = |name: &str| format!("apiVersion: v1\nkind: Pod\nmetadata: {{name: {name}}}\n");
    fs::write(&path, [pod("missing"), pod("a")].join("---\n")).unwrap();
    let mut file = GetArgs {
        filename: Some(path),
        ..GetArgs::default()
    };
    let (result, out, _) = get_and_log(&env, &file).await;
    assert_eq!(result.expect_err("missing").to_string(), missing);
    assert!(out.contains("\na "), "{out}");
    for format in [OutputFormat::Json, OutputFormat::Name] {
        file.output.format = format;
        let (result, out, _) = get_and_log(&env, &file).await;
        assert_eq!(result.expect_err("missing").to_string(), missing);
        assert_eq!(out, "");
    }

    // A directory counts by its files: one is one item, two are several.
    file.filename = Some(tmp.path().to_path_buf());
    let (result, out, _) = get_and_log(&env, &file).await;
    assert_eq!(result.expect_err("missing").to_string(), missing);
    assert_eq!(out, "");
    fs::write(tmp.path().join("b.yaml"), pod("b")).unwrap();
    let (result, out, _) = get_and_log(&env, &file).await;
    assert_eq!(result.expect_err("missing").to_string(), missing);
    assert_eq!(out, "pod/b\npod/a\n");

    // Adjacent objects of one kind share a table without a kind prefix.
    let (result, out, _) = get_and_log(&env, &get_positionals(&["pod/a", "pod/b"])).await;
    result.expect("both exist");
    assert_eq!(out.lines().count(), 3, "{out}");
    assert!(!out.contains("pod/"), "{out}");

    // A kind that cannot be listed does not hide the others.
    env.server.set_raw_list_response("pods", "not json");
    let (result, out, _) = get_and_log(&env, &get_positionals(&["pods,services"])).await;
    result.expect_err("pods cannot be listed");
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(out.contains("\na "), "{out}");
}

/// The path check is in the client, so it covers commands that do not check for themselves.
#[tokio::test]
async fn other_commands_do_not_request_unusable_names() {
    let env = setup_env().await;
    let error = run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "a%b".to_owned(),
            patch: Some("{}".to_owned()),
            ..PatchArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("patch");
    assert_eq!(
        error.to_string(),
        "invalid resource name \"a%b\": [may not contain '%']"
    );
    assert!(
        !env.server
            .request_log()
            .iter()
            .any(|(_, target)| target.contains("/namespaces/"))
    );
}

/// Expected errors are what upstream kubectl v1.37.3 prints for the same objects and flags.
#[tokio::test]
async fn delete_refuses_objects_outside_the_requested_namespace() {
    let env = setup_env().await;
    let tmp = TempDir::new("delete-mismatch");
    let manifest = |objects: &[(&str, &str, &str)], namespace: Option<&str>, all: bool| {
        let docs: Vec<String> = objects
            .iter()
            .map(|(kind, own, name)| {
                format!(
                    "apiVersion: v1\nkind: {kind}\nmetadata: {{name: {name}, namespace: \"{own}\", labels: {{app: {name}}}}}\n"
                )
            })
            .collect();
        let count = fs::read_dir(tmp.path()).unwrap().count();
        let path = tmp.path().join(format!("{count}.yaml"));
        fs::write(&path, docs.join("---\n")).unwrap();
        DeleteArgs {
            filename: Some(path),
            namespace: namespace.map(str::to_owned),
            all_namespaces: all,
            wait: false,
            ..DeleteArgs::default()
        }
    };
    let seed = |namespace: &str, name: &str| {
        let pod = format!(
            r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"{name}","namespace":"{namespace}"}}}}"#
        );
        env.server
            .seed_object("", "v1", "pods", Some(namespace), name, &pod);
    };
    let mismatch = |own: &str, required: &str| {
        format!(
            "the namespace from the provided object \"{own}\" does not match the namespace \"{required}\". You must pass '--namespace={own}' to perform this operation."
        )
    };
    let empty = "an empty namespace may not be set when a resource name is provided".to_owned();
    // The object that must survive: same name, in the namespace given with `-n`.
    seed("other", "a");
    seed("default", "a");
    let pod = ("Pod", "ok", "a");
    let bare = ("Pod", "", "a");
    for (args, message) in [
        (
            manifest(&[pod], Some("other"), false),
            mismatch("ok", "other"),
        ),
        (
            manifest(&[("Pod", "a/b", "a")], Some("other"), false),
            mismatch("a/b", "other"),
        ),
        // Every object is checked first, so the matching one is not deleted either.
        (
            manifest(&[("Pod", "other", "a"), pod], Some("other"), false),
            mismatch("ok", "other"),
        ),
        (manifest(&[pod], Some("ok"), true), mismatch("ok", "")),
        (manifest(&[bare], None, true), empty.clone()),
        (manifest(&[bare], Some("other"), true), empty),
        (
            DeleteArgs {
                all: true,
                all_namespaces: true,
                namespace: Some("default".to_owned()),
                ..delete_positionals(&["pod"])
            },
            mismatch("default", ""),
        ),
    ] {
        let (result, deleted) = delete_and_log(&env, &args).await;
        assert_eq!(deleted, Vec::<String>::new(), "{args:?}");
        let error = result.expect_err("namespace mismatch must fail");
        assert_eq!(error.to_string(), message, "{args:?}");
        assert_eq!(error.exit_code(), 1);
    }

    // YAML reads an unquoted number as a number; it must not fall back to another namespace.
    let number = tmp.path().join("number.yaml");
    fs::write(
        &number,
        "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: 12}\n",
    )
    .unwrap();
    for namespace in [None, Some("other".to_owned())] {
        let args = DeleteArgs {
            filename: Some(number.clone()),
            namespace,
            wait: false,
            ..DeleteArgs::default()
        };
        let (result, deleted) = delete_and_log(&env, &args).await;
        assert_eq!(deleted, Vec::<String>::new(), "{args:?}");
        let error = result.expect_err("numeric namespace must fail");
        assert!(error.to_string().contains("is not a string"), "{error}");
    }

    for (args, path) in [
        (
            manifest(&[pod], Some("ok"), false),
            "/api/v1/namespaces/ok/pods/a",
        ),
        (
            manifest(&[pod], None, false),
            "/api/v1/namespaces/ok/pods/a",
        ),
        (manifest(&[pod], None, true), "/api/v1/namespaces/ok/pods/a"),
        (
            manifest(&[bare], Some("other"), false),
            "/api/v1/namespaces/other/pods/a",
        ),
        // An object the selector leaves out is not checked.
        (
            DeleteArgs {
                selector: Some("app=a".to_owned()),
                ..manifest(&[pod, ("Pod", "third", "b")], Some("ok"), false)
            },
            "/api/v1/namespaces/ok/pods/a",
        ),
        (
            manifest(&[("Node", "ok", "web")], Some("other"), true),
            "/api/v1/nodes/web",
        ),
    ] {
        seed("ok", "a");
        let node = r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"web"}}"#;
        env.server.seed_object("", "v1", "nodes", None, "web", node);
        let (result, deleted) = delete_and_log(&env, &args).await;
        result.expect("delete");
        assert_eq!(deleted, [path], "{args:?}");
    }
}

/// Expected errors are what upstream kubectl v1.37.3 prints for the same namespace or name.
#[tokio::test]
async fn delete_rejects_unusable_path_segments_before_any_request() {
    let env = setup_env().await;
    let tmp = TempDir::new("delete-segments");
    let manifest = |file: &str, objects: &[(&str, &str, &str)]| {
        let path = tmp.path().join(file);
        let docs: Vec<String> = objects
            .iter()
            .map(|(kind, namespace, name)| {
                format!(
                    "apiVersion: v1\nkind: {kind}\nmetadata: {{name: \"{name}\", namespace: \"{namespace}\"}}\n"
                )
            })
            .collect();
        fs::write(&path, docs.join("---\n")).unwrap();
        DeleteArgs {
            filename: Some(path),
            wait: false,
            ..DeleteArgs::default()
        }
    };
    let in_namespace = |mut args: DeleteArgs, namespace: &str| {
        args.namespace = Some(namespace.to_owned());
        args
    };
    let all = |types: &str| DeleteArgs {
        all: true,
        ..delete_positionals(&[types])
    };
    let slash = "invalid namespace \"a/b\": [may not contain '/']";
    let mut cases = vec![
        (
            in_namespace(delete_positionals(&["pod", "a"]), "a/b"),
            slash,
        ),
        (in_namespace(delete_positionals(&["pod/a"]), "a/b"), slash),
        // Every target is checked first, so the valid node is not deleted either.
        (
            in_namespace(delete_positionals(&["node/web", "svc/a"]), "a/b"),
            slash,
        ),
        (in_namespace(all("pod"), "a/b"), slash),
        (in_namespace(all("node,pod"), "a/b"), slash),
        (
            in_namespace(
                DeleteArgs {
                    selector: Some("app=web".to_owned()),
                    ..delete_positionals(&["pod"])
                },
                "a/b",
            ),
            slash,
        ),
        (
            in_namespace(manifest("flag.yaml", &[("Pod", "", "a")]), "a/b"),
            slash,
        ),
        (
            manifest(
                "mixed.yaml",
                &[("Pod", "default", "a"), ("Pod", "a/b", "b")],
            ),
            slash,
        ),
    ];
    for (namespace, message) in [
        (".", "invalid namespace \".\": [may not be '.']"),
        ("..", "invalid namespace \"..\": [may not be '..']"),
        ("a%b", "invalid namespace \"a%b\": [may not contain '%']"),
        (
            "a/b%c",
            "invalid namespace \"a/b%c\": [may not contain '/' may not contain '%']",
        ),
    ] {
        cases.push((
            in_namespace(delete_positionals(&["pod", "a"]), namespace),
            message,
        ));
        let file = format!("bad-{}.yaml", cases.len());
        cases.push((manifest(&file, &[("Pod", namespace, "a")]), message));
    }
    cases.push((
        manifest(
            "dots.yaml",
            &[("Pod", "default", "a"), ("Pod", "default", "..")],
        ),
        "invalid resource name \"..\": [may not be '..']",
    ));
    cases.push((
        manifest("slash.yaml", &[("Pod", "default", "a/b")]),
        "invalid resource name \"a/b\": [may not contain '/']",
    ));
    for (args, message) in &cases {
        let (result, deleted) = delete_and_log(&env, args).await;
        assert_eq!(deleted, Vec::<String>::new(), "{args:?}");
        let listed = env
            .server
            .request_log()
            .into_iter()
            .find(|(_, target)| target.contains("/namespaces/"));
        assert_eq!(listed, None, "{args:?}");
        let error = result.expect_err("unusable path segment must fail");
        assert_eq!(error.to_string(), *message, "{args:?}");
        assert_eq!(error.exit_code(), 1);
    }

    // A namespace taken from the kubeconfig context is checked too.
    let kubeconfig = tmp.path().join("kubeconfig");
    let text = fs::read_to_string(env._tmp.path().join("kubeconfig")).unwrap();
    fs::write(
        &kubeconfig,
        text.replace("namespace: default", "namespace: a/b"),
    )
    .unwrap();
    let flags = GlobalFlags {
        kubeconfig: Some(kubeconfig),
        cache_dir: Some(tmp.path().join("cache")),
        ..GlobalFlags::default()
    };
    let ctx = CommandContext::connect(&flags).await.expect("connect");
    let error = run_delete(&ctx, &delete_positionals(&["pod", "a"]), &mut Vec::new())
        .await
        .expect_err("bad default namespace");
    assert_eq!(error.to_string(), slash);

    // The namespace is not part of a cluster-scoped object's path, so it does not matter there.
    for args in [
        in_namespace(delete_positionals(&["node", "web"]), "a/b"),
        in_namespace(all("node"), "a/b"),
        manifest("node.yaml", &[("Node", "a/b", "web")]),
    ] {
        let node = r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"web"}}"#;
        env.server.seed_object("", "v1", "nodes", None, "web", node);
        let (result, deleted) = delete_and_log(&env, &args).await;
        result.expect("cluster-scoped delete");
        assert_eq!(deleted, ["/api/v1/nodes/web"], "{args:?}");
    }
}

#[tokio::test]
async fn get_crd_output_name_uses_lowercase_kind_with_group() {
    let env = setup_env().await;
    env.server.enable_mygroup_discovery();
    env.server.seed_object(
        "mygroup.example.com",
        "v1",
        "resources",
        Some("default"),
        "myobj",
        r#"{"apiVersion":"mygroup.example.com/v1","kind":"Kind","metadata":{"name":"myobj","namespace":"default"}}"#,
    );

    for resource_token in ["resource", "resources"] {
        let mut out = Vec::new();
        run_get(
            &env.ctx,
            &GetArgs {
                resources: vec![resource_token.to_owned()],
                names: vec!["myobj".to_owned()],
                output: OutputOptions {
                    format: OutputFormat::Name,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect("get CRD -o name");
        assert_eq!(text_of(&out), "kind.mygroup.example.com/myobj\n");
    }

    // Core and built-in grouped resources keep their existing lowercase kind prefixes.
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-core",
        &pod_json("pod-core", "web", "Running", "", 0, true),
    );
    let mut pod_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pod".to_owned()],
            names: vec!["pod-core".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut pod_out,
    )
    .await
    .expect("get core resource -o name");
    assert_eq!(text_of(&pod_out), "pod/pod-core\n");
}

#[tokio::test]
async fn delete_all_continues_past_forbidden_and_deletes_remaining() {
    let env = setup_env().await;
    for name in ["default", "kube-system", "my-namespace"] {
        env.server.seed_object(
            "",
            "v1",
            "namespaces",
            None,
            name,
            &format!(r#"{{"apiVersion":"v1","kind":"Namespace","metadata":{{"name":"{name}"}}}}"#),
        );
    }
    env.server.fail_next_delete(
        "",
        "v1",
        "namespaces",
        None,
        "default",
        403,
        "Forbidden",
        "namespaces \"default\" is forbidden: protected",
    );
    env.server.fail_next_delete(
        "",
        "v1",
        "namespaces",
        None,
        "kube-system",
        403,
        "Forbidden",
        "namespaces \"kube-system\" is forbidden: protected",
    );

    let mut out = Vec::new();
    let error = run_delete(
        &env.ctx,
        &DeleteArgs {
            resources: vec!["namespace".to_owned()],
            all: true,
            namespace: Some("my-namespace".to_owned()),
            ..DeleteArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("forbidden deletions must return an error at the end");
    assert_eq!(error.kind(), CmdErrorKind::Api);
    assert!(
        error.detail().contains("default"),
        "missing default forbidden error: {}",
        error.detail()
    );
    assert!(
        error.detail().contains("kube-system"),
        "missing kube-system forbidden error: {}",
        error.detail()
    );
    assert_eq!(text_of(&out), "namespace \"my-namespace\" deleted\n");
    assert!(
        env.server
            .stored_json("namespaces", "my-namespace")
            .is_none()
    );
    assert!(env.server.stored_json("namespaces", "default").is_some());
    assert!(
        env.server
            .stored_json("namespaces", "kube-system")
            .is_some()
    );
}

#[tokio::test]
async fn annotate_and_label_support_manifest_and_local_mutations() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "test-pod",
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"test-pod","namespace":"default"}}"#,
    );
    let tmp = TempDir::new("meta-local");
    let manifest = tmp.path().join("pod.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: test-pod\n  namespace: default\n",
    )
    .unwrap();

    let mut annotate_out = Vec::new();
    run_annotate(
        &env.ctx,
        &MetaArgs {
            filename: Some(manifest.clone()),
            updates: vec!["annotatekey=annotatevalue".to_owned()],
            ..MetaArgs::default()
        },
        &mut annotate_out,
    )
    .await
    .expect("annotate -f");
    assert_eq!(text_of(&annotate_out), "pod/test-pod annotated\n");
    let live = stored_doc(&env.server, "pods", "test-pod");
    assert_eq!(
        str_at(&live, &["metadata", "annotations", "annotatekey"]).as_deref(),
        Some("annotatevalue")
    );

    env.server.clear_log();
    let mut local_out = Vec::new();
    run_annotate(
        &env.ctx,
        &MetaArgs {
            filename: Some(manifest.clone()),
            updates: vec!["annotatekey=localvalue".to_owned()],
            local: true,
            output: Some("yaml".to_owned()),
            ..MetaArgs::default()
        },
        &mut local_out,
    )
    .await
    .expect("annotate --local -f -o yaml");
    assert!(text_of(&local_out).contains("localvalue"));
    let log = env.server.request_log();
    assert!(
        log.is_empty(),
        "--local must not contact the API server: {log:?}"
    );
    let live = stored_doc(&env.server, "pods", "test-pod");
    assert_eq!(
        str_at(&live, &["metadata", "annotations", "annotatekey"]).as_deref(),
        Some("annotatevalue")
    );

    let mut label_local_out = Vec::new();
    run_label(
        &env.ctx,
        &MetaArgs {
            filename: Some(manifest.clone()),
            updates: vec!["name=localonlyvalue".to_owned()],
            local: true,
            overwrite: true,
            output: Some("yaml".to_owned()),
            ..MetaArgs::default()
        },
        &mut label_local_out,
    )
    .await
    .expect("label --local -f -o yaml");
    assert!(text_of(&label_local_out).contains("localonlyvalue"));

    let mut label_out = Vec::new();
    run_label(
        &env.ctx,
        &MetaArgs {
            filename: Some(manifest.clone()),
            updates: vec!["tier=frontend".to_owned()],
            ..MetaArgs::default()
        },
        &mut label_out,
    )
    .await
    .expect("label -f");
    assert_eq!(text_of(&label_out), "pod/test-pod labeled\n");
    let live = stored_doc(&env.server, "pods", "test-pod");
    assert_eq!(
        str_at(&live, &["metadata", "labels", "tier"]).as_deref(),
        Some("frontend")
    );

    let missing_file = run_annotate(
        &env.ctx,
        &MetaArgs {
            updates: vec!["key=value".to_owned()],
            local: true,
            ..MetaArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("--local without -f must fail");
    assert_eq!(missing_file.kind(), CmdErrorKind::Usage);
}

#[tokio::test]
async fn delete_interactive_prompts_and_respects_answer() {
    let env = setup_env().await;
    for (namespace, name) in [("ns-a", "cm-one"), ("ns-b", "cm-two")] {
        env.server.seed_object(
            "",
            "v1",
            "configmaps",
            Some(namespace),
            name,
            &format!(
                r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"{name}","namespace":"{namespace}","labels":{{"deletetest":"true"}}}}}}"#
            ),
        );
    }
    let args = DeleteArgs {
        resources: vec!["configmap".to_owned()],
        selector: Some("deletetest=true".to_owned()),
        all_namespaces: true,
        interactive: true,
        ..DeleteArgs::default()
    };

    for answer in ["n\n", "yes\n", ""] {
        env.server.clear_log();
        let mut out = Vec::new();
        let mut input = std::io::Cursor::new(answer.as_bytes().to_vec());
        run_delete_with_reader(&env.ctx, &args, &mut out, &mut input)
            .await
            .expect("decline interactive delete");
        let text = text_of(&out);
        assert!(text.starts_with("You are about to delete the following 2 resource(s):\n"));
        assert!(text.contains("configmap/cm-one\n"));
        assert!(text.contains("configmap/cm-two\n"));
        assert!(
            text.ends_with("Do you want to continue? (y/N): deletion is cancelled\n"),
            "unexpected prompt output for {answer:?}: {text}"
        );
        let log = env.server.request_log();
        assert!(
            log.iter().all(|(method, _target)| method != "DELETE"),
            "declined delete must not send DELETE requests: {log:?}"
        );
        assert!(env.server.stored_json("configmaps", "cm-one").is_some());
        assert!(env.server.stored_json("configmaps", "cm-two").is_some());
    }

    let mut out = Vec::new();
    let mut input = std::io::Cursor::new(b"Y\n".to_vec());
    run_delete_with_reader(&env.ctx, &args, &mut out, &mut input)
        .await
        .expect("confirm interactive delete");
    let text = text_of(&out);
    assert!(text.starts_with("You are about to delete the following 2 resource(s):\n"));
    assert!(text.contains("Do you want to continue? (y/N): "));
    assert!(text.contains("configmap \"cm-one\" deleted\n"));
    assert!(text.contains("configmap \"cm-two\" deleted\n"));
    assert!(env.server.stored_json("configmaps", "cm-one").is_none());
    assert!(env.server.stored_json("configmaps", "cm-two").is_none());
}

/// Expected results are what upstream kubectl v1.37.3 does with the same manifest and selector.
#[tokio::test]
async fn delete_filename_with_selector_deletes_only_matching_objects() {
    let env = setup_env().await;
    let tmp = TempDir::new("delete-selector");
    let pod = |name: &str, labels: &str| {
        format!(
            "apiVersion: v1\nkind: Pod\nmetadata: {{name: {name}, namespace: default, labels: {labels}}}\n"
        )
    };
    let pods = [
        pod("a", "{app: web, tier: front}"),
        pod("b", "{app: db}"),
        pod("c", "{}"),
    ]
    .join("---\n");
    let write = |name: &str, text: &str| {
        let path = tmp.path().join(name);
        fs::write(&path, text).unwrap();
        path
    };
    let stream = write("pods.yaml", &pods);
    write("kustomization.yaml", "resources: [pods.yaml]\n");
    let list = write(
        "list.yaml",
        "{apiVersion: v1, kind: List, items: [{apiVersion: v1, kind: Pod, metadata: {name: a, labels: {app: web}}}, {apiVersion: v1, kind: Pod, metadata: {name: b, labels: {app: db}}}]}",
    );
    let number = write("number.yaml", &pod("a", "{app: 1}"));
    let null = write("null.yaml", &pod("a", "{app: null}"));
    let from_file = |path: &Path, selector: &str| DeleteArgs {
        filename: Some(path.to_owned()),
        selector: Some(selector.to_owned()),
        wait: false,
        ..DeleteArgs::default()
    };
    let from_kustomize = |selector: &str| DeleteArgs {
        filename: None,
        kustomize: Some(tmp.path().to_owned()),
        ..from_file(&stream, selector)
    };
    // `None` means the command must fail; nothing may be deleted then.
    let cases: Vec<(DeleteArgs, Option<&[&str]>)> = vec![
        (from_file(&stream, "app=web"), Some(&["a"])),
        (from_file(&stream, " app==web,tier=front "), Some(&["a"])),
        (from_file(&stream, "app!=web"), Some(&["b", "c"])),
        (from_file(&stream, "app in (web, db)"), Some(&["a", "b"])),
        (from_file(&stream, "app notin (web)"), Some(&["b", "c"])),
        (from_file(&stream, "app"), Some(&["a", "b"])),
        (from_file(&stream, "!app"), Some(&["c"])),
        (from_file(&stream, "app=none"), Some(&[])),
        (from_file(&stream, " "), Some(&["a", "b", "c"])),
        (from_file(&list, "app=web"), Some(&["a"])),
        (from_kustomize("app=web"), Some(&["a"])),
        (from_file(&null, "!app"), Some(&[])),
        (from_file(&number, "app!=web"), None),
        (from_file(&stream, "=web"), None),
        (from_file(&stream, "app!=-web"), None),
        (from_file(&stream, "!-app"), None),
        (from_file(&stream, "a/b/c!=web"), None),
    ];
    for (args, expected) in cases {
        let selector = args.selector.clone().unwrap();
        for name in ["a", "b", "c"] {
            let json = pod_json(name, "web", "Running", "", 0, true);
            env.server
                .seed_object("", "v1", "pods", Some("default"), name, &json);
        }
        env.server.clear_log();
        let mut out = Vec::new();
        let result = run_delete(&env.ctx, &args, &mut out).await;
        let deleted: Vec<String> = env
            .server
            .request_log()
            .into_iter()
            .filter(|(method, _)| method == "DELETE")
            .map(|(_, target)| {
                let path = target.split('?').next().unwrap_or_default();
                path.replace("/api/v1/namespaces/default/pods/", "")
            })
            .collect();
        assert_eq!(deleted, expected.unwrap_or_default(), "{selector}");
        assert_eq!(result.is_ok(), expected.is_some(), "{selector}: {result:?}");
        if expected.is_some_and(<[&str]>::is_empty) {
            assert_eq!(text_of(&out), "No resources found\n", "{selector}");
        }
    }
}

#[tokio::test]
async fn apply_server_side_upgrades_and_updates_csa_last_applied_annotation() {
    let env = setup_env().await;
    let tmp = TempDir::new("ssa-upgrade");
    let manifest = tmp.path().join("cm.yaml");
    let write_manifest = |value: &str| {
        fs::write(
            &manifest,
            format!(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-ssa-upgrade\n  namespace: default\ndata:\n  A: {value}\n"
            ),
        )
        .expect("write manifest");
    };

    write_manifest("old");
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("client-side apply");
    let applied_annotation = |server: &MockServer| {
        let live = stored_doc(server, "configmaps", "cm-ssa-upgrade");
        str_at(
            &live,
            &[
                "metadata",
                "annotations",
                "kubectl.kubernetes.io/last-applied-configuration",
            ],
        )
        .expect("last-applied annotation")
    };
    let old_annotation = applied_annotation(&env.server);
    let old_doc = parse_json(old_annotation.as_bytes(), ParseLimits::default()).unwrap();
    assert_eq!(str_at(&old_doc, &["data", "A"]).as_deref(), Some("old"));

    write_manifest("other");
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            server_side: true,
            field_manager: Some("not-kubectl".to_owned()),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("non-default field manager SSA");
    assert_eq!(
        applied_annotation(&env.server),
        old_annotation,
        "non-kubectl field manager must not rewrite last-applied annotation"
    );

    write_manifest("new");
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            server_side: true,
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("server-side apply upgrade");
    let new_doc = parse_json(
        applied_annotation(&env.server).as_bytes(),
        ParseLimits::default(),
    )
    .unwrap();
    assert_eq!(str_at(&new_doc, &["data", "A"]).as_deref(), Some("new"));

    let mut view_out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            subcommand: Some(ApplySubcommand::ViewLastApplied),
            resources: vec!["configmap/cm-ssa-upgrade".to_owned()],
            output: Some("json".to_owned()),
            ..ApplyArgs::default()
        },
        &mut view_out,
    )
    .await
    .expect("view-last-applied by resource/name");
    let viewed = text_of(&view_out);
    assert!(viewed.contains("\"name\": \"cm-ssa-upgrade\""), "{viewed}");
    assert!(viewed.contains("\"A\": \"new\""), "{viewed}");

    write_manifest("old");
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            server_side: true,
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("server-side apply downgrade prep");
    let downgraded = parse_json(
        applied_annotation(&env.server).as_bytes(),
        ParseLimits::default(),
    )
    .unwrap();
    assert_eq!(str_at(&downgraded, &["data", "A"]).as_deref(), Some("old"));
}

#[tokio::test]
async fn apply_force_restores_saved_object_when_recreate_fails() {
    let env = setup_env().await;
    let existing = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-force-rollback","namespace":"default","resourceVersion":"42","uid":"uid-old","creationTimestamp":"2024-01-01T00:00:00Z","generation":7,"managedFields":[{"manager":"kubectl-client-side-apply"}]},"data":{"A":"old"},"status":{"phase":"old"}}"#;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-force-rollback",
        existing,
    );
    let tmp = TempDir::new("apply-force-rollback");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-force-rollback\n  namespace: default\ndata:\n  A: invalid\n",
    )
    .expect("write manifest");
    env.server.fail_next_patch(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-force-rollback",
        409,
        "Conflict",
        "injected conflict",
    );
    env.server.fail_next_create(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-force-rollback",
        422,
        "Invalid",
        "Invalid value: spec.data",
    );
    env.server.clear_log();
    let error = run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            force: true,
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("recreate failure must surface");
    assert!(
        error.to_string().contains("Invalid value: spec.data"),
        "{error}"
    );
    let log = env.server.request_log();
    let methods: Vec<&str> = log
        .iter()
        .map(|(method, _target)| method.as_str())
        .collect();
    assert_eq!(
        methods.iter().filter(|method| **method == "POST").count(),
        2,
        "expected recreate POST followed by restore POST: {log:?}"
    );
    let restore_body = env
        .server
        .request_body_log()
        .into_iter()
        .filter(|(method, _target, _body)| method == "POST")
        .map(|(_method, _target, body)| body)
        .next_back()
        .expect("restore POST body");
    let restore_doc = parse_json(restore_body.as_bytes(), ParseLimits::default()).unwrap();
    let metadata = restore_doc
        .get_field(restore_doc.root(), "metadata")
        .expect("restore metadata");
    for field in [
        "resourceVersion",
        "uid",
        "creationTimestamp",
        "generation",
        "managedFields",
    ] {
        assert!(
            restore_doc.get_field(metadata, field).is_none(),
            "restore POST must strip metadata.{field}: {restore_body}"
        );
    }
    assert!(
        restore_doc
            .get_field(restore_doc.root(), "status")
            .is_none(),
        "restore POST must strip status: {restore_body}"
    );
    assert_eq!(str_at(&restore_doc, &["data", "A"]).as_deref(), Some("old"));
    let stored = stored_doc(&env.server, "configmaps", "cm-force-rollback");
    assert_eq!(str_at(&stored, &["data", "A"]).as_deref(), Some("old"));
}

#[tokio::test]
async fn get_watch_only_request_timeout_exits_cleanly() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind watch server");
    let addr = listener.local_addr().expect("watch server addr");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        let list_body = r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"42"},"items":[]}"#;
        let list_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_body}",
            list_body.len()
        );
        for _ in 0..4 {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 4096];
            let Ok(count) = socket.read(&mut buf) else {
                return;
            };
            let request = String::from_utf8_lossy(buf.get(..count).unwrap_or(&[])).into_owned();
            if !request.contains("watch=true") {
                if socket.write_all(list_resp.as_bytes()).is_err() || socket.flush().is_err() {
                    return;
                }
                continue;
            }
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
            for _ in 0..100 {
                if stop_thread.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            return;
        }
    });
    let client = kctl_client::KubeClient::from_config(
        kctl_client::ResolvedClientConfig {
            server: format!("http://{addr}"),
            namespace: "default".to_owned(),
            ..Default::default()
        },
        kctl_client::ClientOptions::default(),
    )
    .expect("watch client");
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    )
    .with_request_timeout_secs(Some(1));
    let mut out = Vec::new();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch_only: true,
                output: OutputOptions {
                    format: OutputFormat::Name,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        ),
    )
    .await
    .expect("get --watch-only must exit after request timeout");
    assert!(
        result.is_ok(),
        "watch-only timeout must exit cleanly: {result:?}"
    );
    stop.store(true, Ordering::SeqCst);
    handle.join().expect("watch server thread");
}

#[tokio::test]
async fn command_context_check_warnings_promotes_http_warnings() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-warn",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-warn","namespace":"default"},"data":{"A":"one"}}"#,
    );
    env.server
        .set_warning_headers(&["299 - \"deprecated API\"", "299 - \"deprecated API\""]);
    let client = env.ctx.client().expect("client").clone();
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    )
    .with_warnings_as_errors(true);
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["configmap/cm-warn".to_owned()],
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("get with warning");
    assert_eq!(ctx.client().expect("client").warning_count(), 1);
    let error = ctx.check_warnings().expect_err("warning must fail command");
    assert_eq!(error.kind(), CmdErrorKind::Plain);
    assert_eq!(error.to_string(), "1 warning received");
    assert_eq!(error.exit_code(), 1);
    assert!(
        env.ctx.check_warnings().is_ok(),
        "warnings-as-errors is disabled by default"
    );

    env.server
        .set_warning_headers(&["299 - \"first\"", "299 - \"second\""]);
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["configmap/cm-warn".to_owned()],
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("get with two warnings");
    let error = ctx
        .check_warnings()
        .expect_err("warnings must fail command");
    assert_eq!(error.to_string(), "3 warnings received");
}

#[tokio::test]
async fn api_resources_refreshes_discovery_unless_cached() {
    let env = setup_env().await;
    env.server.enable_foo_discovery();
    let mut fresh_out = Vec::new();
    run_api_resources_async(
        &env.ctx,
        &ApiResourcesArgs {
            api_group: Some("foo.example.com".to_owned()),
            output: ApiResourcesFormat::Name,
            ..ApiResourcesArgs::default()
        },
        &mut fresh_out,
    )
    .await
    .expect("fresh api-resources");
    assert_eq!(text_of(&fresh_out), "foos.foo.example.com\n");

    let cached_env = setup_env().await;
    cached_env.server.enable_foo_discovery();
    let mut cached_out = Vec::new();
    run_api_resources(
        &cached_env.ctx,
        &ApiResourcesArgs {
            api_group: Some("foo.example.com".to_owned()),
            output: ApiResourcesFormat::Name,
            cached: true,
            ..ApiResourcesArgs::default()
        },
        &mut cached_out,
    )
    .expect("cached api-resources");
    assert_eq!(text_of(&cached_out), "");
}

#[tokio::test]
async fn create_raw_forwards_yaml_body_without_json_conversion() {
    let env = setup_env().await;
    let tmp = TempDir::new("raw-yaml");
    let manifest = tmp.path().join("raw-cm.yaml");
    let yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: raw-cm\n  namespace: default\ndata:\n  key: value\n";
    fs::write(&manifest, yaml).expect("write raw yaml");
    env.server.clear_log();
    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            raw: Some("/api/v1/namespaces/default/configmaps".to_owned()),
            filename: Some(manifest),
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create --raw with yaml");
    let bodies = env.server.request_body_log();
    let (_, _, body) = bodies
        .iter()
        .find(|(method, target, _)| {
            method == "POST" && target == "/api/v1/namespaces/default/configmaps"
        })
        .expect("raw create POST body");
    assert_eq!(
        body, yaml,
        "create --raw must forward the raw YAML bytes without JSON conversion"
    );
    let stored = stored_doc(&env.server, "configmaps", "raw-cm");
    assert_eq!(
        str_at(&stored, &["metadata", "name"]).as_deref(),
        Some("raw-cm")
    );
}

#[tokio::test]
async fn get_source_watch_rejects_multiple_resources() {
    let env = setup_env().await;
    let tmp = TempDir::new("get-watch-source");
    let manifest = tmp.path().join("multi.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: mock\nspec:\n  ports:\n  - port: 99\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: mock\ndata:\n  key: value\n",
    )
    .expect("write multi-doc manifest");
    env.server.clear_log();
    let mut out = Vec::new();
    let error = run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(manifest),
            watch: true,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("get -f --watch with multiple resources must fail");
    assert_eq!(error.kind(), CmdErrorKind::Usage);
    assert!(
        error
            .detail()
            .contains("watch is only supported on individual resources and resource collections"),
        "{}",
        error.detail()
    );
    assert!(
        env.server.request_log().is_empty(),
        "multi-resource watch must fail before fetching: {:?}",
        env.server.request_log()
    );
}

#[tokio::test]
async fn diff_validation_error_returns_exit_code_two() {
    let env = setup_env().await;
    let tmp = TempDir::new("diff-invalid");
    let manifest = tmp.path().join("invalid-pod.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: bad-pod\nspec:\n  containers:\n  - name:\n    image: nginx\n",
    )
    .expect("write invalid pod");
    env.server.fail_next_patch(
        "",
        "v1",
        "pods",
        Some("default"),
        "bad-pod",
        422,
        "Invalid",
        r#"Pod "bad-pod" is invalid: spec.containers[0].name: Required value"#,
    );
    env.server.clear_log();
    let mut out = Vec::new();
    let error = run_diff(
        &env.ctx,
        &DiffArgs {
            filename: Some(manifest),
            ..DiffArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("invalid pod must fail diff validation");
    assert_eq!(error.exit_code(), 2, "{error}");
    assert_ne!(error.kind(), CmdErrorKind::DiffFound);
    assert!(
        error.to_string().contains("Required value"),
        "{}",
        error.to_string()
    );
    assert!(
        out.is_empty(),
        "validation error must not print a diff: {}",
        text_of(&out)
    );
    assert!(
        env.server.request_log().iter().any(|(method, target)| {
            method == "PATCH"
                && target.contains("/api/v1/namespaces/default/pods/bad-pod")
                && target.contains("dryRun=All")
        }),
        "missing dry-run apply validation PATCH: {:?}",
        env.server.request_log()
    );
}

#[tokio::test]
async fn diff_prune_and_selector_include_extra_applied_objects() {
    let env = setup_env().await;
    let last_applied = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a","namespace":"nsb","labels":{"prune-group":"true"}},"spec":{"containers":[{"name":"main","image":"pause"}]}}"#;
    let escaped_a = last_applied.replace('"', "\\\"");
    let live_a = format!(
        r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"a","namespace":"nsb","labels":{{"prune-group":"true"}},"annotations":{{"kubectl.kubernetes.io/last-applied-configuration":"{escaped_a}"}}}},"spec":{{"containers":[{{"name":"main","image":"pause"}}]}}}}"#
    );
    env.server
        .seed_object("", "v1", "pods", Some("nsb"), "a", &live_a);
    let last_applied_c = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"c","namespace":"nsb","labels":{"prune-group":"false"}},"spec":{"containers":[{"name":"main","image":"pause"}]}}"#;
    let escaped_c = last_applied_c.replace('"', "\\\"");
    let live_c = format!(
        r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"c","namespace":"nsb","labels":{{"prune-group":"false"}},"annotations":{{"kubectl.kubernetes.io/last-applied-configuration":"{escaped_c}"}}}},"spec":{{"containers":[{{"name":"main","image":"pause"}}]}}}}"#
    );
    env.server
        .seed_object("", "v1", "pods", Some("nsb"), "c", &live_c);
    let tmp = TempDir::new("diff-prune");
    let manifest = tmp.path().join("b.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n  namespace: nsb\n  labels:\n    prune-group: \"true\"\nspec:\n  containers:\n  - name: main\n    image: pause\n",
    )
    .expect("write b pod");

    let mut out = Vec::new();
    let error = run_diff(
        &env.ctx,
        &DiffArgs {
            filename: Some(manifest.clone()),
            selector: Some("prune-group=true".to_owned()),
            ..DiffArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("missing pod b produces a diff");
    assert_eq!(error.kind(), CmdErrorKind::DiffFound);
    let text = text_of(&out);
    assert!(text.contains("name: b"), "{text}");
    assert!(
        !text.contains("name: a"),
        "prune candidates must be absent without --prune: {text}"
    );

    env.server.clear_log();
    let mut out = Vec::new();
    let error = run_diff(
        &env.ctx,
        &DiffArgs {
            filename: Some(manifest),
            selector: Some("prune-group=true".to_owned()),
            prune: true,
            ..DiffArgs::default()
        },
        &mut out,
    )
    .await
    .expect_err("prune candidate produces a diff");
    assert_eq!(error.kind(), CmdErrorKind::DiffFound);
    let text = text_of(&out);
    assert!(
        text.contains("name: a"),
        "pruned pod a must appear in diff: {text}"
    );
    assert!(
        !text.contains("name: c"),
        "selector must exclude non-matching pod c: {text}"
    );
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "GET"
                && target.starts_with("/api/v1/namespaces/nsb/pods")
                && target.contains("labelSelector=prune-group%3Dtrue")
        }),
        "missing selector on prune list request: {log:?}"
    );
}

#[tokio::test]
async fn apply_retain_keys_hooks_into_schema_registry() {
    let mut schema = kctl_openapi::SchemaRegistry::new();
    let loaded = schema
        .load_openapi_v3_json(
            br##"{
      "openapi": "3.0.0",
      "components": {
        "schemas": {
          "apps.v1.Deployment": {
            "type": "object",
            "x-kubernetes-group-version-kind": [
              {"group": "apps", "version": "v1", "kind": "Deployment"}
            ],
            "properties": {
              "spec": {
                "type": "object",
                "properties": {
                  "replicas": {"type": "integer"},
                  "mystery": {
                    "type": "object",
                    "x-kubernetes-patch-strategy": "retainKeys",
                    "properties": {
                      "type": {"type": "string"},
                      "stale": {"type": "string"}
                    }
                  }
                }
              }
            }
          }
        }
      }
    }"##,
        )
        .expect("load custom openapi schema");
    assert_eq!(loaded, 1);
    let TestEnv { server, ctx, .. } = setup_env().await;
    let ctx = ctx.with_schema(schema);
    let last_applied = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"retain-demo","namespace":"default"},"spec":{"mystery":{"type":"Old"}}}"#;
    let escaped = last_applied.replace('"', "\\\"");
    let live = format!(
        r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"retain-demo","namespace":"default","annotations":{{"kubectl.kubernetes.io/last-applied-configuration":"{escaped}"}}}},"spec":{{"mystery":{{"type":"Old","stale":"drop-me"}}}}}}"#
    );
    server.seed_object(
        "apps",
        "v1",
        "deployments",
        Some("default"),
        "retain-demo",
        &live,
    );
    let tmp = TempDir::new("apply-retain-keys");
    let manifest = tmp.path().join("deployment.yaml");
    fs::write(
        &manifest,
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: retain-demo\n  namespace: default\nspec:\n  mystery:\n    type: New\n",
    )
    .expect("write deployment");
    server.clear_log();
    let mut out = Vec::new();
    run_apply(
        &ctx,
        &ApplyArgs {
            filename: Some(manifest),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("apply with retainKeys schema");
    let bodies = server.request_body_log();
    let (_, _, patch_body) = bodies
        .iter()
        .find(|(method, target, _)| {
            method == "PATCH"
                && target.starts_with("/apis/apps/v1/namespaces/default/deployments/retain-demo")
        })
        .expect("deployment strategic merge patch body");
    assert!(
        patch_body.contains(r#""$retainKeys":["type"]"#),
        "field_retain_keys must emit retainKeys from the schema descriptor: {patch_body}"
    );
    let stored = stored_doc(&server, "deployments", "retain-demo");
    let mystery = node_at(&stored, stored.root(), &["spec", "mystery"]);
    assert_eq!(str_field(&stored, mystery, "type"), Some("New"));
    assert!(
        str_field(&stored, mystery, "stale").is_none(),
        "retainKeys must clear extra live keys"
    );
}

#[tokio::test]
async fn get_named_namespaced_resource_rejects_all_namespaces() {
    let env = setup_env().await;
    let error = run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pod".to_owned()],
            names: vec!["valid-pod".to_owned()],
            all_namespaces: true,
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("named resource with --all-namespaces must fail");
    assert!(
        error
            .to_string()
            .contains("a resource cannot be retrieved by name across all namespaces"),
        "{error}"
    );
}

#[tokio::test]
async fn patch_local_strategic_rejects_crd_and_merge_renders_without_server() {
    let ctx = CommandContext::offline("default");
    let tmp = TempDir::new("patch-local");
    let crd_like = tmp.path().join("foo.yaml");
    fs::write(
        &crd_like,
        "apiVersion: example.com/v1\nkind: Foo\nmetadata:\n  name: demo\n  namespace: default\npatched: old\n",
    )
    .unwrap();
    let error = run_patch(
        &ctx,
        &PatchArgs {
            filename: Some(crd_like.clone()),
            patch_type: PatchKind::Strategic,
            patch: Some(r#"{"patched":"new"}"#.to_owned()),
            output: Some("json".to_owned()),
            local: true,
            ..PatchArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("strategic local patch must fail for custom resources");
    assert!(error.to_string().contains("try --type merge"), "{error}");

    let configmap = tmp.path().join("cm.yaml");
    fs::write(
        &configmap,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n  namespace: default\ndata:\n  A: one\n",
    )
    .unwrap();
    let mut out = Vec::new();
    run_patch(
        &ctx,
        &PatchArgs {
            filename: Some(configmap.clone()),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"data":{"B":"two"}}"#.to_owned()),
            record: true,
            output: Some("json".to_owned()),
            local: true,
            ..PatchArgs::default()
        },
        &mut out,
    )
    .await
    .expect("local merge patch");
    let patched = parse_json(&out, ParseLimits::default()).expect("parse patched json");
    assert_eq!(str_at(&patched, &["data", "A"]).as_deref(), Some("one"));
    assert_eq!(str_at(&patched, &["data", "B"]).as_deref(), Some("two"));
    assert!(
        str_at(
            &patched,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        )
        .is_some()
    );

    let mut json_out = Vec::new();
    run_patch(
        &ctx,
        &PatchArgs {
            filename: Some(configmap),
            patch_type: PatchKind::Json,
            patch: Some(r#"[{"op":"replace","path":"/data/A","value":"three"}]"#.to_owned()),
            output: Some("json".to_owned()),
            local: true,
            ..PatchArgs::default()
        },
        &mut json_out,
    )
    .await
    .expect("local json patch");
    let patched = parse_json(&json_out, ParseLimits::default()).expect("parse json patched");
    assert_eq!(str_at(&patched, &["data", "A"]).as_deref(), Some("three"));
}

#[tokio::test]
async fn patch_record_with_filename_patches_remote_object() {
    let env = setup_env().await;
    let existing = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-patch-file","namespace":"default"},"data":{"A":"one"}}"#;
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-patch-file",
        existing,
    );
    let tmp = TempDir::new("patch-record-file");
    let manifest = tmp.path().join("cm.json");
    fs::write(
        &manifest,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-patch-file","namespace":"default"},"data":{"A":"one"}}"#,
    )
    .unwrap();
    let mut out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            filename: Some(manifest),
            patch_type: PatchKind::Merge,
            patch: Some(r#"{"data":{"B":"two"}}"#.to_owned()),
            record: true,
            output: Some("json".to_owned()),
            ..PatchArgs::default()
        },
        &mut out,
    )
    .await
    .expect("patch --record -f");
    let patched = parse_json(&out, ParseLimits::default()).expect("parse patch output");
    assert_eq!(str_at(&patched, &["data", "B"]).as_deref(), Some("two"));
    assert!(
        str_at(
            &patched,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        )
        .is_some()
    );
    let stored = stored_doc(&env.server, "configmaps", "cm-patch-file");
    assert_eq!(str_at(&stored, &["data", "B"]).as_deref(), Some("two"));
    assert!(
        str_at(
            &stored,
            &["metadata", "annotations", "kubernetes.io/change-cause"]
        )
        .is_some()
    );
}

#[tokio::test]
async fn apply_selector_filters_manifests_without_prune() {
    let env = setup_env().await;
    let tmp = TempDir::new("apply-selector");
    let manifest = tmp.path().join("manifests.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-selected\n  labels:\n    unique-label: bingbang\ndata:\n  A: one\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-skipped\n  labels:\n    unique-label: other\ndata:\n  B: two\n",
    )
    .unwrap();
    let mut out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            selector: Some("unique-label=bingbang".to_owned()),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("apply selector");
    assert!(
        env.server
            .stored_json("configmaps", "cm-selected")
            .is_some()
    );
    assert!(
        env.server.stored_json("configmaps", "cm-skipped").is_none(),
        "non-matching manifest must be filtered out"
    );
}

#[tokio::test]
async fn recursive_replace_apply_and_meta_continue_past_missing_kind() {
    let env = setup_env().await;
    let tmp = TempDir::new("recursive-kind-core");
    let dir = tmp.path().join("manifests");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("01-missing-kind.yaml"),
        "apiVersion: v1\nmetadata:\n  name: broken\n",
    )
    .unwrap();
    fs::write(
        dir.join("02-configmap.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-recursive-valid\n  namespace: default\ndata:\n  A: new\n",
    )
    .unwrap();

    let error = run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("recursive apply missing kind");
    assert!(
        error
            .to_string()
            .contains("error validating data: kind not set"),
        "{error}"
    );
    assert!(
        env.server
            .stored_json("configmaps", "cm-recursive-valid")
            .is_some(),
        "valid doc must still be applied"
    );

    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-recursive-valid",
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-recursive-valid","namespace":"default"},"data":{"A":"old"}}"#,
    );
    let error = run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(dir.clone()),
            filename_recursive: true,
            ..ReplaceArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("recursive replace missing kind");
    assert!(
        error
            .to_string()
            .contains("error validating data: kind not set"),
        "{error}"
    );
    let stored = stored_doc(&env.server, "configmaps", "cm-recursive-valid");
    assert_eq!(str_at(&stored, &["data", "A"]).as_deref(), Some("new"));

    let error = run_annotate(
        &env.ctx,
        &MetaArgs {
            filename: Some(dir.clone()),
            filename_recursive: true,
            updates: vec!["annotatekey=annotatevalue".to_owned()],
            ..MetaArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("recursive annotate missing kind");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    let stored = stored_doc(&env.server, "configmaps", "cm-recursive-valid");
    assert_eq!(
        str_at(&stored, &["metadata", "annotations", "annotatekey"]).as_deref(),
        Some("annotatevalue")
    );

    let error = run_label(
        &env.ctx,
        &MetaArgs {
            filename: Some(dir.clone()),
            filename_recursive: true,
            updates: vec!["tier=frontend".to_owned()],
            ..MetaArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("recursive label missing kind");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    let stored = stored_doc(&env.server, "configmaps", "cm-recursive-valid");
    assert_eq!(
        str_at(&stored, &["metadata", "labels", "tier"]).as_deref(),
        Some("frontend")
    );

    let mut get_out = Vec::new();
    let error = run_get(
        &env.ctx,
        &GetArgs {
            filename: Some(dir),
            filename_recursive: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut get_out,
    )
    .await
    .expect_err("recursive get missing kind");
    assert!(
        error.to_string().contains("Object 'Kind' is missing"),
        "{error}"
    );
    assert!(
        text_of(&get_out).contains("configmap/cm-recursive-valid"),
        "{}",
        text_of(&get_out)
    );
}

#[tokio::test]
async fn replace_force_forwards_cascade_propagation_policy() {
    let env = setup_env().await;
    let name = "cm-replace-cascade";
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        name,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-replace-cascade","namespace":"default"},"data":{"A":"old"}}"#,
    );
    let tmp = TempDir::new("replace-cascade");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-replace-cascade\n  namespace: default\ndata:\n  A: replaced\n",
    )
    .unwrap();
    env.server.clear_log();
    run_replace(
        &env.ctx,
        &ReplaceArgs {
            filename: Some(manifest),
            force: true,
            cascade: Some("orphan".to_owned()),
            ..ReplaceArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("replace --force --cascade=orphan");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "DELETE"
                && target.contains(name)
                && target_has_query_param(target, "propagationPolicy=Orphan")
        }),
        "missing DELETE with cascade propagation policy: {log:?}"
    );
    let stored = stored_doc(&env.server, "configmaps", name);
    assert_eq!(str_at(&stored, &["data", "A"]).as_deref(), Some("replaced"));
}

#[tokio::test]
async fn concatenated_json_file_creates_all_documents() {
    let env = setup_env().await;
    let tmp = TempDir::new("concat-json-create");
    let manifest = tmp.path().join("multi-resource-json.json");
    fs::write(
        &manifest,
        "{\n  \"kind\": \"ConfigMap\",\n  \"apiVersion\": \"v1\",\n  \"metadata\": {\"name\": \"cm-json-one\"},\n  \"data\": {\"A\": \"one\"}\n}\n{\n  \"kind\": \"ConfigMap\",\n  \"apiVersion\": \"v1\",\n  \"metadata\": {\"name\": \"cm-json-two\"},\n  \"data\": {\"B\": \"two\"}\n}\n",
    )
    .unwrap();
    let parsed = kctl_cmd_core::manifest::parse_docs_text(&fs::read_to_string(&manifest).unwrap())
        .expect("parse concatenated JSON docs");
    assert_eq!(parsed.len(), 2);
    let mut out = Vec::new();
    run_create(
        &env.ctx,
        &CreateArgs {
            filename: Some(manifest),
            ..CreateArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create concatenated json");
    assert!(
        env.server
            .stored_json("configmaps", "cm-json-one")
            .is_some()
    );
    assert!(
        env.server
            .stored_json("configmaps", "cm-json-two")
            .is_some()
    );
}

#[tokio::test]
async fn apply_server_side_migrates_csa_managed_fields() {
    let env = setup_env().await;
    let last_applied = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-csa-migrate","namespace":"default"},"data":{"key":"value","legacy":"unused"}}"#;
    let escaped = last_applied.replace('"', "\\\"");
    let existing = format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm-csa-migrate","namespace":"default","resourceVersion":"10","annotations":{{"kubectl.kubernetes.io/last-applied-configuration":"{escaped}"}},"managedFields":[{{"apiVersion":"v1","fieldsType":"FieldsV1","fieldsV1":{{"f:metadata":{{"f:annotations":{{"f:kubectl.kubernetes.io/last-applied-configuration":{{}}}}}},"f:data":{{"f:key":{{}},"f:legacy":{{}}}}}},"manager":"kubectl-client-side-apply","operation":"Update"}}]}},"data":{{"key":"value","legacy":"unused"}}}}"#
    );
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-csa-migrate",
        &existing,
    );
    let tmp = TempDir::new("csa-migration");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-csa-migrate\n  namespace: default\ndata:\n  key: value\n  ssaKey: ssaValue\n",
    )
    .unwrap();
    env.server.clear_log();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            server_side: true,
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("server-side apply migration");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(method, target)| {
            method == "PATCH"
                && target.contains("/configmaps/cm-csa-migrate")
                && target_has_query_param(target, "fieldManager=kubectl-last-applied")
        }),
        "missing last-applied annotation migration patch: {log:?}"
    );
    let bodies = env.server.request_body_log();
    assert!(
        bodies.iter().any(|(method, _target, body)| {
            method == "PATCH" && body.contains("\"path\":\"/metadata/managedFields\"")
        }),
        "missing managedFields JSON patch: {bodies:?}"
    );
    let raw = env
        .server
        .stored_json("configmaps", "cm-csa-migrate")
        .expect("stored configmap");
    assert!(
        raw.contains("\"manager\":\"kubectl\",\"operation\":\"Apply\""),
        "CSA managedFields must be converted to SSA: {raw}"
    );
    assert!(
        !raw.contains("\"manager\":\"kubectl-client-side-apply\""),
        "CSA managedFields entry must be removed: {raw}"
    );
}

#[tokio::test]
async fn apply_create_prunes_nulls_from_post_but_keeps_them_in_last_applied() {
    let env = setup_env().await;
    let tmp = TempDir::new("apply-null-prune");
    let manifest = tmp.path().join("deployment-null.yaml");
    fs::write(
        &manifest,
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: dep-null\n  namespace: default\nspec:\n  selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      containers:\n      - name: nginx\n        image: nginx\n        resources:\n          requests:\n            memory: 64Mi\n            cpu: null\n        terminationMessagePolicy: null\n",
    )
    .expect("write manifest");
    env.server.clear_log();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("apply null manifest");
    let post_body = env
        .server
        .request_body_log()
        .into_iter()
        .find(|(method, target, _body)| {
            method == "POST" && target.starts_with("/apis/apps/v1/namespaces/default/deployments")
        })
        .map(|(_method, _target, body)| body)
        .expect("POST body");
    let doc = parse_json(post_body.as_bytes(), ParseLimits::default()).expect("parse POST body");
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    let annotations = doc.get_field(metadata, "annotations").expect("annotations");
    let last_applied = doc
        .get_field(
            annotations,
            "kubectl.kubernetes.io/last-applied-configuration",
        )
        .and_then(|id| doc.as_str(id))
        .expect("last-applied annotation");
    assert!(last_applied.contains("\"cpu\":null"), "{last_applied}");
    let containers = array_at(&doc, &["spec", "template", "spec", "containers"]);
    let container = containers.first().copied().expect("container");
    let resources = doc.get_field(container, "resources").expect("resources");
    let requests = doc.get_field(resources, "requests").expect("requests");
    assert!(
        doc.get_field(requests, "cpu").is_none(),
        "POST body must prune null cpu: {post_body}"
    );
    assert_eq!(
        doc.get_field(requests, "memory")
            .and_then(|id| doc.as_str(id)),
        Some("64Mi")
    );
    assert!(
        doc.get_field(container, "terminationMessagePolicy")
            .is_none(),
        "POST body must prune null terminationMessagePolicy: {post_body}"
    );
}

#[tokio::test]
async fn apply_server_side_custom_field_manager_migrates_csa_managed_fields() {
    let env = setup_env().await;
    let last_applied = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-csa-custom","namespace":"default"},"data":{"key":"value"}}"#;
    let escaped = last_applied.replace('"', "\\\"");
    let existing = format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm-csa-custom","namespace":"default","resourceVersion":"10","annotations":{{"kubectl.kubernetes.io/last-applied-configuration":"{escaped}"}},"managedFields":[{{"apiVersion":"v1","fieldsType":"FieldsV1","fieldsV1":{{"f:metadata":{{"f:annotations":{{"f:kubectl.kubernetes.io/last-applied-configuration":{{}}}}}},"f:data":{{"f:key":{{}}}}}},"manager":"myfm","operation":"Update"}}]}},"data":{{"key":"value"}}}}"#
    );
    env.server.seed_object(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cm-csa-custom",
        &existing,
    );
    let tmp = TempDir::new("csa-custom-migration");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-csa-custom\n  namespace: default\ndata:\n  key: value\n",
    )
    .expect("write manifest");
    env.server.clear_log();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            server_side: true,
            field_manager: Some("myfm".to_owned()),
            ..ApplyArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("custom manager server-side apply migration");
    let log = env.server.request_log();
    assert!(
        !log.iter().any(|(method, target)| {
            method == "PATCH"
                && target.contains("/configmaps/cm-csa-custom")
                && target_has_query_param(target, "fieldManager=kubectl-last-applied")
        }),
        "custom field manager must not preserve last-applied annotation: {log:?}"
    );
    let bodies = env.server.request_body_log();
    assert!(
        bodies.iter().any(|(method, _target, body)| {
            method == "PATCH" && body.contains("\"path\":\"/metadata/managedFields\"")
        }),
        "custom field manager must migrate managedFields: {bodies:?}"
    );
}

#[tokio::test]
async fn patch_noop_reports_no_change() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    let mut out = Vec::new();
    run_patch(
        &env.ctx,
        &PatchArgs {
            resource: "pod".to_owned(),
            name: "pod-a".to_owned(),
            patch: Some(r#"{"metadata":{"labels":{"app":"web"}}}"#.to_owned()),
            ..PatchArgs::default()
        },
        &mut out,
    )
    .await
    .expect("no-op patch");
    assert_eq!(text_of(&out), "pod/pod-a patched (no change)\n");
}

#[tokio::test]
async fn patch_and_delete_recursive_sources_continue_past_malformed_docs() {
    let patch_env = setup_env().await;
    patch_env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    patch_env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-b",
        &pod_json("pod-b", "web", "Running", "node-2", 0, true),
    );
    let tmp = TempDir::new("recursive-sources");
    let dir = tmp.path().join("pods");
    fs::create_dir_all(&dir).expect("create dir");
    fs::write(
        dir.join("01-pod-a.yaml"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n  namespace: default\n",
    )
    .unwrap();
    fs::write(
        dir.join("02-broken.yaml"),
        "apiVersion: v1\nmetadata:\n  name: broken\n",
    )
    .unwrap();
    fs::write(
        dir.join("03-pod-b.yaml"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-b\n  namespace: default\n",
    )
    .unwrap();
    let patch_error = run_patch(
        &patch_env.ctx,
        &PatchArgs {
            filename: Some(dir.clone()),
            filename_recursive: true,
            patch: Some(
                r#"{"spec":{"containers":[{"name":"web","image":"prom/busybox"}]}}"#.to_owned(),
            ),
            ..PatchArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("malformed recursive patch document must error");
    assert!(
        patch_error.to_string().contains("Object 'Kind' is missing"),
        "{patch_error}"
    );
    for name in ["pod-a", "pod-b"] {
        let raw = patch_env
            .server
            .stored_json("pods", name)
            .expect("stored pod");
        assert!(raw.contains("prom/busybox"), "{raw}");
    }

    let delete_env = setup_env().await;
    delete_env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-a",
        &pod_json("pod-a", "web", "Running", "node-1", 0, true),
    );
    delete_env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-b",
        &pod_json("pod-b", "web", "Running", "node-2", 0, true),
    );
    let delete_error = run_delete(
        &delete_env.ctx,
        &DeleteArgs {
            filename: Some(dir),
            filename_recursive: true,
            force: true,
            grace_period: Some(0),
            ..DeleteArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("malformed recursive delete document must error");
    assert!(
        delete_error
            .to_string()
            .contains("Object 'Kind' is missing"),
        "{delete_error}"
    );
    assert!(delete_env.server.stored_json("pods", "pod-a").is_none());
    assert!(delete_env.server.stored_json("pods", "pod-b").is_none());
}

#[tokio::test]
async fn label_and_annotate_all_namespaces_use_item_namespaces() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-default",
        &pod_json("pod-default", "web", "Running", "node-1", 0, true),
    );
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("other"),
        "pod-other",
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-other","namespace":"other","labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"nginx"}]}}"#,
    );
    run_label(
        &env.ctx,
        &MetaArgs {
            resource: "pods".to_owned(),
            updates: vec!["team=core".to_owned()],
            all: true,
            all_namespaces: true,
            ..MetaArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("label --all --all-namespaces");
    for name in ["pod-default", "pod-other"] {
        let raw = env.server.stored_json("pods", name).expect("stored pod");
        assert!(raw.contains("\"team\":\"core\""), "{raw}");
    }
    run_annotate(
        &env.ctx,
        &MetaArgs {
            resource: "pods".to_owned(),
            updates: vec!["owner=platform".to_owned()],
            all: true,
            all_namespaces: true,
            ..MetaArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("annotate --all --all-namespaces");
    for name in ["pod-default", "pod-other"] {
        let raw = env.server.stored_json("pods", name).expect("stored pod");
        assert!(raw.contains("\"owner\":\"platform\""), "{raw}");
    }
}

#[tokio::test]
async fn collect_source_docs_async_fetches_http_url() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 2048];
        let read = stream.read(&mut buf).await.expect("read request");
        assert!(read > 0, "URL client must send a request");
        let body = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: remote-a\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: remote-b\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write response");
        stream.flush().await.expect("flush response");
    });
    let url = format!("http://{addr}/multi.yaml");
    let docs = kctl_cmd_core::manifest::collect_source_docs_async(
        Some(Path::new(&url)),
        false,
        None,
        None,
    )
    .await
    .expect("fetch http manifest");
    assert_eq!(docs.len(), 2);
    assert_eq!(
        kctl_cmd_core::manifest::doc_name(&docs[0]),
        Some("remote-a")
    );
    assert_eq!(
        kctl_cmd_core::manifest::doc_name(&docs[1]),
        Some("remote-b")
    );
    handle.await.expect("url server task");
}

#[tokio::test]
async fn config_set_credentials_exec_fields_and_validation() {
    let tmp = TempDir::new("config-exec");
    let kubeconfig = tmp.path().join("config");
    fs::write(
        &kubeconfig,
        "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n",
    )
    .unwrap();

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCredentials {
                name: "exec-user".to_owned(),
                token: None,
                username: None,
                password: None,
                client_certificate: Some("/tmp/client.crt".to_owned()),
                client_key: Some("/tmp/client.key".to_owned()),
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: Some("client.authentication.k8s.io/v1beta1".to_owned()),
            exec_command: Some("/tmp/plugin.sh".to_owned()),
            exec_args: vec!["--flag".to_owned(), "value".to_owned()],
            exec_env: vec!["A=1".to_owned(), "B=2".to_owned()],
            exec_interactive_mode: Some("IfAvailable".to_owned()),
        },
        &mut Vec::new(),
    )
    .expect("set-credentials --exec-*");

    let loaded = load_from_paths([&kubeconfig]).expect("reload exec user");
    let user = loaded.users.get("exec-user").expect("exec-user");
    assert_eq!(user.client_certificate.as_deref(), Some("/tmp/client.crt"));
    assert_eq!(user.client_key.as_deref(), Some("/tmp/client.key"));
    let exec = user.exec.as_ref().expect("exec config");
    assert_eq!(exec.api_version, "client.authentication.k8s.io/v1beta1");
    assert_eq!(exec.command, "/tmp/plugin.sh");
    assert_eq!(exec.args, vec!["--flag", "value"]);
    assert_eq!(exec.interactive_mode.as_deref(), Some("IfAvailable"));
    assert_eq!(exec.env.len(), 2);
    assert_eq!(exec.env[0].name, "A");
    assert_eq!(exec.env[0].value, "1");
    assert_eq!(exec.env[1].name, "B");
    assert_eq!(exec.env[1].value, "2");

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCredentials {
                name: "exec-user".to_owned(),
                token: None,
                username: None,
                password: None,
                client_certificate: None,
                client_key: None,
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: Some("client.authentication.k8s.io/v1".to_owned()),
            exec_command: Some("/tmp/new-plugin.sh".to_owned()),
            exec_args: Vec::new(),
            exec_env: vec!["A=updated".to_owned(), "B-".to_owned(), "C=3".to_owned()],
            exec_interactive_mode: Some("Never".to_owned()),
        },
        &mut Vec::new(),
    )
    .expect("update exec credentials");
    let loaded = load_from_paths([&kubeconfig]).expect("reload updated exec user");
    let user = loaded.users.get("exec-user").expect("exec-user");
    assert_eq!(user.client_certificate.as_deref(), Some("/tmp/client.crt"));
    let exec = user.exec.as_ref().expect("exec config");
    assert_eq!(exec.api_version, "client.authentication.k8s.io/v1");
    assert_eq!(exec.command, "/tmp/new-plugin.sh");
    assert!(exec.args.is_empty());
    assert_eq!(exec.interactive_mode.as_deref(), Some("Never"));
    assert_eq!(exec.env.len(), 2);
    assert_eq!(exec.env[0].name, "A");
    assert_eq!(exec.env[0].value, "updated");
    assert_eq!(exec.env[1].name, "C");
    assert_eq!(exec.env[1].value, "3");

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCredentials {
                name: "api-only".to_owned(),
                token: None,
                username: None,
                password: None,
                client_certificate: None,
                client_key: None,
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: Some("client.authentication.k8s.io/v1beta1".to_owned()),
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-credentials --exec-api-version without command");
    let loaded = load_from_paths([&kubeconfig]).expect("reload api-only user");
    assert!(
        loaded
            .users
            .get("api-only")
            .is_some_and(|user| user.exec.is_none())
    );

    let error = run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCredentials {
                name: "bad-mode".to_owned(),
                token: None,
                username: None,
                password: None,
                client_certificate: None,
                client_key: None,
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: Some("/tmp/plugin.sh".to_owned()),
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: Some("Sometimes".to_owned()),
        },
        &mut Vec::new(),
    )
    .expect_err("invalid exec interactive mode");
    assert!(
        error
            .to_string()
            .contains("invalid interactive mode type, can be only IfAvailable, Never, Always"),
        "{error}"
    );
    let loaded = load_from_paths([&kubeconfig]).expect("reload after invalid mode");
    assert!(!loaded.users.contains_key("bad-mode"));

    let error = run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig),
            action: ConfigAction::SetCredentials {
                name: "exec-user".to_owned(),
                token: None,
                username: None,
                password: None,
                client_certificate: None,
                client_key: None,
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: vec!["INVALID".to_owned()],
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect_err("invalid exec env");
    assert!(error.to_string().contains("invalid exec env"), "{error}");
}

#[tokio::test]
async fn config_set_credentials_and_cluster_absolutize_relative_paths() {
    let tmp = TempDir::new("config-relative");
    let kubeconfig = tmp.path().join("config");
    fs::write(
        &kubeconfig,
        "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n",
    )
    .unwrap();
    let cwd = std::env::current_dir().expect("current dir");
    let expected_cert = cwd.join("hack/testdata/auth/testuser.crt");
    let expected_key = cwd.join("hack/testdata/auth/testuser.key");
    let expected_ca = cwd.join("hack/testdata/ca/apiserver.crt");

    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCredentials {
                name: "relative-user".to_owned(),
                token: None,
                username: None,
                password: None,
                client_certificate: Some("hack/testdata/auth/testuser.crt".to_owned()),
                client_key: Some("hack/testdata/auth/testuser.key".to_owned()),
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-credentials relative paths");
    run_config(
        &ConfigArgs {
            kubeconfig: Some(kubeconfig.clone()),
            action: ConfigAction::SetCluster {
                name: "relative-cluster".to_owned(),
                server: Some("https://example.invalid:6443".to_owned()),
                certificate_authority: Some("hack/testdata/ca/apiserver.crt".to_owned()),
                insecure_skip_tls_verify: None,
            },
            output: None,
            set_raw_bytes: false,
            embed_certs: false,
            exec_api_version: None,
            exec_command: None,
            exec_args: Vec::new(),
            exec_env: Vec::new(),
            exec_interactive_mode: None,
        },
        &mut Vec::new(),
    )
    .expect("set-cluster relative path");

    let loaded = load_from_paths([&kubeconfig]).expect("reload config");
    let user = loaded.users.get("relative-user").expect("relative-user");
    let cert = Path::new(user.client_certificate.as_deref().unwrap());
    let key = Path::new(user.client_key.as_deref().unwrap());
    assert!(cert.is_absolute(), "{}", cert.display());
    assert!(key.is_absolute(), "{}", key.display());
    assert_eq!(cert, expected_cert);
    assert_eq!(key, expected_key);
    let cluster = loaded.clusters.get("relative-cluster").expect("cluster");
    let ca = Path::new(cluster.certificate_authority.as_deref().unwrap());
    assert!(ca.is_absolute(), "{}", ca.display());
    assert_eq!(ca, expected_ca);
}

fn patch_request_logs(server: &MockServer, target_prefix: &str) -> (Vec<String>, Vec<String>) {
    let content_types = server
        .request_content_type_log()
        .into_iter()
        .filter(|(method, target, _)| method == "PATCH" && target.starts_with(target_prefix))
        .map(|(_, _, content_type)| content_type)
        .collect();
    let bodies = server
        .request_body_log()
        .into_iter()
        .filter(|(method, target, _)| method == "PATCH" && target.starts_with(target_prefix))
        .map(|(_, _, body)| body)
        .collect();
    (content_types, bodies)
}

#[tokio::test]
async fn apply_custom_resource_uses_json_merge_patch_three_way() {
    let env = setup_env().await;
    env.server.enable_foo_discovery();
    let tmp = TempDir::new("apply-cr");
    let foo = tmp.path().join("foo.yaml");
    let updated = tmp.path().join("foo-updated.yaml");
    let deleted = tmp.path().join("foo-deleted.yaml");
    let added = tmp.path().join("foo-added.yaml");
    fs::write(
        &foo,
        "apiVersion: foo.example.com/v1\nkind: Foo\nmetadata:\n  name: test\n  labels:\n    pruneGroup: \"true\"\nsomeField: field1\notherField: field2\nnestedField:\n  someSubfield: subfield1\n  otherSubfield: subfield2\n",
    )
    .unwrap();
    fs::write(
        &updated,
        "apiVersion: foo.example.com/v1\nkind: Foo\nmetadata:\n  name: test\n  labels:\n    pruneGroup: \"true\"\nsomeField: field1\notherField: field2\nnestedField:\n  someSubfield: modifiedSubfield\n  otherSubfield: subfield2\n",
    )
    .unwrap();
    fs::write(
        &deleted,
        "apiVersion: foo.example.com/v1\nkind: Foo\nmetadata:\n  name: test\n  labels:\n    pruneGroup: \"true\"\nsomeField: field1\notherField: field2\nnestedField:\n  someSubfield: modifiedSubfield\n",
    )
    .unwrap();
    fs::write(
        &added,
        "apiVersion: foo.example.com/v1\nkind: Foo\nmetadata:\n  name: test\n  labels:\n    pruneGroup: \"true\"\nsomeField: field1\notherField: field2\nnestedField:\n  someSubfield: modifiedSubfield\n  newSubfield: subfield3\n",
    )
    .unwrap();
    let target = "/apis/foo.example.com/v1/namespaces/default/foos/test";

    let mut out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(foo.clone()),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create custom resource");
    assert_eq!(text_of(&out), "foo/test created\n");
    assert!(
        patch_request_logs(&env.server, target).0.is_empty(),
        "create must not PATCH"
    );

    out.clear();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(updated.clone()),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("update custom resource subfield");
    assert_eq!(text_of(&out), "foo/test configured\n");
    let (content_types, bodies) = patch_request_logs(&env.server, target);
    assert_eq!(
        content_types,
        vec!["application/merge-patch+json".to_owned()],
        "custom resources must use JSON merge patch"
    );
    let body = bodies.first().expect("update patch body");
    assert!(!body.contains("$retainKeys"), "{body}");
    assert!(!body.contains("$patch"), "{body}");
    let stored = stored_doc(&env.server, "foos", "test");
    assert_eq!(
        str_at(&stored, &["nestedField", "someSubfield"]).as_deref(),
        Some("modifiedSubfield")
    );
    assert_eq!(
        str_at(&stored, &["nestedField", "otherSubfield"]).as_deref(),
        Some("subfield2"),
        "merge patch must preserve untouched nested fields"
    );

    out.clear();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(deleted.clone()),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("delete custom resource subfield");
    assert_eq!(text_of(&out), "foo/test configured\n");
    let (content_types, bodies) = patch_request_logs(&env.server, target);
    assert_eq!(
        content_types,
        vec![
            "application/merge-patch+json".to_owned(),
            "application/merge-patch+json".to_owned()
        ]
    );
    assert!(
        bodies[1].contains("\"otherSubfield\":null"),
        "merge patch deletion must emit null: {}",
        bodies[1]
    );
    let stored = stored_doc(&env.server, "foos", "test");
    let nested = node_at(&stored, stored.root(), &["nestedField"]);
    assert!(
        stored.get_field(nested, "otherSubfield").is_none(),
        "deleted subfield must be removed"
    );

    out.clear();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(added.clone()),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("add custom resource subfield");
    assert_eq!(text_of(&out), "foo/test configured\n");
    let stored = stored_doc(&env.server, "foos", "test");
    assert_eq!(
        str_at(&stored, &["nestedField", "newSubfield"]).as_deref(),
        Some("subfield3")
    );

    let list = tmp.path().join("list.yaml");
    fs::write(
        &list,
        "apiVersion: v1\nkind: List\nitems:\n- apiVersion: foo.example.com/v1\n  kind: Foo\n  metadata:\n    name: list-a\n  someField: field1\n- apiVersion: foo.example.com/v1\n  kind: Foo\n  metadata:\n    name: list-b\n  someField: field1\n",
    )
    .unwrap();
    out.clear();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(list.clone()),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("apply custom resource List");
    assert_eq!(text_of(&out), "foo/list-a created\nfoo/list-b created\n");
    assert_eq!(
        str_at(&stored_doc(&env.server, "foos", "list-a"), &["someField"]).as_deref(),
        Some("field1")
    );
    assert_eq!(
        str_at(&stored_doc(&env.server, "foos", "list-b"), &["someField"]).as_deref(),
        Some("field1")
    );

    out.clear();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(list),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("re-apply custom resource List");
    assert_eq!(
        text_of(&out),
        "foo/list-a unchanged\nfoo/list-b unchanged\n"
    );
}

#[tokio::test]
async fn apply_retries_json_merge_patch_after_415_strategic_merge() {
    let env = setup_env().await;
    let tmp = TempDir::new("apply-415");
    let manifest = tmp.path().join("cm.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-415\n  namespace: default\ndata:\n  A: one\n  B: keep\n",
    )
    .unwrap();
    let mut out = Vec::new();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest.clone()),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("create configmap");
    assert_eq!(text_of(&out), "configmap/cfg-415 created\n");

    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-415\n  namespace: default\ndata:\n  A: two\n  B: keep\n",
    )
    .unwrap();
    env.server.fail_next_patch(
        "",
        "v1",
        "configmaps",
        Some("default"),
        "cfg-415",
        415,
        "UnsupportedMediaType",
        "the body of the request was in an unknown format",
    );
    out.clear();
    run_apply(
        &env.ctx,
        &ApplyArgs {
            filename: Some(manifest),
            ..ApplyArgs::default()
        },
        &mut out,
    )
    .await
    .expect("apply should fall back to merge patch after 415");
    assert_eq!(text_of(&out), "configmap/cfg-415 configured\n");

    let target = "/api/v1/namespaces/default/configmaps/cfg-415";
    let (content_types, bodies) = patch_request_logs(&env.server, target);
    assert_eq!(
        content_types,
        vec![
            "application/strategic-merge-patch+json".to_owned(),
            "application/merge-patch+json".to_owned()
        ],
        "415 must retry with JSON merge patch"
    );
    let retry_body = bodies.last().expect("retry body");
    assert!(!retry_body.contains("$retainKeys"), "{retry_body}");
    assert!(!retry_body.contains("$patch"), "{retry_body}");
    let stored = stored_doc(&env.server, "configmaps", "cfg-415");
    assert_eq!(str_at(&stored, &["data", "A"]).as_deref(), Some("two"));
    assert_eq!(str_at(&stored, &["data", "B"]).as_deref(), Some("keep"));
}

#[path = "suite/get_labels.rs"]
mod get_labels;
#[path = "suite/get_lists.rs"]
mod get_lists;
#[path = "suite/watch_events.rs"]
mod watch_events;
#[path = "suite/watch_only.rs"]
mod watch_only;
#[path = "suite/watch_startup.rs"]
mod watch_startup;
#[path = "suite/watch_templates.rs"]
mod watch_templates;
