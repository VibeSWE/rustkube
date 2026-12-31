//! End-to-end tests for the `kctl` binary against a local hyper mock Kubernetes API server.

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
    clippy::large_stack_arrays,
    clippy::map_err_ignore,
    clippy::format_push_string
)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use kctl_dyndoc::{ParseLimits, parse_json};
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
    }
  ]
}"#;
const CORE_API_RESOURCES_JSON: &str = r#"{
  "kind":"APIResourceList",
  "apiVersion":"v1",
  "groupVersion":"v1",
  "resources":[
    {"name":"pods","singularName":"pod","namespaced":true,"kind":"Pod","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["po"],"categories":["all"]},
    {"name":"configmaps","singularName":"configmap","namespaced":true,"kind":"ConfigMap","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["cm"]},
    {"name":"secrets","singularName":"secret","namespaced":true,"kind":"Secret","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"namespaces","singularName":"namespace","namespaced":false,"kind":"Namespace","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["ns"]},
    {"name":"nodes","singularName":"node","namespaced":false,"kind":"Node","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["no"]},
    {"name":"services","singularName":"service","namespaced":true,"kind":"Service","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["svc"]},
    {"name":"serviceaccounts","singularName":"serviceaccount","namespaced":true,"kind":"ServiceAccount","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["sa"]},
    {"name":"widgets","singularName":"widget","namespaced":true,"kind":"Widget","verbs":["get","list","watch","create","update","patch","delete"],"shortNames":["wdg"]}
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
    {"name":"clusterroles","singularName":"clusterrole","namespaced":false,"kind":"ClusterRole","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"rolebindings","singularName":"rolebinding","namespaced":true,"kind":"RoleBinding","verbs":["get","list","watch","create","update","patch","delete"]},
    {"name":"clusterrolebindings","singularName":"clusterrolebinding","namespaced":false,"kind":"ClusterRoleBinding","verbs":["get","list","watch","create","update","patch","delete"]}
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
            "kctl-cli-{prefix}-{}-{counter}-{nanos}",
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

type Store = Arc<Mutex<BTreeMap<String, String>>>;

fn json_response(status: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn text_response(status: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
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

fn status_error(code: u16, reason: &str, message: &str) -> Response<Full<Bytes>> {
    let body = format!(
        "{{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{{}},\"status\":\"Failure\",\"message\":{},\"reason\":{},\"code\":{}}}",
        json_quote(message),
        json_quote(reason),
        code
    );
    json_response(code, body)
}

fn is_collection_path(path: &str) -> bool {
    let trimmed = path.trim_end_matches('/');
    [
        "/pods",
        "/configmaps",
        "/secrets",
        "/namespaces",
        "/widgets",
        "/deployments",
        "/events",
        "/certificatesigningrequests",
        "/selfsubjectrulesreviews",
    ]
    .iter()
    .any(|suffix| trimmed.ends_with(suffix))
}

fn object_name_from_json(body: &[u8]) -> Option<String> {
    let doc = parse_json(body, ParseLimits::default()).ok()?;
    kctl_cmd_core::manifest::doc_name(&doc).map(str::to_owned)
}

fn list_response(store: &BTreeMap<String, String>, collection: &str) -> Response<Full<Bytes>> {
    let prefix = format!("{collection}/");
    let items: Vec<&str> = store
        .iter()
        .filter(|(key, _)| key.starts_with(&prefix))
        .map(|(_, value)| value.as_str())
        .collect();
    let body = format!(
        "{{\"apiVersion\":\"v1\",\"kind\":\"List\",\"metadata\":{{\"resourceVersion\":\"1\"}},\"items\":[{}]}}",
        items.join(",")
    );
    json_response(200, body)
}

fn handle_get(path: &str, store: &Store) -> Response<Full<Bytes>> {
    match path {
        "/api" => return json_response(200, API_VERSIONS_JSON.to_owned()),
        "/apis" => return json_response(200, API_GROUPS_JSON.to_owned()),
        "/api/v1" => return json_response(200, CORE_API_RESOURCES_JSON.to_owned()),
        "/apis/apps/v1" => return json_response(200, APPS_API_RESOURCES_JSON.to_owned()),
        "/apis/batch/v1" => return json_response(200, BATCH_API_RESOURCES_JSON.to_owned()),
        "/apis/networking.k8s.io/v1" => {
            return json_response(200, NETWORKING_API_RESOURCES_JSON.to_owned());
        }
        "/apis/rbac.authorization.k8s.io/v1" => {
            return json_response(200, RBAC_API_RESOURCES_JSON.to_owned());
        }
        "/version" => return json_response(200, VERSION_JSON.to_owned()),
        _ => {}
    }
    if path.ends_with("/log") {
        return text_response(200, "log-line-one\nlog-line-two\n".to_owned());
    }
    let store = store.lock().expect("store lock");
    if let Some(body) = store.get(path) {
        return json_response(200, body.clone());
    }
    if is_collection_path(path) {
        return list_response(&store, path);
    }
    status_error(404, "NotFound", &format!("{path} not found"))
}

fn handle_method(
    method: &str,
    path: &str,
    body_bytes: &[u8],
    store: &Store,
) -> Response<Full<Bytes>> {
    match method {
        "GET" => handle_get(path, store),
        "POST" => {
            if path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" {
                let body = String::from_utf8_lossy(body_bytes);
                let allowed = !body.contains("\"verb\":\"delete\"");
                return json_response(
                    200,
                    format!(
                        "{{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectAccessReview\",\"status\":{{\"allowed\":{allowed}}}}}"
                    ),
                );
            }
            if path == "/apis/authentication.k8s.io/v1/selfsubjectreviews" {
                return json_response(
                    200,
                    "{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"SelfSubjectReview\",\"status\":{\"userInfo\":{\"username\":\"tester\",\"uid\":\"u-1\",\"groups\":[\"developers\"]}}}"
                        .to_owned(),
                );
            }
            let Some(name) = object_name_from_json(body_bytes) else {
                return status_error(400, "BadRequest", "invalid object body");
            };
            let body = String::from_utf8_lossy(body_bytes).into_owned();
            let key = format!("{path}/{name}");
            let mut store = store.lock().expect("store lock");
            if store.contains_key(&key) {
                return status_error(409, "AlreadyExists", &format!("{name} already exists"));
            }
            store.insert(key, body.clone());
            json_response(201, body)
        }
        "PUT" => {
            let body = String::from_utf8_lossy(body_bytes).into_owned();
            let mut store = store.lock().expect("store lock");
            if !store.contains_key(path) {
                return status_error(404, "NotFound", &format!("{path} not found"));
            }
            store.insert(path.to_owned(), body.clone());
            json_response(200, body)
        }
        "PATCH" => {
            let store = store.lock().expect("store lock");
            match store.get(path) {
                Some(body) => json_response(200, body.clone()),
                None => status_error(404, "NotFound", &format!("{path} not found")),
            }
        }
        "DELETE" => {
            let mut store = store.lock().expect("store lock");
            if store.remove(path).is_none() {
                return status_error(404, "NotFound", &format!("{path} not found"));
            }
            json_response(
                200,
                "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Success\"}"
                    .to_owned(),
            )
        }
        _ => status_error(405, "MethodNotAllowed", "method not allowed"),
    }
}

const EXIT42_STATUS: &str = r#"{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"42"}]}}"#;

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut message = data.to_vec();
    let bit_len = u64::try_from(data.len()).unwrap_or(0).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut words = [0u32; 80];
        for (index, word) in chunk.chunks_exact(4).enumerate() {
            words[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (index, &word) in words.iter().enumerate() {
            let (function, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(function)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).map_or(0, |value| u32::from(*value));
        let third = chunk.get(2).map_or(0, |value| u32::from(*value));
        let combined = (first << 16) | (second << 8) | third;
        let indexes = [
            (combined >> 18) & 63,
            (combined >> 12) & 63,
            (combined >> 6) & 63,
            combined & 63,
        ];
        for (position, index) in indexes.iter().enumerate() {
            let in_padding =
                (chunk.len() == 1 && position > 1) || (chunk.len() == 2 && position == 3);
            if in_padding {
                out.push('=');
            } else {
                let table_index = usize::try_from(*index).unwrap_or(0);
                out.push(char::from(TABLE[table_index]));
            }
        }
    }
    out
}

fn compute_ws_accept(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1(&input))
}

fn ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | opcode);
    if payload.len() <= 125 {
        frame.push(u8::try_from(payload.len()).unwrap_or(0));
    } else if payload.len() <= 0xffff {
        frame.push(126);
        frame.extend_from_slice(
            &u16::try_from(payload.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
    } else {
        frame.push(127);
        frame.extend_from_slice(
            &u64::try_from(payload.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
    }
    frame.extend_from_slice(payload);
    frame
}

async fn send_ws_frame<W>(io: &mut W, opcode: u8, payload: &[u8]) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let frame = ws_frame(opcode, payload);
    tokio::io::AsyncWriteExt::write_all(io, &frame).await?;
    tokio::io::AsyncWriteExt::flush(io).await
}

async fn send_ws_channel<W>(io: &mut W, channel: u8, payload: &[u8]) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut message = Vec::with_capacity(payload.len() + 1);
    message.push(channel);
    message.extend_from_slice(payload);
    send_ws_frame(io, 2, &message).await
}

fn handle_upgrade(request: &mut Request<Incoming>, path: &str) -> Response<Full<Bytes>> {
    let key = request
        .headers()
        .get("sec-websocket-key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let offered = request
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let selected = if offered.contains("v5.channel.k8s.io") {
        "v5.channel.k8s.io"
    } else if offered.contains("v4.channel.k8s.io") {
        "v4.channel.k8s.io"
    } else {
        "channel.k8s.io"
    };
    let accept = compute_ws_accept(&key);
    let on_upgrade = hyper::upgrade::on(request);
    let attach = path.ends_with("/attach");
    let exit42 = path.contains("/pods/exit42/");
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let mut io = TokioIo::new(upgraded);
        if attach {
            let _sent = send_ws_channel(&mut io, 1, b"attach-out\n").await;
            let _sent = send_ws_channel(&mut io, 2, b"attach-err\n").await;
            let _sent = send_ws_channel(&mut io, 255, &[]).await;
        } else if exit42 {
            let _sent = send_ws_channel(&mut io, 1, b"before-exit").await;
            let _sent = send_ws_channel(&mut io, 2, b"bad-news").await;
            let _sent = send_ws_channel(&mut io, 3, EXIT42_STATUS.as_bytes()).await;
            let _sent = send_ws_channel(&mut io, 255, &[]).await;
        } else {
            let _sent = send_ws_channel(&mut io, 1, b"exec-ok\n").await;
            let _sent = send_ws_channel(&mut io, 255, &[]).await;
        }
        let _closed = send_ws_frame(&mut io, 8, &[]).await;
    });
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("Upgrade"),
    );
    headers.insert(
        http::header::UPGRADE,
        http::HeaderValue::from_static("websocket"),
    );
    headers.insert(
        http::header::HeaderName::from_static("sec-websocket-accept"),
        http::HeaderValue::from_str(&accept).expect("accept"),
    );
    headers.insert(
        http::header::HeaderName::from_static("sec-websocket-protocol"),
        http::HeaderValue::from_static(selected),
    );
    response
}

async fn handle_request(
    mut request: Request<Incoming>,
    store: Store,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = request.uri().path().to_owned();
    let is_upgrade = request
        .headers()
        .get("upgrade")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    if is_upgrade && (path.ends_with("/exec") || path.ends_with("/attach")) {
        return Ok(handle_upgrade(&mut request, &path));
    }
    let (parts, body) = request.into_parts();
    let method = parts.method.as_str().to_owned();
    let body_bytes = body
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    let response = handle_method(&method, &path, &body_bytes, &store);
    Ok(response)
}

struct MockServer {
    base_url: String,
    store: Store,
}

impl MockServer {
    fn start() -> Self {
        let store: Store = Arc::new(Mutex::new(BTreeMap::new()));
        let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(1);
        let thread_store = Arc::clone(&store);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("mock runtime");
            runtime.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind mock server");
                let addr = listener.local_addr().expect("mock addr");
                sender
                    .send(format!("http://{addr}"))
                    .expect("send base url");
                loop {
                    let Ok((stream, _peer)) = listener.accept().await else {
                        break;
                    };
                    let server_store = Arc::clone(&thread_store);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(move |req: Request<Incoming>| {
                            let server_store = Arc::clone(&server_store);
                            async move { handle_request(req, server_store).await }
                        });
                        let _serve = AutoServerBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, service)
                            .await;
                    });
                }
            });
        });
        let base_url = receiver.recv().expect("mock base url");
        Self { base_url, store }
    }

    fn seed_pod(&self, name: &str) {
        let body = format!(
            "{{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{{\"name\":\"{name}\",\"namespace\":\"default\",\"labels\":{{\"app\":\"demo\"}}}},\"spec\":{{\"containers\":[{{\"name\":\"web\",\"image\":\"nginx:1.27\"}}]}},\"status\":{{\"phase\":\"Running\",\"containerStatuses\":[{{\"name\":\"web\",\"state\":{{\"running\":{{\"startedAt\":\"2026-01-01T00:00:00Z\"}}}}}}]}}}}"
        );
        self.store
            .lock()
            .expect("store lock")
            .insert(format!("/api/v1/namespaces/default/pods/{name}"), body);
    }

    fn seed_deployment(&self, name: &str) {
        let body = format!(
            "{{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"metadata\":{{\"name\":\"{name}\",\"namespace\":\"default\"}},\"spec\":{{\"replicas\":2,\"selector\":{{\"matchLabels\":{{\"app\":\"demo\"}}}},\"template\":{{\"metadata\":{{\"labels\":{{\"app\":\"demo\"}}}},\"spec\":{{\"containers\":[{{\"name\":\"web\",\"image\":\"nginx:1.27\"}}]}}}}}},\"status\":{{\"observedGeneration\":1,\"replicas\":2,\"updatedReplicas\":2,\"readyReplicas\":2,\"availableReplicas\":2}}}}"
        );
        self.store.lock().expect("store lock").insert(
            format!("/apis/apps/v1/namespaces/default/deployments/{name}"),
            body,
        );
    }
}

fn kubeconfig(base_url: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters:\n- name: test\n  cluster:\n    server: {base_url}\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: test\n    namespace: default\n- name: other\n  context:\n    cluster: test\n    user: test\n    namespace: default\nusers:\n- name: test\n  user:\n    token: test-token\n"
    )
}

fn run_cli(args: &[&str], home: &Path, path_override: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kctl"));
    command.args(args);
    command.env("HOME", home);
    command.env_remove("KUBECONFIG");
    if let Some(path) = path_override {
        command.env("PATH", path);
    }
    command.output().expect("run kctl")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn golden_overlay() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/golden/kustomize/03-generators-hash/input/overlays/prod")
}

#[test]
fn cli_apply_get_diff_completions_against_mock_apiserver() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    server.seed_pod("pod-b");
    let temp = TempDir::new("e2e");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let version = run_cli(&["version", "--client"], temp.path(), None);
    assert!(version.status.success());
    assert_eq!(
        stdout_of(&version),
        format!(
            "Client Version: v{}\nKustomize Version: v5.8.1\n",
            env!("CARGO_PKG_VERSION")
        )
    );

    for format in ["json", "yaml"] {
        let result = run_cli(&["version", "--client", "-o", format], temp.path(), None);
        assert!(result.status.success(), "{}", stderr_of(&result));
        let text = stdout_of(&result);
        for field in ["clientVersion", "gitVersion", "kustomizeVersion"] {
            assert!(text.contains(field), "{text}");
        }
        assert!(text.contains(env!("CARGO_PKG_VERSION")));
        assert!(text.contains(kctl_cmd_core::info::KUSTOMIZE_VERSION));
        assert!(!text.contains("serverVersion"));
    }

    let help = run_cli(&["--help"], temp.path(), None);
    assert!(help.status.success());
    assert!(stdout_of(&help).contains("Usage:"));

    let get = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "get",
            "pods",
            "-o",
            "jsonpath={.items[*].metadata.name}",
        ],
        temp.path(),
        None,
    );
    assert!(get.status.success(), "get failed: {}", stderr_of(&get));
    assert_eq!(stdout_of(&get), "pod-a pod-b");

    let overlay = golden_overlay();
    let overlay_arg = overlay.to_string_lossy().into_owned();
    let diff_before = run_cli(
        &["--kubeconfig", &kubeconfig_arg, "diff", "-k", &overlay_arg],
        temp.path(),
        None,
    );
    assert_eq!(diff_before.status.code(), Some(1));
    assert!(stdout_of(&diff_before).contains("--- live"));
    assert!(!stderr_of(&diff_before).contains("error:"));

    let apply = run_cli(
        &["--kubeconfig", &kubeconfig_arg, "apply", "-k", &overlay_arg],
        temp.path(),
        None,
    );
    assert!(
        apply.status.success(),
        "apply failed: {}",
        stderr_of(&apply)
    );
    let apply_out = stdout_of(&apply);
    assert!(apply_out.contains("configmap/app-config-772thmfk8t created"));
    assert!(apply_out.contains("secret/app-secret-mtbbb5ct57 created"));
    assert!(apply_out.contains("deployment/app created"));

    let diff_after = run_cli(
        &["--kubeconfig", &kubeconfig_arg, "diff", "-k", &overlay_arg],
        temp.path(),
        None,
    );
    assert!(
        diff_after.status.success(),
        "diff after apply failed: stdout={} stderr={}",
        stdout_of(&diff_after),
        stderr_of(&diff_after)
    );
    assert_eq!(stdout_of(&diff_after), "");

    let complete = run_cli(&["__complete", "get", ""], temp.path(), None);
    assert!(complete.status.success());
    let complete_out = stdout_of(&complete);
    assert!(complete_out.contains("pods\tPod\n"));
    assert!(complete_out.ends_with(":4\n"));

    let complete_flags = run_cli(&["__complete", "--na"], temp.path(), None);
    assert!(complete_flags.status.success());
    assert!(stdout_of(&complete_flags).contains("--namespace\t"));
    assert!(stdout_of(&complete_flags).ends_with(":4\n"));

    let complete_contexts = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "__complete",
            "config",
            "use-context",
            "",
        ],
        temp.path(),
        None,
    );
    assert!(complete_contexts.status.success());
    let contexts_out = stdout_of(&complete_contexts);
    assert!(contexts_out.contains("test\t"));
    assert!(contexts_out.contains("other\t"));
    assert!(contexts_out.ends_with(":4\n"));

    let complete_cached = run_cli(
        &["--kubeconfig", &kubeconfig_arg, "__complete", "get", "wid"],
        temp.path(),
        None,
    );
    assert!(
        complete_cached.status.success(),
        "cached completion failed: {}",
        stderr_of(&complete_cached)
    );
    assert!(stdout_of(&complete_cached).contains("widgets\tWidget\n"));

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let script = run_cli(&["completion", shell], temp.path(), None);
        assert!(
            script.status.success(),
            "completion {shell} failed: {}",
            stderr_of(&script)
        );
        let script_text = stdout_of(&script);
        assert!(script_text.contains("__complete"));
        assert!(script_text.contains("kctl"));
    }

    let bash_script = run_cli(&["completion", "bash"], temp.path(), None);
    let mut child = Command::new("bash")
        .arg("-n")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bash -n");
    child
        .stdin
        .as_mut()
        .expect("bash stdin")
        .write_all(&bash_script.stdout)
        .expect("write script");
    let checked = child.wait_with_output().expect("bash -n");
    assert!(
        checked.status.success(),
        "bash completion script invalid: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
}

fn write_plugin(path: &Path, content: &str) {
    fs::write(path, content).expect("write plugin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(path).expect("plugin metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).expect("chmod plugin");
    }
}

#[test]
fn plugin_discovery_dispatch_shadowing_and_exit_codes() {
    let temp = TempDir::new("plugin");
    let bin_dir = temp.path().join("bin");
    let bin2_dir = temp.path().join("bin2");
    fs::create_dir_all(&bin_dir).expect("bin dir");
    fs::create_dir_all(&bin2_dir).expect("bin2 dir");
    write_plugin(
        &bin_dir.join("kubectl-hello"),
        "#!/bin/sh\necho \"hello-plugin:$*\"\nexit 0\n",
    );
    write_plugin(
        &bin_dir.join("kubectl-fail"),
        "#!/bin/sh\necho \"failing-plugin:$*\" >&2\nexit 7\n",
    );
    write_plugin(
        &bin_dir.join("kubectl-foo_bar"),
        "#!/bin/sh\necho \"foo-bar-plugin:$*\"\nexit 0\n",
    );
    write_plugin(
        &bin2_dir.join("kubectl-hello"),
        "#!/bin/sh\necho \"shadowed-plugin:$*\"\nexit 0\n",
    );
    let base_path = std::env::var("PATH").unwrap_or_default();
    let path_env = format!("{}:{}:{base_path}", bin_dir.display(), bin2_dir.display());

    let list = run_cli(&["plugin", "list"], temp.path(), Some(&path_env));
    assert_eq!(
        list.status.code(),
        Some(1),
        "shadowed plugin should emit warning exit: stdout={} stderr={}",
        stdout_of(&list),
        stderr_of(&list)
    );
    let list_out = stdout_of(&list);
    assert!(list_out.contains("The following compatible plugins are available:"));
    assert!(list_out.contains(&bin_dir.join("kubectl-hello").to_string_lossy().into_owned()));
    assert!(
        list_out.contains(
            &bin_dir
                .join("kubectl-foo_bar")
                .to_string_lossy()
                .into_owned()
        )
    );
    assert!(
        !list_out.contains(
            &bin2_dir
                .join("kubectl-hello")
                .to_string_lossy()
                .into_owned()
        )
    );
    let list_err = stderr_of(&list);
    assert!(list_err.contains("overshadowed by a similarly named plugin"));
    assert!(list_err.contains("one plugin warning was found"));

    let clean_path = format!("{}:{base_path}", bin_dir.display());
    let list_clean = run_cli(&["plugin", "list"], temp.path(), Some(&clean_path));
    assert!(
        list_clean.status.success(),
        "plugin list failed: {}",
        stderr_of(&list_clean)
    );
    assert_eq!(stderr_of(&list_clean), "");

    let list_names = run_cli(
        &["plugin", "list", "--name-only"],
        temp.path(),
        Some(&clean_path),
    );
    assert!(list_names.status.success());
    let names_out = stdout_of(&list_names);
    assert!(names_out.contains("kubectl-hello"));
    assert!(names_out.contains("kubectl-foo_bar"));
    assert!(names_out.contains("kubectl-fail"));

    let hello = run_cli(&["hello", "alpha", "beta"], temp.path(), Some(&clean_path));
    assert!(hello.status.success());
    assert_eq!(stdout_of(&hello), "hello-plugin:alpha beta\n");

    let foo_bar = run_cli(&["foo-bar", "gamma"], temp.path(), Some(&clean_path));
    assert!(foo_bar.status.success());
    assert_eq!(stdout_of(&foo_bar), "foo-bar-plugin:gamma\n");

    let multi_word = run_cli(&["foo", "bar", "delta"], temp.path(), Some(&clean_path));
    assert!(multi_word.status.success());
    assert_eq!(stdout_of(&multi_word), "foo-bar-plugin:delta\n");

    let failing = run_cli(&["fail", "boom"], temp.path(), Some(&clean_path));
    assert_eq!(failing.status.code(), Some(7));
    assert_eq!(stdout_of(&failing), "");
    assert_eq!(stderr_of(&failing), "failing-plugin:boom\n");

    let empty_dir = temp.path().join("empty-bin");
    fs::create_dir_all(&empty_dir).expect("empty dir");
    let no_plugins = run_cli(
        &["plugin", "list"],
        temp.path(),
        Some(&empty_dir.to_string_lossy()),
    );
    assert_eq!(no_plugins.status.code(), Some(1));
    let no_plugins_err = stderr_of(&no_plugins);
    assert!(
        no_plugins_err.contains("error: unable to find any kubectl plugins in your PATH"),
        "{no_plugins_err}"
    );

    let builtin_dir = temp.path().join("builtin-bin");
    fs::create_dir_all(&builtin_dir).expect("builtin dir");
    write_plugin(
        &builtin_dir.join("kubectl-version"),
        "#!/bin/sh\necho plugin-version\n",
    );
    let builtin_path = builtin_dir.to_string_lossy().into_owned();
    let shadow_builtin = run_cli(&["plugin", "list"], temp.path(), Some(&builtin_path));
    assert_eq!(shadow_builtin.status.code(), Some(1));
    let shadow_builtin_err = stderr_of(&shadow_builtin);
    assert!(
        shadow_builtin_err
            .contains("kubectl-version overwrites existing command: \"kubectl version\""),
        "{shadow_builtin_err}"
    );
    assert!(stdout_of(&shadow_builtin).contains("The following compatible plugins are available:"));

    let builtin_wins = run_cli(&["version", "--client"], temp.path(), Some(&builtin_path));
    assert!(builtin_wins.status.success());
    assert!(stdout_of(&builtin_wins).starts_with("Client Version: v"));
    assert!(!stdout_of(&builtin_wins).contains("plugin-version"));
}

#[test]
fn cli_workload_admin_commands_and_completions_against_mock_apiserver() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    server.seed_deployment("web");
    let temp = TempDir::new("workloads");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let describe = run_cli(
        &["--kubeconfig", &kubeconfig_arg, "describe", "pod", "pod-a"],
        temp.path(),
        None,
    );
    assert!(
        describe.status.success(),
        "describe failed: {}",
        stderr_of(&describe)
    );
    let describe_out = stdout_of(&describe);
    assert!(describe_out.contains("Name:"), "{describe_out}");
    assert!(describe_out.contains("pod-a"), "{describe_out}");

    let explain = run_cli(&["explain", "deployment.spec.template"], temp.path(), None);
    assert!(
        explain.status.success(),
        "explain failed: {}",
        stderr_of(&explain)
    );
    let explain_out = stdout_of(&explain);
    assert!(
        explain_out.contains("KIND:     Deployment"),
        "{explain_out}"
    );
    assert!(
        explain_out.contains("FIELD:    spec.template"),
        "{explain_out}"
    );

    let rollout = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "rollout",
            "restart",
            "deployment/web",
        ],
        temp.path(),
        None,
    );
    assert!(
        rollout.status.success(),
        "rollout restart failed: {}",
        stderr_of(&rollout)
    );
    assert!(stdout_of(&rollout).contains("deployment/web restarted"));

    let rollout_status = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "rollout",
            "status",
            "deployment/web",
            "--timeout=5s",
        ],
        temp.path(),
        None,
    );
    assert!(
        rollout_status.status.success(),
        "rollout status failed: {}",
        stderr_of(&rollout_status)
    );
    assert!(stdout_of(&rollout_status).contains("deployment \"web\" successfully rolled out"));

    let scale = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "scale",
            "deployment/web",
            "--replicas=3",
        ],
        temp.path(),
        None,
    );
    assert!(
        scale.status.success(),
        "scale failed: {}",
        stderr_of(&scale)
    );
    assert!(stdout_of(&scale).contains("deployment/web scaled"));

    let can_i = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "auth",
            "can-i",
            "get",
            "pods",
        ],
        temp.path(),
        None,
    );
    assert!(
        can_i.status.success(),
        "auth can-i failed: {}",
        stderr_of(&can_i)
    );
    assert_eq!(stdout_of(&can_i), "yes\n");

    let denied = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "auth",
            "can-i",
            "delete",
            "pods",
        ],
        temp.path(),
        None,
    );
    assert_eq!(denied.status.code(), Some(1));
    assert_eq!(stdout_of(&denied), "no\n");
    assert!(stderr_of(&denied).contains("access denied"));

    let complete_rollout = run_cli(&["__complete", "rollout", ""], temp.path(), None);
    assert!(complete_rollout.status.success());
    let rollout_candidates = stdout_of(&complete_rollout);
    assert!(
        rollout_candidates.contains("status\t"),
        "{rollout_candidates}"
    );
    assert!(
        rollout_candidates.contains("restart\t"),
        "{rollout_candidates}"
    );
    assert!(
        rollout_candidates.contains("undo\t"),
        "{rollout_candidates}"
    );
    assert!(rollout_candidates.ends_with(":4\n"));

    let complete_set = run_cli(&["__complete", "set", ""], temp.path(), None);
    assert!(complete_set.status.success());
    let set_candidates = stdout_of(&complete_set);
    assert!(set_candidates.contains("image\t"), "{set_candidates}");
    assert!(set_candidates.contains("env\t"), "{set_candidates}");
    assert!(
        set_candidates.contains("serviceaccount\t"),
        "{set_candidates}"
    );
    assert!(set_candidates.contains("subject\t"), "{set_candidates}");
    assert!(set_candidates.ends_with(":4\n"));

    let complete_top = run_cli(&["__complete", "top", ""], temp.path(), None);
    assert!(complete_top.status.success());
    let top_candidates = stdout_of(&complete_top);
    assert!(top_candidates.contains("nodes\t"), "{top_candidates}");
    assert!(top_candidates.contains("pods\t"), "{top_candidates}");

    let help = run_cli(&["--help"], temp.path(), None);
    assert!(help.status.success());
    let help_out = stdout_of(&help);
    for command in [
        "describe",
        "explain",
        "rollout",
        "scale",
        "auth",
        "logs",
        "exec",
        "port-forward",
        "debug",
        "proxy",
    ] {
        assert!(help_out.contains(command), "help missing {command}");
    }
}

#[test]
fn cli_streaming_logs_exec_exit_code_and_attach_against_mock_apiserver() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    let temp = TempDir::new("streaming");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let logs = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "logs",
            "pod-a",
            "-c",
            "web",
            "--tail=1",
            "--timestamps",
        ],
        temp.path(),
        None,
    );
    assert!(logs.status.success(), "logs failed: {}", stderr_of(&logs));
    assert!(stdout_of(&logs).contains("log-line-one"));

    let logs_prefix = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "logs",
            "pod-a",
            "-c",
            "web",
            "--prefix",
            "--limit-bytes=1024",
        ],
        temp.path(),
        None,
    );
    assert!(
        logs_prefix.status.success(),
        "logs prefix failed: {}",
        stderr_of(&logs_prefix)
    );
    assert!(
        stdout_of(&logs_prefix).contains("[pod/pod-a/web] log-line-one"),
        "{}",
        stdout_of(&logs_prefix)
    );

    let exec = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "exec",
            "exit42",
            "-c",
            "web",
            "--",
            "sh",
            "-c",
            "exit 42",
        ],
        temp.path(),
        None,
    );
    assert_eq!(exec.status.code(), Some(42));
    assert_eq!(stdout_of(&exec), "before-exit");
    let exec_err = stderr_of(&exec);
    assert!(exec_err.contains("bad-news"), "{exec_err}");
    assert!(
        exec_err.contains("command terminated with non-zero exit code"),
        "{exec_err}"
    );

    let attach = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "attach",
            "attach-pod",
            "-c",
            "web",
        ],
        temp.path(),
        None,
    );
    assert!(
        attach.status.success(),
        "attach failed: {}",
        stderr_of(&attach)
    );
    assert_eq!(stdout_of(&attach), "attach-out\n");
    assert_eq!(stderr_of(&attach), "attach-err\n");
}

#[test]
fn cli_wave1_create_subcommands_and_aliases_against_mock_apiserver() {
    let server = MockServer::start();
    let temp = TempDir::new("create-wave1");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();
    server.store.lock().expect("store lock").insert(
        "/apis/batch/v1/namespaces/default/cronjobs/source".to_owned(),
        r#"{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"source","namespace":"default"},"spec":{"schedule":"* * * * *","jobTemplate":{"metadata":{},"spec":{"template":{"metadata":{},"spec":{"containers":[{"name":"c","image":"busybox"}],"restartPolicy":"OnFailure"}}}}}}"#.to_owned(),
    );

    let cases: &[(&[&str], &str)] = &[
        (
            &[
                "create",
                "deployment",
                "web",
                "--image=nginx:1.27,redis:7",
                "--replicas=2",
                "--port=8080",
                "--dry-run=client",
            ],
            "deployment.apps/web created (dry run)",
        ),
        (
            &[
                "create",
                "deploy",
                "worker",
                "--image=busybox",
                "--dry-run=client",
                "--",
                "sh",
                "-c",
                "echo hi",
            ],
            "deployment.apps/worker created (dry run)",
        ),
        (
            &[
                "create",
                "service",
                "clusterip",
                "api",
                "--tcp=80:8080",
                "--clusterip=10.0.0.1",
                "--dry-run=client",
            ],
            "service/api created (dry run)",
        ),
        (
            &[
                "create",
                "svc",
                "nodeport",
                "web",
                "--tcp=80",
                "--node-port=30080",
                "--dry-run=client",
            ],
            "service/web created (dry run)",
        ),
        (
            &[
                "create",
                "service",
                "loadbalancer",
                "lb",
                "--tcp=443",
                "--dry-run=client",
            ],
            "service/lb created (dry run)",
        ),
        (
            &[
                "create",
                "service",
                "externalname",
                "ext",
                "--external-name=example.com",
                "--dry-run=client",
            ],
            "service/ext created (dry run)",
        ),
        (
            &[
                "create",
                "job",
                "pi",
                "--image=perl",
                "--dry-run=client",
                "--",
                "perl",
                "-e",
                "print 1",
            ],
            "job.batch/pi created (dry run)",
        ),
        (
            &[
                "create",
                "job",
                "from-cron",
                "--from=cronjob/source",
                "--dry-run=client",
            ],
            "job.batch/from-cron created (dry run)",
        ),
        (
            &[
                "create",
                "cj",
                "tick",
                "--image=busybox",
                "--schedule=*/5 * * * *",
                "--restart=Never",
                "--dry-run=client",
                "--",
                "date",
            ],
            "cronjob.batch/tick created (dry run)",
        ),
        (
            &["create", "sa", "bot", "--dry-run=client"],
            "serviceaccount/bot created (dry run)",
        ),
        (
            &[
                "create",
                "ing",
                "web",
                "--class=nginx",
                "--rule=example.com/foo=svc:80",
                "--default-backend=default:80",
                "--dry-run=client",
            ],
            "ingress.networking.k8s.io/web created (dry run)",
        ),
        (
            &[
                "create",
                "role",
                "reader",
                "--verb=get,list",
                "--resource=pods,deployments.apps",
                "--resource-name=foo",
                "--dry-run=client",
            ],
            "role.rbac.authorization.k8s.io/reader created (dry run)",
        ),
        (
            &[
                "create",
                "clusterrole",
                "node-reader",
                "--verb=get",
                "--resource=nodes",
                "--dry-run=client",
            ],
            "clusterrole.rbac.authorization.k8s.io/node-reader created (dry run)",
        ),
        (
            &[
                "create",
                "rolebinding",
                "rb",
                "--role=reader",
                "--serviceaccount=team:bot",
                "--user=alice",
                "--group=devs",
                "--dry-run=client",
            ],
            "rolebinding.rbac.authorization.k8s.io/rb created (dry run)",
        ),
        (
            &[
                "create",
                "clusterrolebinding",
                "crb",
                "--clusterrole=node-reader",
                "--user=alice",
                "--dry-run=client",
            ],
            "clusterrolebinding.rbac.authorization.k8s.io/crb created (dry run)",
        ),
    ];

    for (args, expected) in cases {
        let mut full = vec!["--kubeconfig", kubeconfig_arg.as_str()];
        full.extend_from_slice(args);
        let output = run_cli(&full, temp.path(), None);
        assert!(
            output.status.success(),
            "create failed for {args:?}: {}",
            stderr_of(&output)
        );
        assert!(
            stdout_of(&output).contains(expected),
            "expected `{expected}` in stdout for {args:?}, got {}",
            stdout_of(&output)
        );
    }
}

#[test]
fn cli_wave1_config_subcommands_rewrite_kubeconfig() {
    let temp = TempDir::new("config-wave1");
    let kubeconfig_path = temp.path().join("kubeconfig");
    let kubeconfig_text = "apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters:\n- name: test\n  cluster:\n    server: http://127.0.0.1:1\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: test\n    namespace: default\nusers:\n- name: test\n  user:\n    token: test-token\n";
    fs::write(&kubeconfig_path, kubeconfig_text).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let set_context_current = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "config",
            "set-context",
            "--current",
            "--namespace=prod",
        ],
        temp.path(),
        None,
    );
    assert!(
        set_context_current.status.success(),
        "set-context --current failed: {}",
        stderr_of(&set_context_current)
    );

    let view = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "config",
            "view",
            "--minify",
            "--raw",
        ],
        temp.path(),
        None,
    );
    assert!(view.status.success(), "view failed: {}", stderr_of(&view));
    assert!(stdout_of(&view).contains("namespace: prod"));

    let rename = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "config",
            "rename-context",
            "test",
            "renamed",
        ],
        temp.path(),
        None,
    );
    assert!(
        rename.status.success(),
        "rename failed: {}",
        stderr_of(&rename)
    );

    let current = run_cli(
        &["--kubeconfig", &kubeconfig_arg, "config", "current-context"],
        temp.path(),
        None,
    );
    assert!(current.status.success());
    assert_eq!(stdout_of(&current), "renamed\n");

    let set = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "config",
            "set",
            "preferences.colors",
            "true",
        ],
        temp.path(),
        None,
    );
    assert!(
        set.status.success(),
        "config set failed: {}",
        stderr_of(&set)
    );

    let unset = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "config",
            "unset",
            "preferences.colors",
        ],
        temp.path(),
        None,
    );
    assert!(
        unset.status.success(),
        "config unset failed: {}",
        stderr_of(&unset)
    );

    for args in [
        vec![
            "--kubeconfig",
            kubeconfig_arg.as_str(),
            "config",
            "delete-context",
            "renamed",
        ],
        vec![
            "--kubeconfig",
            kubeconfig_arg.as_str(),
            "config",
            "delete-cluster",
            "test",
        ],
        vec![
            "--kubeconfig",
            kubeconfig_arg.as_str(),
            "config",
            "delete-user",
            "test",
        ],
    ] {
        let output = run_cli(&args, temp.path(), None);
        assert!(
            output.status.success(),
            "config delete failed for {args:?}: {}",
            stderr_of(&output)
        );
    }
}

#[test]
fn cli_wave1_apply_prune_auth_reconcile_jsonpath_as_json_and_explain() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    let temp = TempDir::new("wave1-misc");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let jsonpath = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "get",
            "pods",
            "-o",
            "jsonpath-as-json={.items[*].metadata.name}",
        ],
        temp.path(),
        None,
    );
    assert!(
        jsonpath.status.success(),
        "jsonpath-as-json failed: {}",
        stderr_of(&jsonpath)
    );
    let json_text = stdout_of(&jsonpath);
    assert!(json_text.starts_with("[\n"), "{json_text}");
    assert!(json_text.ends_with("]\n"), "{json_text}");
    assert!(json_text.contains("\"pod-a\""), "{json_text}");

    let explain = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "explain",
            "deployment.spec.template",
        ],
        temp.path(),
        None,
    );
    assert!(
        explain.status.success(),
        "online explain failed: {}",
        stderr_of(&explain)
    );
    assert!(stdout_of(&explain).contains("KIND:     Deployment"));

    let manifest = temp.path().join("configmap.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: new-cm\n  labels:\n    app: web\ndata:\n  A: new\n",
    )
    .expect("write manifest");
    let manifest_arg = manifest.to_string_lossy().into_owned();
    server.store.lock().expect("store lock").insert(
        "/api/v1/namespaces/default/configmaps/old-cm".to_owned(),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"old-cm","namespace":"default","labels":{"app":"web"},"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{}"}},"data":{"A":"old"}}"#.to_owned(),
    );
    server.store.lock().expect("store lock").insert(
        "/api/v1/namespaces/default/configmaps/keep-cm".to_owned(),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"keep-cm","namespace":"default","labels":{"app":"web"}},"data":{"A":"keep"}}"#.to_owned(),
    );

    let apply_dry_run = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "apply",
            "-f",
            &manifest_arg,
            "--prune",
            "--all",
            "--prune-allowlist=core/v1/ConfigMap",
            "--dry-run=client",
        ],
        temp.path(),
        None,
    );
    assert!(
        apply_dry_run.status.success(),
        "apply prune dry-run failed: {}",
        stderr_of(&apply_dry_run)
    );
    let dry_out = stdout_of(&apply_dry_run);
    assert!(
        dry_out.contains("configmap/new-cm created (dry run)"),
        "{dry_out}"
    );
    assert!(
        dry_out.contains("configmap/old-cm pruned (dry run)"),
        "{dry_out}"
    );

    let apply = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "apply",
            "-f",
            &manifest_arg,
            "--prune",
            "--selector=app=web",
            "--prune-allowlist=core/v1/ConfigMap",
        ],
        temp.path(),
        None,
    );
    assert!(
        apply.status.success(),
        "apply prune failed: {}",
        stderr_of(&apply)
    );
    let apply_out = stdout_of(&apply);
    assert!(
        apply_out.contains("configmap/new-cm created"),
        "{apply_out}"
    );
    assert!(apply_out.contains("configmap/old-cm pruned"), "{apply_out}");
    {
        let store = server.store.lock().expect("store lock");
        assert!(
            store.contains_key("/api/v1/namespaces/default/configmaps/new-cm"),
            "new-cm missing"
        );
        assert!(
            !store.contains_key("/api/v1/namespaces/default/configmaps/old-cm"),
            "old-cm should have been pruned"
        );
        assert!(
            store.contains_key("/api/v1/namespaces/default/configmaps/keep-cm"),
            "keep-cm should remain"
        );
    }

    let rbac_manifest = temp.path().join("role.yaml");
    fs::write(
        &rbac_manifest,
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: reader\n  namespace: default\nrules:\n- apiGroups: [\"\"]\n  resources: [\"pods\"]\n  verbs: [\"get\", \"list\"]\n",
    )
    .expect("write rbac manifest");
    let rbac_arg = rbac_manifest.to_string_lossy().into_owned();
    let reconcile = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "auth",
            "reconcile",
            "-f",
            &rbac_arg,
            "--remove-extra-permissions",
            "--remove-extra-subjects",
            "--dry-run=client",
        ],
        temp.path(),
        None,
    );
    assert!(
        reconcile.status.success(),
        "auth reconcile failed: {}",
        stderr_of(&reconcile)
    );
    assert!(
        stdout_of(&reconcile)
            .contains("role.rbac.authorization.k8s.io/reader reconciled (dry run)"),
        "{}",
        stdout_of(&reconcile)
    );
}

#[test]
fn cli_wave1_logs_exec_and_rollout_flags_are_accepted() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    let temp = TempDir::new("wave1-stream");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let logs = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "logs",
            "pod-a",
            "-c",
            "web",
            "--since-time=2024-01-01T00:00:00Z",
            "--ignore-errors",
            "--max-log-requests=2",
        ],
        temp.path(),
        None,
    );
    assert!(logs.status.success(), "logs failed: {}", stderr_of(&logs));
    assert!(stdout_of(&logs).contains("log-line-one"));

    let exec = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "exec",
            "pod-a",
            "-c",
            "web",
            "-q",
            "--pod-running-timeout=5s",
            "--",
            "echo",
            "hi",
        ],
        temp.path(),
        None,
    );
    assert!(exec.status.success(), "exec failed: {}", stderr_of(&exec));
    assert!(stdout_of(&exec).contains("exec-ok"));

    let attach = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "attach",
            "pod-a",
            "-c",
            "web",
            "--quiet",
            "--pod-running-timeout",
            "3s",
        ],
        temp.path(),
        None,
    );
    assert!(
        attach.status.success(),
        "attach failed: {}",
        stderr_of(&attach)
    );

    let bad_revision = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "rollout",
            "history",
            "deployment",
            "web",
            "--revision=not-a-number",
        ],
        temp.path(),
        None,
    );
    assert_eq!(bad_revision.status.code(), Some(2));
    assert!(stderr_of(&bad_revision).contains("invalid --revision"));
}

#[test]
fn subcommand_help_exits_zero_without_plugin_fallback() {
    let temp = TempDir::new("subcommand-help");
    let plugin_dir = temp.path().join("create-plugins");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    write_plugin(
        &plugin_dir.join("kubectl-create-cronjob"),
        "#!/bin/sh\necho plugin-cronjob-invoked\n",
    );
    let base_path = std::env::var("PATH").unwrap_or_default();
    let path_env = format!("{}:{base_path}", plugin_dir.display());
    for args in [
        &["create", "cronjob", "--help"][..],
        &["create", "--help"][..],
        &["get", "-h"][..],
        &["apply", "--help"][..],
        &["delete", "--help"][..],
    ] {
        let output = run_cli(args, temp.path(), Some(&path_env));
        assert!(
            output.status.success(),
            "help failed for {args:?}: {}",
            stderr_of(&output)
        );
        let out = stdout_of(&output);
        assert!(out.contains("Usage:"), "{args:?} -> {out}");
        assert!(!out.contains("plugin-cronjob-invoked"), "{args:?} -> {out}");
    }
}

#[test]
fn subcommand_plugin_fallback_and_builtin_precedence() {
    let temp = TempDir::new("subcommand-plugin");
    let plugin_dir = temp.path().join("plugins");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    write_plugin(
        &plugin_dir.join("kubectl-create-foo"),
        "#!/bin/sh\necho \"create-foo:$*\"\necho \"KUBECTL_PATH=${KUBECTL_PATH:-<UNSET>}\"\n",
    );
    write_plugin(
        &plugin_dir.join("kubectl-create-cronjob"),
        "#!/bin/sh\necho plugin-cronjob-invoked\n",
    );
    let base_path = std::env::var("PATH").unwrap_or_default();
    let path_env = format!("{}:{base_path}", plugin_dir.display());

    let foo = run_cli(
        &["create", "foo", "alpha", "--bar"],
        temp.path(),
        Some(&path_env),
    );
    assert!(
        foo.status.success(),
        "create foo plugin failed: {}",
        stderr_of(&foo)
    );
    let foo_out = stdout_of(&foo);
    assert!(foo_out.contains("create-foo:alpha --bar"), "{foo_out}");
    assert!(
        !foo_out.contains("KUBECTL_PATH=<UNSET>"),
        "plugin KUBECTL_PATH missing: {foo_out}"
    );

    let missing = run_cli(&["create", "missing-plugin"], temp.path(), Some(&path_env));
    assert!(!missing.status.success());
    assert!(
        stderr_of(&missing).contains("unknown create subcommand `missing-plugin`"),
        "{}",
        stderr_of(&missing)
    );

    let help = run_cli(
        &["create", "cronjob", "--help"],
        temp.path(),
        Some(&path_env),
    );
    assert!(
        help.status.success(),
        "built-in create cronjob help failed: {}",
        stderr_of(&help)
    );
    let help_out = stdout_of(&help);
    assert!(help_out.contains("Usage:"), "{help_out}");
    assert!(!help_out.contains("plugin-cronjob-invoked"), "{help_out}");
}

#[test]
fn combined_short_boolean_flags_for_exec_and_run() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    let temp = TempDir::new("combined-short-flags");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let exec = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "exec",
            "pod-a",
            "-it",
            "--",
            "ls",
            "-la",
        ],
        temp.path(),
        None,
    );
    assert!(
        exec.status.success(),
        "exec combined flags failed: {}",
        stderr_of(&exec)
    );
    assert_eq!(stdout_of(&exec), "exec-ok\n");

    let run = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "run",
            "demo",
            "--image=nginx",
            "-it",
            "--dry-run=client",
        ],
        temp.path(),
        None,
    );
    assert!(
        run.status.success(),
        "run combined flags failed: {}",
        stderr_of(&run)
    );
    assert!(
        stdout_of(&run).contains("pod/demo created (dry run)"),
        "{}",
        stdout_of(&run)
    );
}

#[cfg(unix)]
#[test]
fn kubectl_path_env_is_injected_from_invoked_symlink() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("kubectl-path");
    let kubectl_dir = temp.path().join("symlink-bin");
    let plugin_dir = temp.path().join("plugins");
    fs::create_dir_all(&kubectl_dir).expect("kubectl dir");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let kubectl_link = kubectl_dir.join("kubectl");
    symlink(env!("CARGO_BIN_EXE_kctl"), &kubectl_link).expect("symlink kubectl");
    write_plugin(
        &plugin_dir.join("kubectl-baz"),
        "#!/bin/sh\necho \"I am plugin baz\"\necho \"KUBECTL_PATH=${KUBECTL_PATH:-<UNSET>}\"\necho \"CUSTOM_ENV_VAR=${CUSTOM_ENV_VAR:-<UNSET>}\"\n",
    );
    let path_env = format!("{}:{}", kubectl_dir.display(), plugin_dir.display());

    let output = Command::new("/bin/sh")
        .args(["-c", "kubectl baz"])
        .env("PATH", &path_env)
        .env("HOME", temp.path())
        .env_remove("KUBECONFIG")
        .env("KUBECTL_PATH", "invalid")
        .env("CUSTOM_ENV_VAR", "abc")
        .output()
        .expect("run kubectl via symlink");
    assert!(
        output.status.success(),
        "plugin failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("I am plugin baz"), "{out}");
    assert!(
        out.contains(&format!("KUBECTL_PATH={}\n", kubectl_link.display())),
        "{out}"
    );
    assert!(!out.contains("KUBECTL_PATH=invalid"), "{out}");
    assert!(out.contains("CUSTOM_ENV_VAR=abc"), "{out}");

    let direct = Command::new(&kubectl_link)
        .arg("baz")
        .env("PATH", &path_env)
        .env("HOME", temp.path())
        .env_remove("KUBECONFIG")
        .env("KUBECTL_PATH", "invalid")
        .env_remove("CUSTOM_ENV_VAR")
        .output()
        .expect("run symlink directly");
    assert!(
        direct.status.success(),
        "direct plugin failed: {}",
        String::from_utf8_lossy(&direct.stderr)
    );
    let direct_out = String::from_utf8_lossy(&direct.stdout);
    assert!(
        direct_out.contains(&format!("KUBECTL_PATH={}\n", kubectl_link.display())),
        "{direct_out}"
    );
    assert!(
        direct_out.contains("CUSTOM_ENV_VAR=<UNSET>"),
        "{direct_out}"
    );
}

#[test]
fn unknown_command_and_help_localization_match_upstream() {
    let temp = TempDir::new("results-help");
    let list = run_cli(&["list"], temp.path(), Some(""));
    assert_eq!(list.status.code(), Some(1));
    assert!(list.stdout.is_empty(), "{}", stdout_of(&list));
    assert_eq!(
        stderr_of(&list),
        "error: unknown command \"list\" for \"kubectl\"\n\nDid you mean this?\n\tget\n"
    );

    let run_lang = |args: &[&str], lang: &str| -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kctl"));
        command
            .args(args)
            .env("HOME", temp.path())
            .env_remove("KUBECONFIG")
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .env("LANG", lang)
            .env("PATH", "");
        command.output().expect("run kctl")
    };
    let help_en = run_lang(&["help"], "C");
    assert!(help_en.status.success(), "{}", stderr_of(&help_en));
    assert!(stdout_of(&help_en).contains("Modify kubeconfig files"));

    for (lang, expected) in [
        ("de_DE.UTF8", "Verändere kubeconfig Dateien"),
        ("en_US.UTF8", "Modify kubeconfig files"),
        ("fr_FR.UTF8", "Modifier des fichiers kubeconfig"),
        ("it_IT.UTF8", "Modifica i file kubeconfig"),
        ("ja_JP.UTF8", "kubeconfigを変更する"),
        ("ko_KR.UTF8", "kubeconfig 파일을 수정합니다"),
        ("pt_BR.UTF8", "Edita o arquivo kubeconfig"),
        ("zh_CN.UTF8", "修改 kubeconfig 文件"),
        ("zh_TW.UTF8", "修改 kubeconfig 檔案"),
    ] {
        let output = run_lang(&["help"], lang);
        assert!(output.status.success(), "{lang}: {}", stderr_of(&output));
        assert!(stdout_of(&output).contains(expected), "{lang}");
    }

    for (lang, expected) in [
        ("C", "Mark node as schedulable."),
        ("de_DE.UTF-8", "Markiere Knoten als schedulable."),
        ("fr_FR.UTF-8", "Mark node as schedulable."),
        ("it_IT.UTF-8", "Contrassegna il nodo come programmabile."),
        (
            "ja_JP.UTF-8",
            "Nodeをスケジュール可能な状態としてマークする。",
        ),
        ("ko_KR.UTF-8", "Mark node as schedulable."),
        (
            "pt_BR.UTF-8",
            "Remove a restrição de execução de workloads no node.",
        ),
        ("zh_CN.UTF-8", "标记节点为可调度。"),
        ("zh_TW.UTF-8", "Mark node as schedulable."),
    ] {
        let output = run_lang(&["uncordon", "--help"], lang);
        assert!(output.status.success(), "{lang}: {}", stderr_of(&output));
        assert!(stdout_of(&output).contains(expected), "{lang}");
    }
}

#[test]
fn subcommand_help_emits_upstream_footer_lines() {
    let temp = TempDir::new("help-footer");
    let cases: &[(&[&str], &str)] = &[
        (
            &["--help"],
            "Use \"kubectl <command> --help\" for more information about a given command.",
        ),
        (
            &["help"],
            "Use \"kubectl <command> --help\" for more information about a given command.",
        ),
        (
            &["apply", "--help"],
            "Use \"kubectl apply <command> --help\" for more information about a given command.",
        ),
        (
            &["auth", "--help"],
            "Use \"kubectl auth <command> --help\" for more information about a given command.",
        ),
        (
            &["certificate", "--help"],
            "Use \"kubectl certificate <command> --help\" for more information about a given command.",
        ),
        (
            &["cluster-info", "--help"],
            "Use \"kubectl cluster-info <command> --help\" for more information about a given command.",
        ),
        (
            &["config", "--help"],
            "Use \"kubectl config <command> --help\" for more information about a given command.",
        ),
        (
            &["create", "--help"],
            "Use \"kubectl create <command> --help\" for more information about a given command.",
        ),
        (
            &["create", "secret", "--help"],
            "Use \"kubectl create secret <command> --help\" for more information about a given command.",
        ),
        (
            &["create", "service", "--help"],
            "Use \"kubectl create service <command> --help\" for more information about a given command.",
        ),
        (
            &["plugin", "--help"],
            "Use \"kubectl plugin <command> --help\" for more information about a given command.",
        ),
        (
            &["rollout", "--help"],
            "Use \"kubectl rollout <command> --help\" for more information about a given command.",
        ),
        (
            &["set", "--help"],
            "Use \"kubectl set <command> --help\" for more information about a given command.",
        ),
        (
            &["top", "--help"],
            "Use \"kubectl top <command> --help\" for more information about a given command.",
        ),
    ];
    for &(args, expected) in cases {
        let output = run_cli(args, temp.path(), Some(""));
        assert!(output.status.success(), "{args:?}: {}", stderr_of(&output));
        assert!(stdout_of(&output).contains(expected), "{args:?}");
    }
}

fn run_kctl_env(args: &[&str], home: &Path, envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kctl"));
    command.args(args);
    command.env("HOME", home);
    command.env_remove("KUBECONFIG");
    command.env_remove("KUBERC");
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run kctl")
}

#[test]
fn kuberc_set_view_validation_and_kubec_off() {
    let temp = TempDir::new("kuberc");
    let kuberc_path = temp.path().join("kuberc_file");
    fs::write(
        &kuberc_path,
        "apiVersion: kubectl.config.k8s.io/v1\nkind: Preference\n",
    )
    .expect("write kuberc");
    let path_arg = kuberc_path.to_string_lossy().into_owned();
    let kuberc_flag = format!("--kuberc={path_arg}");
    let set = |args: &[&str]| run_kctl_env(args, temp.path(), &[]);

    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=defaults",
        "--command=apply",
        "--option=server-side=true",
        "--option=dry-run=server",
        "--option=validate=strict",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=defaults",
        "--command=get",
        "--option=namespace=test-kuberc-ns",
        "--option=output=json",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=aliases",
        "--name=runx",
        "--command=run",
        "--option=image=nginx",
        "--appendarg=test-pod-2",
        "--appendarg=--",
        "--appendarg=custom-arg1",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=credentialplugin",
        "--policy=Allowlist",
        "--allowlist-entry=command=foobar",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));

    let output = set(&["kuberc", "view", &kuberc_flag]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let view = stdout_of(&output);
    assert!(
        view.contains("apiVersion: kubectl.config.k8s.io/v1"),
        "{view}"
    );
    assert!(view.contains("kind: Preference"), "{view}");
    assert!(view.contains("command: apply"), "{view}");
    assert!(view.contains("name: runx"), "{view}");
    assert!(view.contains("server-side"), "{view}");
    assert!(view.contains("credentialPluginPolicy: Allowlist"), "{view}");
    assert!(view.contains("command: foobar"), "{view}");
    assert!(view.contains("default: json"), "{view}");

    let output = set(&["kuberc", "view", &kuberc_flag, "-o", "json"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let json = stdout_of(&output);
    assert!(
        json.contains("\"apiVersion\": \"kubectl.config.k8s.io/v1\""),
        "{json}"
    );
    assert!(json.contains("\"kind\": \"Preference\""), "{json}");

    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=defaults",
        "--command=get",
        "--option=output=yaml",
    ]);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output)
            .contains("defaults for command \"get\" already exist, use --overwrite to replace"),
        "{}",
        stderr_of(&output)
    );

    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=defaults",
        "--command=get",
        "--option=output=yaml",
        "--overwrite",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let output = set(&["kuberc", "view", &kuberc_flag]);
    let view = stdout_of(&output);
    assert!(view.contains("default: yaml"), "{view}");
    assert!(view.contains("default: test-kuberc-ns"), "{view}");

    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=aliases",
        "--name=runx",
        "--command=run",
        "--overwrite",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=aliases",
        "--name=runx",
        "--command=run",
    ]);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("alias \"runx\" already exists, use --overwrite to replace"),
        "{}",
        stderr_of(&output)
    );

    let error_cases: &[(&[&str], &str)] = &[
        (
            &["kuberc", "set", &kuberc_flag, "--command=get"],
            "required flag(s) \"section\" not set",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=defaults",
                "--option=output=wide",
            ],
            "--command is required when --section=aliases or --section=defaults",
        ),
        (
            &["kuberc", "set", &kuberc_flag, "--section=credentialplugin"],
            "--policy is required when --section=credentialplugin",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=credentialplugin",
                "--policy=Allowlist",
            ],
            "--allowlist-entry is required when --section=credentialplugin and --policy=Allowlist",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=credentialplugin",
                "--policy=Foo",
            ],
            "--policy must be  \"AllowAll\", \"DenyAll\", or \"Allowlist\", got: Foo",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=credentialplugin",
                "--policy=AllowAll",
                "--allowlist-entry=command=foobar",
            ],
            "--allowlist-entry may only be used when --section=credentialplugin and --policy=Allowlist",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=credentialplugin",
                "--policy=Allowlist",
                "--allowlist-entry=calvinball=foobar",
            ],
            "unrecognized allowlist entry field: \"calvinball\"",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=credentialplugin",
                "--policy=Allowlist",
                "--allowlist-entry=command=barbaz",
                "--allowlist-entry=name=foobar",
            ],
            "allowlist entry field \"name\" is deprecated, use \"command\" instead",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=credentialplugin",
                "--policy=Allowlist",
                "--allowlist-entry=name_foobar",
            ],
            "improperly formatted allowlist entry: \"name_foobar\"",
        ),
        (
            &[
                "kuberc",
                "set",
                &kuberc_flag,
                "--section=credentialplugin",
                "--policy=Allowlist",
                "--allowlist-entry=command=",
            ],
            "empty value in allowlist entry for field \"command\"",
        ),
    ];
    for (args, expected) in error_cases {
        let output = set(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr_of(&output).contains(expected),
            "{args:?}: {}",
            stderr_of(&output)
        );
    }

    let output = set(&[
        "kuberc",
        "set",
        &kuberc_flag,
        "--section=credentialplugin",
        "--policy=AllowAll",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let output = set(&["kuberc", "view", &kuberc_flag]);
    let view = stdout_of(&output);
    assert!(view.contains("credentialPluginPolicy: AllowAll"), "{view}");
    assert!(!view.contains("command: foobar"), "{view}");

    let output = run_kctl_env(&["kuberc", "view"], temp.path(), &[("KUBERC", "off")]);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("KUBERC is disabled via KUBERC=off environment variable"),
        "{}",
        stderr_of(&output)
    );
    let output = run_kctl_env(
        &["kuberc", "set", "--section=defaults", "--command=get"],
        temp.path(),
        &[("KUBERC", "off")],
    );
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("KUBERC is disabled via KUBERC=off environment variable"),
        "{}",
        stderr_of(&output)
    );
    let output = run_kctl_env(
        &["getn", "--kuberc", &path_arg],
        temp.path(),
        &[("KUBERC", "off")],
    );
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("KUBERC=off and passing kuberc flag are mutually exclusive"),
        "{}",
        stderr_of(&output)
    );
    let output = run_kctl_env(&["getn"], temp.path(), &[("KUBERC", "off")]);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("unknown command \"getn\" for \"kubectl\""),
        "{}",
        stderr_of(&output)
    );
}

#[test]
fn offline_local_patch_label_and_set_dispatch_without_kubeconfig() {
    let temp = TempDir::new("offline-local");
    let manifest = temp.path().join("pod.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n  labels:\n    app: web\nspec:\n  containers:\n  - name: c\n    image: nginx\n",
    )
    .expect("write manifest");
    let manifest_arg = manifest.to_string_lossy().into_owned();

    let output = run_kctl_env(
        &[
            "patch",
            "--local",
            "-f",
            &manifest_arg,
            "--type=merge",
            "-p",
            "{\"metadata\":{\"labels\":{\"env\":\"test\"}}}",
            "-o",
            "yaml",
        ],
        temp.path(),
        &[],
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    let patched = stdout_of(&output);
    assert!(patched.contains("env: test"), "{patched}");
    assert!(patched.contains("kind: Pod"), "{patched}");

    let output = run_kctl_env(
        &[
            "label",
            "--local",
            "-f",
            &manifest_arg,
            "--overwrite",
            "tier=backend",
            "-o",
            "yaml",
        ],
        temp.path(),
        &[],
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    let labelled = stdout_of(&output);
    assert!(labelled.contains("tier: backend"), "{labelled}");

    let output = run_kctl_env(
        &[
            "set",
            "selector",
            "--local",
            "-f",
            &manifest_arg,
            "app=web",
            "-o",
            "yaml",
        ],
        temp.path(),
        &[],
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(stdout_of(&output).contains("app: web"));
}

#[cfg(unix)]
async fn read_ws_client_frame<R>(io: &mut R) -> std::io::Result<Option<(u8, Vec<u8>)>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut header = [0u8; 2];
    match tokio::io::AsyncReadExt::read_exact(io, &mut header).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let opcode = header[0] & 0x0f;
    let masked = (header[1] & 0x80) != 0;
    let short_len = header[1] & 0x7f;
    let payload_len = if short_len < 126 {
        usize::from(short_len)
    } else if short_len == 126 {
        let mut ext = [0u8; 2];
        tokio::io::AsyncReadExt::read_exact(io, &mut ext).await?;
        usize::from(u16::from_be_bytes(ext))
    } else {
        let mut ext = [0u8; 8];
        tokio::io::AsyncReadExt::read_exact(io, &mut ext).await?;
        usize::try_from(u64::from_be_bytes(ext)).unwrap_or(0)
    };
    let mask = if masked {
        let mut key = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(io, &mut key).await?;
        Some(key)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    tokio::io::AsyncReadExt::read_exact(io, &mut payload).await?;
    if let Some(key) = mask {
        for (idx, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[idx % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

#[derive(Default)]
struct ExecProbeState {
    queries: Vec<String>,
    #[cfg(unix)]
    resizes: Vec<String>,
    #[cfg(unix)]
    stdin_bytes: Vec<u8>,
}

fn start_exec_probe_server(interactive: bool) -> (String, Arc<Mutex<ExecProbeState>>) {
    let state = Arc::new(Mutex::new(ExecProbeState::default()));
    let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(1);
    let server_state = Arc::clone(&state);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("probe runtime");
        runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind probe server");
            let addr = listener.local_addr().expect("probe addr");
            sender
                .send(format!("http://{addr}"))
                .expect("send probe url");
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&server_state);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |mut req: Request<Incoming>| {
                        let req_state = Arc::clone(&conn_state);
                        async move {
                            let path = req.uri().path().to_owned();
                            let query = req.uri().query().unwrap_or_default().to_owned();
                            let is_upgrade = req
                                .headers()
                                .get("upgrade")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
                            if !is_upgrade || !path.ends_with("/exec") {
                                let (parts, body) = req.into_parts();
                                let method = parts.method.as_str().to_owned();
                                let body_bytes = body
                                    .collect()
                                    .await
                                    .map(http_body_util::Collected::to_bytes)
                                    .unwrap_or_default();
                                let empty_store: Store = Arc::new(Mutex::new(BTreeMap::new()));
                                return Ok::<_, Infallible>(handle_method(
                                    &method,
                                    &path,
                                    &body_bytes,
                                    &empty_store,
                                ));
                            }
                            req_state.lock().expect("state lock").queries.push(query);
                            let key = req
                                .headers()
                                .get("sec-websocket-key")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default()
                                .to_owned();
                            let offered = req
                                .headers()
                                .get("sec-websocket-protocol")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default()
                                .to_owned();
                            let selected = if offered.contains("v5.channel.k8s.io") {
                                "v5.channel.k8s.io"
                            } else if offered.contains("v4.channel.k8s.io") {
                                "v4.channel.k8s.io"
                            } else {
                                "channel.k8s.io"
                            };
                            let accept = compute_ws_accept(&key);
                            let on_upgrade = hyper::upgrade::on(&mut req);
                            #[cfg(unix)]
                            let ws_state = Arc::clone(&req_state);
                            tokio::spawn(async move {
                                let Ok(upgraded) = on_upgrade.await else {
                                    return;
                                };
                                let mut io = TokioIo::new(upgraded);
                                if !interactive {
                                    let _sent = send_ws_channel(&mut io, 1, b"ok\n").await;
                                    let _sent = send_ws_channel(
                                        &mut io,
                                        3,
                                        br#"{"metadata":{},"status":"Success"}"#,
                                    )
                                    .await;
                                    let _closed = send_ws_frame(&mut io, 8, &[]).await;
                                    return;
                                }
                                #[cfg(unix)]
                                drive_interactive_probe(&mut io, &ws_state).await;
                            });
                            let mut response = Response::new(Full::new(Bytes::new()));
                            *response.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
                            let headers = response.headers_mut();
                            headers.insert(
                                http::header::CONNECTION,
                                http::HeaderValue::from_static("Upgrade"),
                            );
                            headers.insert(
                                http::header::UPGRADE,
                                http::HeaderValue::from_static("websocket"),
                            );
                            headers.insert(
                                http::header::HeaderName::from_static("sec-websocket-accept"),
                                http::HeaderValue::from_str(&accept).expect("accept"),
                            );
                            headers.insert(
                                http::header::HeaderName::from_static("sec-websocket-protocol"),
                                http::HeaderValue::from_static(selected),
                            );
                            Ok::<_, Infallible>(response)
                        }
                    });
                    let _serve = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await;
                });
            }
        });
    });
    let base_url = receiver.recv().expect("probe base url");
    (base_url, state)
}

#[cfg(unix)]
async fn drive_interactive_probe<IO>(io: &mut IO, state: &Arc<Mutex<ExecProbeState>>)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut saw_initial = false;
    let mut saw_ctrl_c = false;
    while let Ok(Some((opcode, payload))) = read_ws_client_frame(io).await {
        match opcode {
            8 => break,
            9 => {
                let _pong = send_ws_frame(io, 10, &payload).await;
            }
            2 => {
                let Some((&channel, body)) = payload.split_first() else {
                    continue;
                };
                if channel == 4 {
                    let text = String::from_utf8_lossy(body).into_owned();
                    state.lock().expect("state lock").resizes.push(text.clone());
                    if !saw_initial && text == r#"{"Width":100,"Height":35}"# {
                        saw_initial = true;
                        let _sent = send_ws_channel(io, 1, b"STEP1").await;
                    } else if saw_ctrl_c && text == r#"{"Width":120,"Height":40}"# {
                        let _sent =
                            send_ws_channel(io, 3, br#"{"metadata":{},"status":"Success"}"#).await;
                        let _closed = send_ws_frame(io, 8, &[]).await;
                        break;
                    }
                } else if channel == 0 {
                    state
                        .lock()
                        .expect("state lock")
                        .stdin_bytes
                        .extend_from_slice(body);
                    if saw_initial && !saw_ctrl_c && body.contains(&0x03) {
                        saw_ctrl_c = true;
                        let _sent = send_ws_channel(io, 1, b"STEP2").await;
                    }
                }
            }
            _ => {}
        }
    }
}

#[test]
fn cli_exec_non_tty_piped_stdin_downgrades_tty() {
    let (base_url, state) = start_exec_probe_server(false);
    let temp = TempDir::new("exec-non-tty");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let output = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "exec",
            "-it",
            "pod/p",
            "--",
            "echo",
            "hi",
        ],
        temp.path(),
        Some(""),
    );
    assert!(output.status.success(), "stderr: {}", stderr_of(&output));
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("Unable to use a TTY - input is not a terminal or the right kind of file"),
        "expected TTY downgrade warning in stderr, got: {stderr:?}"
    );
    let guard = state.lock().expect("state lock");
    let query = guard.queries.first().expect("recorded exec query");
    assert!(
        query.contains("stderr=true"),
        "expected stderr=true in query, got: {query:?}"
    );
    assert!(
        !query.contains("tty=true"),
        "expected tty disabled in query (build_request omits tty when false), got: {query:?}"
    );
}

#[cfg(unix)]
#[test]
fn cli_exec_pty_raw_mode_resize_ctrl_c_and_restore() {
    if Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        return;
    }

    let (base_url, state) = start_exec_probe_server(true);
    let temp = TempDir::new("exec-pty");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let script = r#"
import fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time

kctl, kc = sys.argv[1], sys.argv[2]
master, slave = pty.openpty()
try:
    attrs = termios.tcgetattr(slave)
    attrs[3] |= termios.ECHO | termios.ICANON
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 35, 100, 0, 0))
    proc = subprocess.Popen(
        [kctl, "--kubeconfig", kc, "exec", "-it", "pod/p", "--", "/bin/sh"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
    )

    buf = b""
    def wait_for(marker, timeout=10.0):
        global buf
        deadline = time.monotonic() + timeout
        while marker not in buf:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise RuntimeError(f"timed out waiting for {marker!r}; buf={buf!r}; poll={proc.poll()}")
            r, _, _ = select.select([master], [], [], min(rem, 0.05))
            if r:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
            elif proc.poll() is not None:
                raise RuntimeError(f"kctl exited early waiting for {marker!r}; rc={proc.poll()}; buf={buf!r}")

    wait_for(b"STEP1")
    os.write(master, b"\x03")
    wait_for(b"STEP2")
    if proc.poll() is not None:
        raise RuntimeError(f"kctl exited after Ctrl-C: {proc.poll()}")
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    os.kill(proc.pid, signal.SIGWINCH)

    deadline = time.monotonic() + 10.0
    while proc.poll() is None and time.monotonic() < deadline:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                buf += os.read(master, 4096)
            except OSError:
                break
    rc = proc.wait(timeout=2.0)
    after = termios.tcgetattr(slave)
    echo_on = bool(after[3] & termios.ECHO)
    icanon_on = bool(after[3] & termios.ICANON)
    if rc != 0 or not echo_on or not icanon_on:
        raise RuntimeError(f"rc={rc} echo={echo_on} icanon={icanon_on} buf={buf!r}")
    print("OK")
finally:
    os.close(master)
    os.close(slave)
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_kctl"))
        .arg(&kubeconfig_arg)
        .output()
        .expect("run python3 pty harness");
    assert!(
        output.status.success(),
        "pty harness failed: stdout={:?} stderr={:?}",
        stdout_of(&output),
        stderr_of(&output)
    );
    assert!(stdout_of(&output).contains("OK"));

    let guard = state.lock().expect("state lock");
    let query = guard.queries.first().expect("recorded exec query");
    assert!(
        query.contains("tty=true"),
        "expected tty=true in query, got: {query:?}"
    );
    assert!(
        query.contains("stderr=false"),
        "expected stderr=false in query, got: {query:?}"
    );
    assert!(
        guard
            .resizes
            .iter()
            .any(|r| r == r#"{"Width":100,"Height":35}"#),
        "missing initial resize event: {:?}",
        guard.resizes
    );
    assert!(
        guard.stdin_bytes.contains(&0x03),
        "missing literal 0x03 on stdin channel: {:?}",
        guard.stdin_bytes
    );
    assert!(
        guard
            .resizes
            .iter()
            .any(|r| r == r#"{"Width":120,"Height":40}"#),
        "missing updated resize event: {:?}",
        guard.resizes
    );
}

#[test]
fn cli_api_resources_namespaced_and_empty_api_group_filters() {
    let server = MockServer::start();
    let temp = TempDir::new("api-resources-filters");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let all = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "-o",
            "name",
        ],
        temp.path(),
        None,
    );
    assert!(all.status.success(), "{}", stderr_of(&all));
    let all_stdout = stdout_of(&all);
    let all_lines: Vec<&str> = all_stdout.lines().collect();
    assert!(all_lines.contains(&"pods"), "all: {all_lines:?}");
    assert!(all_lines.contains(&"nodes"), "all: {all_lines:?}");
    assert!(
        all_lines.contains(&"deployments.apps"),
        "all: {all_lines:?}"
    );
    assert!(
        all_lines.contains(&"clusterroles.rbac.authorization.k8s.io"),
        "all: {all_lines:?}"
    );

    let non_namespaced = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--namespaced=false",
            "-o",
            "name",
        ],
        temp.path(),
        None,
    );
    assert!(
        non_namespaced.status.success(),
        "{}",
        stderr_of(&non_namespaced)
    );
    let non_ns_stdout = stdout_of(&non_namespaced);
    let non_ns_lines: Vec<&str> = non_ns_stdout.lines().collect();
    assert!(non_ns_lines.contains(&"nodes"), "non-ns: {non_ns_lines:?}");
    assert!(
        non_ns_lines.contains(&"namespaces"),
        "non-ns: {non_ns_lines:?}"
    );
    assert!(
        non_ns_lines.contains(&"clusterroles.rbac.authorization.k8s.io"),
        "non-ns: {non_ns_lines:?}"
    );
    assert!(!non_ns_lines.contains(&"pods"), "non-ns: {non_ns_lines:?}");
    assert!(
        !non_ns_lines.contains(&"deployments.apps"),
        "non-ns: {non_ns_lines:?}"
    );
    assert!(
        !non_ns_lines.contains(&"roles.rbac.authorization.k8s.io"),
        "non-ns: {non_ns_lines:?}"
    );

    let core_inline = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--api-group=",
            "-o",
            "name",
        ],
        temp.path(),
        None,
    );
    assert!(core_inline.status.success(), "{}", stderr_of(&core_inline));
    let core_inline_stdout = stdout_of(&core_inline);
    let core_lines: Vec<&str> = core_inline_stdout.lines().collect();
    assert!(core_lines.contains(&"pods"), "core: {core_lines:?}");
    assert!(core_lines.contains(&"nodes"), "core: {core_lines:?}");
    assert!(
        core_lines.iter().all(|line| !line.contains('.')),
        "expected only core group resources, got: {core_lines:?}"
    );

    let core_separate = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--api-group",
            "",
            "-o",
            "name",
        ],
        temp.path(),
        None,
    );
    assert!(
        core_separate.status.success(),
        "{}",
        stderr_of(&core_separate)
    );
    assert_eq!(stdout_of(&core_separate), core_inline_stdout);

    let core_non_namespaced = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--namespaced=false",
            "--api-group=",
            "-o",
            "name",
        ],
        temp.path(),
        None,
    );
    assert!(
        core_non_namespaced.status.success(),
        "{}",
        stderr_of(&core_non_namespaced)
    );
    let core_non_ns_stdout = stdout_of(&core_non_namespaced);
    let core_non_ns_lines: Vec<&str> = core_non_ns_stdout.lines().collect();
    assert!(
        core_non_ns_lines.contains(&"nodes"),
        "core non-ns: {core_non_ns_lines:?}"
    );
    assert!(
        core_non_ns_lines.contains(&"namespaces"),
        "core non-ns: {core_non_ns_lines:?}"
    );
    assert!(
        !core_non_ns_lines.contains(&"pods"),
        "core non-ns: {core_non_ns_lines:?}"
    );
    assert!(
        core_non_ns_lines.iter().all(|line| !line.contains('.')),
        "expected only core non-namespaced resources, got: {core_non_ns_lines:?}"
    );
}

#[test]
fn cli_api_resources_categories_verbs_sort_by_and_wide_categories() {
    let server = MockServer::start();
    let temp = TempDir::new("api-resources-parity");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let by_category = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--categories=all",
            "--sort-by=name",
            "-o",
            "name",
        ],
        temp.path(),
        None,
    );
    assert!(by_category.status.success(), "{}", stderr_of(&by_category));
    assert_eq!(stdout_of(&by_category), "deployments.apps\npods\n");

    let by_kind = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--verbs=get,list",
            "--sort-by=kind",
            "--no-headers",
        ],
        temp.path(),
        None,
    );
    assert!(by_kind.status.success(), "{}", stderr_of(&by_kind));
    let by_kind_stdout = stdout_of(&by_kind);
    let kinds: Vec<&str> = by_kind_stdout
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .collect();
    assert!(kinds.len() >= 5, "{kinds:?}");
    assert!(kinds.windows(2).all(|pair| pair[0] <= pair[1]), "{kinds:?}");

    let wide = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--categories",
            "all",
            "-o",
            "wide",
        ],
        temp.path(),
        None,
    );
    assert!(wide.status.success(), "{}", stderr_of(&wide));
    let wide_stdout = stdout_of(&wide);
    let wide_header = wide_stdout.lines().next().unwrap_or("");
    assert!(
        wide_header.contains("VERBS") && wide_header.contains("CATEGORIES"),
        "{wide_stdout}"
    );
    assert!(
        wide_stdout
            .lines()
            .any(|line| line.starts_with("pods ") && line.ends_with("all")),
        "{wide_stdout}"
    );

    let bad_sort = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "api-resources",
            "--sort-by=bogus",
        ],
        temp.path(),
        None,
    );
    assert!(!bad_sort.status.success());
    assert!(
        stderr_of(&bad_sort).contains("--sort-by accepts only name or kind"),
        "{}",
        stderr_of(&bad_sort)
    );
}

#[test]
fn cli_get_label_columns_and_jsonpath_file() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    let temp = TempDir::new("get-parity");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let expr_path = temp.path().join("pods.jsonpath");
    fs::write(&expr_path, "{.items[*].metadata.name}").expect("write jsonpath file");
    let jpf_flag = format!("jsonpath-file={}", expr_path.display());

    let jpf = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "get",
            "pods",
            "-o",
            &jpf_flag,
        ],
        temp.path(),
        None,
    );
    assert!(jpf.status.success(), "{}", stderr_of(&jpf));
    assert_eq!(stdout_of(&jpf), "pod-a");

    let label_cols = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "get",
            "pods",
            "-L",
            "app",
            "--show-labels",
        ],
        temp.path(),
        None,
    );
    assert!(label_cols.status.success(), "{}", stderr_of(&label_cols));
    let out = stdout_of(&label_cols);
    let headers: Vec<&str> = out
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert!(headers.ends_with(&["APP", "LABELS"]), "{out}");
}

#[test]
fn cli_get_output_watch_events_requires_watch() {
    let server = MockServer::start();
    server.seed_pod("pod-a");
    let temp = TempDir::new("get-output-watch-events");
    let kubeconfig_path = temp.path().join("kubeconfig");
    fs::write(&kubeconfig_path, kubeconfig(&server.base_url)).expect("write kubeconfig");
    let kubeconfig_arg = kubeconfig_path.to_string_lossy().into_owned();

    let result = run_cli(
        &[
            "--kubeconfig",
            &kubeconfig_arg,
            "get",
            "pods",
            "--output-watch-events",
        ],
        temp.path(),
        None,
    );
    assert!(!result.status.success());
    assert!(
        stderr_of(&result)
            .contains("--output-watch-events option can only be used with --watch or --watch-only"),
        "{}",
        stderr_of(&result)
    );
}

#[test]
fn get_help_is_upstreams_text() {
    let expected = include_str!("../src/help/get.txt");
    assert_eq!(expected.lines().count(), 125);
    for flag in ["--help", "-h"] {
        let output = run_cli(&["get", flag], &std::env::temp_dir(), None);
        assert!(output.status.success());
        assert_eq!(stdout_of(&output), expected);
    }
}
