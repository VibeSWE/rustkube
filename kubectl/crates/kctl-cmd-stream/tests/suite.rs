//! End-to-end tests for `kctl-cmd-stream` against a local mock Kubernetes API server.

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
    clippy::too_many_arguments,
    clippy::cast_possible_truncation
)]

use std::convert::Infallible;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use kctl_client::{ClientOptions, KubeClient, ResolvedClientConfig};
use kctl_cmd_core::CommandContext;
use kctl_cmd_stream::{
    AttachArgs, CpArgs, DebugArgs, DebugProfile, DebugTarget, ExecArgs, LogsArgs, PortForwardArgs,
    ProxyArgs, ResizeEvent, parse_port_mapping, run_attach, run_cp, run_debug,
    run_debug_with_attach, run_exec, run_exec_with_resize, run_logs, run_port_forward, run_proxy,
    wait_for_container_running,
};
use kctl_discovery::RestMapper;
use kctl_dyndoc::{DynDoc, ParseLimits, ScratchBuf, parse_json};
use kctl_kubeconfig::SecretString;
use kctl_stream::{
    ChannelId, SpdyControlType, SpdyDecoder, SpdyFrameRef, WsDecoder, WsOpcode, compute_ws_accept,
    decode_resize_frame, encode_spdy_data_frame, encode_spdy_ping, encode_tar_end_of_archive,
    encode_tar_header, encode_tar_padding,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

const VERSION_JSON: &str = r#"{"major":"1","minor":"30","gitVersion":"v1.30.0","gitCommit":"abc123","gitTreeState":"clean","buildDate":"2024-01-01T00:00:00Z","goVersion":"go1.22.0","compiler":"gc","platform":"linux/amd64"}"#;
const EXIT42_STATUS: &str = r#"{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"42"}]}}"#;
const EXIT7_STATUS: &str = r#"{"metadata":{},"status":"Failure","message":"spdy command failed","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"7"}]}}"#;

#[derive(Default)]
struct MockState {
    requests: Vec<(String, String)>,
    auth_headers: Vec<String>,
    upload_tar: Vec<u8>,
    download_tar: Vec<u8>,
    ephemeral_patches: Vec<String>,
    created_pods: Vec<String>,
    resize_events: Vec<(u16, u16)>,
    close_payloads: Vec<Vec<u8>>,
    upgrade_headers: Vec<String>,
    spdy_streams: Vec<(u32, String, String)>,
    spdy_ping_replies: Vec<u32>,
    spdy_window_updates: Vec<(u32, u32)>,
}

struct MockServer {
    state: Arc<Mutex<MockState>>,
}

impl MockServer {
    async fn start() -> (Self, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let state = Arc::new(Mutex::new(MockState::default()));
        let handler_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&handler_state);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |request: Request<Incoming>| {
                        let state = Arc::clone(&state);
                        async move { Ok::<_, Infallible>(handle_request(request, state).await) }
                    });
                    let _result =
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, service)
                            .await;
                });
            }
        });
        (Self { state }, format!("http://{addr}"))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.state.lock().expect("state lock")
    }
}

fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            Some((percent_decode(key), percent_decode(value)))
        })
        .collect()
}

fn query_value(query: &str, key: &str) -> Option<String> {
    query_pairs(query)
        .into_iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = hex_value(bytes[index + 1]);
            let low = hex_value(bytes[index + 2]);
            if let (Some(high), Some(low)) = (high, low) {
                output.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn path_segments(path: &str) -> Vec<&str> {
    path.trim_matches('/').split('/').collect()
}

fn pod_from_path(path: &str) -> String {
    let segments = path_segments(path);
    segments
        .iter()
        .position(|segment| *segment == "pods")
        .and_then(|index| segments.get(index + 1))
        .copied()
        .unwrap_or_default()
        .to_owned()
}

fn json_response(status: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = http::StatusCode::from_u16(status).expect("status");
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

fn text_response(status: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = http::StatusCode::from_u16(status).expect("status");
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain"),
    );
    response
}

async fn handle_request(
    mut request: Request<Incoming>,
    state: Arc<Mutex<MockState>>,
) -> Response<Full<Bytes>> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let path_and_query = match request.uri().query() {
        Some(query) => format!("{path}?{query}"),
        None => path.clone(),
    };
    let upgrade_header = request
        .headers()
        .get("upgrade")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    {
        let mut locked = state.lock().expect("state lock");
        locked
            .requests
            .push((method.to_string(), path_and_query.clone()));
        if !upgrade_header.is_empty() {
            locked.upgrade_headers.push(upgrade_header.clone());
        }
        if let Some(auth) = request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
        {
            locked.auth_headers.push(auth.to_owned());
        }
    }
    let is_ws_path =
        path.ends_with("/exec") || path.ends_with("/attach") || path.ends_with("/portforward");
    if is_ws_path && upgrade_header.eq_ignore_ascii_case("SPDY/3.1") {
        return handle_spdy_upgrade(&mut request, &path, &query, state).await;
    }
    let is_upgrade = upgrade_header.eq_ignore_ascii_case("websocket");
    if is_upgrade && is_ws_path {
        let pod = pod_from_path(&path);
        if pod == "spdy7" || pod == "spdy-tty" {
            return text_response(400, "websocket upgrade rejected");
        }
        return handle_upgrade(&mut request, &path, &query, state).await;
    }
    let segments = path_segments(&path);
    if method == http::Method::GET && path == "/version" {
        return json_response(200, VERSION_JSON);
    }
    if method == http::Method::GET
        && matches!(
            path.as_str(),
            "/healthz" | "/metrics" | "/apis" | "/apis/apps/" | "/api/v1/namespaces"
        )
    {
        return json_response(200, "{\"ok\":true}");
    }
    if method == http::Method::GET && path.ends_with("/log") && segments.len() >= 7 {
        let pod = pod_from_path(&path);
        if pod == "bad-pod" {
            return json_response(
                404,
                "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"NotFound\",\"message\":\"bad-pod log unavailable\",\"code\":404}",
            );
        }
        let container = query_value(&query, "container").unwrap_or_default();
        let container_label = if container.is_empty() {
            "default".to_owned()
        } else {
            container
        };
        let tail = query_value(&query, "tailLines")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(2)
            .min(10);
        let timestamps = query_value(&query, "timestamps").is_some();
        let mut body = String::new();
        for index in 1..=tail {
            if timestamps {
                body.push_str("2024-01-01T00:00:00Z ");
            }
            let _fmt = writeln!(body, "log-{pod}-{container_label}-line{index}");
        }
        return text_response(200, body);
    }
    if method == http::Method::GET
        && segments.len() == 5
        && segments.first() == Some(&"api")
        && segments.get(1) == Some(&"v1")
        && segments.get(2) == Some(&"namespaces")
        && segments.get(4) == Some(&"pods")
    {
        if query_value(&query, "watch").as_deref() == Some("true") {
            let field_selector = query_value(&query, "fieldSelector").unwrap_or_default();
            if field_selector == "metadata.name=wait-ephemeral" {
                let event = "{\"type\":\"MODIFIED\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"wait-ephemeral\",\"resourceVersion\":\"2\"},\"status\":{\"ephemeralContainerStatuses\":[{\"name\":\"dbg\",\"state\":{\"running\":{}}}]}}}\n";
                return json_response(200, event);
            }
            if field_selector == "metadata.name=exec-pending" {
                let event = "{\"type\":\"MODIFIED\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"exec-pending\",\"resourceVersion\":\"2\"},\"spec\":{\"containers\":[{\"name\":\"app\"}]},\"status\":{\"containerStatuses\":[{\"name\":\"app\",\"state\":{\"running\":{\"startedAt\":\"2026-01-01T00:00:00Z\"}}}]}}}\n";
                return json_response(200, event);
            }
            return json_response(200, "");
        }
        let selector = query_value(&query, "labelSelector").unwrap_or_default();
        let names: Vec<&str> = if selector.contains("app=demo") {
            vec!["demo-a", "demo-b"]
        } else if selector.contains("app=mixed") {
            vec!["good-pod", "bad-pod"]
        } else if selector.contains("app=svc") {
            vec!["svc-pod"]
        } else if selector.contains("app=web") {
            vec!["web-1"]
        } else {
            vec!["demo"]
        };
        let items: Vec<String> = names
            .iter()
            .map(|name| format!("{{\"metadata\":{{\"name\":\"{name}\"}}}}"))
            .collect();
        let body = format!(
            "{{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"items\":[{}]}}",
            items.join(",")
        );
        return json_response(200, body);
    }
    if method == http::Method::GET && segments.len() == 6 && segments.get(4) == Some(&"pods") {
        let pod = segments[5];
        if pod == "test-pod" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"test-pod\",\"namespace\":\"default\"},\"spec\":{\"containers\":[{\"name\":\"kubernetes-pause\",\"image\":\"registry.k8s.io/pause:3.9\"}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "copy-src" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"copy-src\",\"namespace\":\"default\",\"uid\":\"uid-1\",\"resourceVersion\":\"42\",\"creationTimestamp\":\"2024-01-01T00:00:00Z\",\"managedFields\":[],\"selfLink\":\"/legacy\",\"generation\":3,\"labels\":{\"app\":\"demo\"}},\"spec\":{\"nodeName\":\"node-a\",\"shareProcessNamespace\":false,\"containers\":[{\"name\":\"app\",\"image\":\"nginx\"}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "copy-plain" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"copy-plain\",\"namespace\":\"default\",\"uid\":\"uid-plain\",\"resourceVersion\":\"7\",\"creationTimestamp\":\"2024-01-01T00:00:00Z\",\"labels\":{\"app\":\"plain\"}},\"spec\":{\"nodeName\":\"node-a\",\"containers\":[{\"name\":\"app\",\"image\":\"nginx\"},{\"name\":\"sidecar\",\"image\":\"busybox:1.35\"}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "copy-target" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"copy-target\",\"namespace\":\"default\",\"uid\":\"uid-target\"},\"spec\":{\"containers\":[{\"name\":\"target\",\"image\":\"nginx\",\"args\":[\"old-arg\"],\"volumeMounts\":[{\"name\":\"data\",\"mountPath\":\"/data\"}]}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "copy-rich" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"copy-rich\",\"namespace\":\"default\",\"uid\":\"uid-rich\",\"resourceVersion\":\"11\",\"creationTimestamp\":\"2024-01-01T00:00:00Z\",\"generation\":2,\"labels\":{\"app\":\"rich\"},\"annotations\":{\"note\":\"keep\"},\"ownerReferences\":[{\"kind\":\"ReplicaSet\",\"name\":\"rich-rs\"}]},\"spec\":{\"nodeName\":\"node-a\",\"shareProcessNamespace\":false,\"initContainers\":[{\"name\":\"init\",\"image\":\"busybox:1.36\"}],\"containers\":[{\"name\":\"app\",\"image\":\"nginx\",\"livenessProbe\":{\"httpGet\":{\"path\":\"/live\",\"port\":8080}},\"readinessProbe\":{\"httpGet\":{\"path\":\"/ready\",\"port\":8080}},\"startupProbe\":{\"httpGet\":{\"path\":\"/start\",\"port\":8080}}}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "copy-nonroot" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"copy-nonroot\"},\"spec\":{\"securityContext\":{\"runAsNonRoot\":true},\"containers\":[{\"name\":\"app\",\"image\":\"nginx\"}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "copy-uid" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"copy-uid\"},\"spec\":{\"securityContext\":{\"runAsUser\":1000},\"containers\":[{\"name\":\"app\",\"image\":\"nginx\"}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "copy-root" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"copy-root\"},\"spec\":{\"securityContext\":{\"runAsUser\":0},\"containers\":[{\"name\":\"app\",\"image\":\"nginx\"}]},\"status\":{\"phase\":\"Running\"}}",
            );
        }
        if pod == "wait-running" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"wait-running\",\"resourceVersion\":\"1\"},\"status\":{\"containerStatuses\":[{\"name\":\"app\",\"state\":{\"running\":{\"startedAt\":\"2026-01-01T00:00:00Z\"}}}]}}",
            );
        }
        if pod == "wait-terminated" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"wait-terminated\",\"resourceVersion\":\"1\"},\"status\":{\"containerStatuses\":[{\"name\":\"app\",\"state\":{\"terminated\":{\"exitCode\":0}}}]}}",
            );
        }
        if pod == "wait-ephemeral" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"wait-ephemeral\",\"resourceVersion\":\"1\"},\"status\":{\"ephemeralContainerStatuses\":[{\"name\":\"dbg\",\"state\":{\"waiting\":{\"reason\":\"ContainerCreating\"}}}]}}",
            );
        }
        if pod == "exec-pending" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"exec-pending\",\"resourceVersion\":\"1\"},\"spec\":{\"containers\":[{\"name\":\"app\"}]},\"status\":{\"containerStatuses\":[{\"name\":\"app\",\"state\":{\"waiting\":{\"reason\":\"ContainerCreating\"}}}]}}",
            );
        }
        if pod == "wait-timeout" {
            return json_response(
                200,
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"wait-timeout\",\"resourceVersion\":\"1\"},\"status\":{\"containerStatuses\":[{\"name\":\"app\",\"state\":{\"waiting\":{\"reason\":\"ImagePullBackOff\",\"message\":\"Back-off pulling image\"}}}]}}",
            );
        }
        if pod == "debug-attach" {
            let has_patch = !state
                .lock()
                .expect("state lock")
                .ephemeral_patches
                .is_empty();
            let body = if has_patch {
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"debug-attach\",\"namespace\":\"default\",\"resourceVersion\":\"2\"},\"spec\":{\"containers\":[{\"name\":\"app\",\"image\":\"nginx\"}]},\"status\":{\"ephemeralContainerStatuses\":[{\"name\":\"dbg\",\"state\":{\"running\":{}}}]}}"
            } else {
                "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"debug-attach\",\"namespace\":\"default\",\"resourceVersion\":\"1\"},\"spec\":{\"containers\":[{\"name\":\"app\",\"image\":\"nginx\"}]},\"status\":{\"phase\":\"Running\"}}"
            };
            return json_response(200, body);
        }
        let body = format!(
            "{{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{{\"name\":\"{pod}\"}},\"spec\":{{\"containers\":[{{\"name\":\"app\"}}]}}}}"
        );
        return json_response(200, body);
    }
    if method == http::Method::PATCH && path.ends_with("/ephemeralcontainers") {
        let body = request
            .into_body()
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();
        let text = String::from_utf8_lossy(&body).into_owned();
        state
            .lock()
            .expect("state lock")
            .ephemeral_patches
            .push(text);
        return json_response(
            200,
            "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"demo\"}}",
        );
    }
    if method == http::Method::POST && segments.len() == 5 && segments.get(4) == Some(&"pods") {
        let body = request
            .into_body()
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();
        let text = String::from_utf8_lossy(&body).into_owned();
        state.lock().expect("state lock").created_pods.push(text);
        return json_response(
            201,
            "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"created\"}}",
        );
    }
    if method == http::Method::DELETE && segments.len() == 6 && segments.get(4) == Some(&"pods") {
        return json_response(
            200,
            "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Success\"}",
        );
    }
    if method == http::Method::GET && segments.get(4) == Some(&"services") {
        return json_response(
            200,
            "{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"spec\":{\"selector\":{\"app\":\"svc\"}}}",
        );
    }
    if method == http::Method::GET
        && segments.len() == 7
        && segments.first() == Some(&"apis")
        && segments.get(3) == Some(&"namespaces")
        && segments.get(5) == Some(&"deployments")
    {
        return json_response(
            200,
            "{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"web\"}}}}",
        );
    }
    json_response(
        404,
        "{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"NotFound\",\"message\":\"not found\",\"code\":404}",
    )
}

async fn handle_upgrade(
    request: &mut Request<Incoming>,
    path: &str,
    query: &str,
    state: Arc<Mutex<MockState>>,
) -> Response<Full<Bytes>> {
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
    let pod = pod_from_path(path);
    let route = if path.ends_with("/exec") {
        "exec"
    } else if path.ends_with("/attach") {
        "attach"
    } else {
        "portforward"
    };
    let route_query = query.to_owned();
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let io = TokioIo::new(upgraded);
        let _result = run_ws_endpoint(io, route, pod, route_query, state).await;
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

async fn handle_spdy_upgrade(
    request: &mut Request<Incoming>,
    path: &str,
    _query: &str,
    state: Arc<Mutex<MockState>>,
) -> Response<Full<Bytes>> {
    let offered = request
        .headers()
        .get("x-stream-protocol-version")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let negotiated = if offered.contains("portforward.k8s.io") {
        "portforward.k8s.io"
    } else {
        "v4.channel.k8s.io"
    };
    let on_upgrade = hyper::upgrade::on(request);
    let pod = pod_from_path(path);
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let io = TokioIo::new(upgraded);
        let _result = run_spdy_endpoint(io, &pod, state).await;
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
        http::HeaderValue::from_static("SPDY/3.1"),
    );
    headers.insert(
        http::header::HeaderName::from_static("x-stream-protocol-version"),
        http::HeaderValue::from_static(negotiated),
    );
    response
}

fn read_be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn parse_syn_headers(payload: &[u8], expect_zlib_header: bool) -> Vec<(String, String)> {
    let block = &payload[10..];
    let offset = if expect_zlib_header {
        assert_eq!(&block[..2], &[0x78, 0x01]);
        2
    } else {
        assert_eq!(block[0], 0x00);
        0
    };
    assert_eq!(block[offset], 0x00);
    let len = usize::from(block[offset + 1]) | (usize::from(block[offset + 2]) << 8);
    let raw = &block[offset + 5..offset + 5 + len];
    assert_eq!(
        &block[offset + 5 + len..],
        &[0x00, 0x00, 0x00, 0xFF, 0xFF],
        "expected Z_SYNC_FLUSH marker"
    );
    let count = read_be_u32(raw, 0);
    assert_eq!(count, 3);
    let mut headers = Vec::new();
    let mut cursor = 4usize;
    while cursor < raw.len() {
        let name_len = read_be_u32(raw, cursor) as usize;
        cursor += 4;
        let name = std::str::from_utf8(&raw[cursor..cursor + name_len])
            .expect("name")
            .to_owned();
        cursor += name_len;
        let value_len = read_be_u32(raw, cursor) as usize;
        cursor += 4;
        let value = std::str::from_utf8(&raw[cursor..cursor + value_len])
            .expect("value")
            .to_owned();
        cursor += value_len;
        headers.push((name, value));
    }
    headers
}

async fn run_spdy_endpoint<T: AsyncRead + AsyncWrite + Unpin + Send>(
    mut io: T,
    pod: &str,
    state: Arc<Mutex<MockState>>,
) -> io::Result<()> {
    let mut decoder = SpdyDecoder::new();
    let mut buf = vec![0u8; 8192];
    let mut syn_count = 0usize;
    let mut sent = false;
    if pod == "spdy7" || pod == "spdy-tty" {
        let is_tty_pod = pod == "spdy-tty";
        loop {
            let read = io.read(&mut buf).await?;
            if read == 0 {
                return Ok(());
            }
            decoder.feed(&buf[..read]).unwrap();
            let mut should_send = false;
            while let Some(frame) = decoder.next_frame().unwrap() {
                match frame {
                    SpdyFrameRef::Data { .. } => {}
                    SpdyFrameRef::Control {
                        control_type,
                        payload,
                        ..
                    } => match control_type {
                        SpdyControlType::SynStream => {
                            let stream_id = read_be_u32(payload, 0);
                            let headers = parse_syn_headers(payload, syn_count == 0);
                            let stream_type = headers
                                .iter()
                                .find(|(name, _)| name == "streamtype")
                                .map(|(_, value)| value.clone())
                                .unwrap_or_default();
                            let port = headers
                                .iter()
                                .find(|(name, _)| name == "port")
                                .map(|(_, value)| value.clone())
                                .unwrap_or_default();
                            let request_id = headers
                                .iter()
                                .find(|(name, _)| name == "requestid")
                                .map(|(_, value)| value.clone())
                                .unwrap_or_default();
                            state.lock().expect("state lock").spdy_streams.push((
                                stream_id,
                                stream_type,
                                format!("{port}:{request_id}"),
                            ));
                            syn_count += 1;
                            if syn_count == 4 && !sent {
                                sent = true;
                                should_send = true;
                            }
                        }
                        SpdyControlType::Ping => {
                            let ping_id = read_be_u32(payload, 0);
                            state
                                .lock()
                                .expect("state lock")
                                .spdy_ping_replies
                                .push(ping_id);
                        }
                        SpdyControlType::WindowUpdate => {
                            let stream_id = read_be_u32(payload, 0) & 0x7FFF_FFFF;
                            let delta = read_be_u32(payload, 4) & 0x7FFF_FFFF;
                            state
                                .lock()
                                .expect("state lock")
                                .spdy_window_updates
                                .push((stream_id, delta));
                        }
                        _ => {}
                    },
                }
            }
            if should_send {
                let mut wire = ScratchBuf::with_capacity(256);
                if is_tty_pod {
                    encode_spdy_data_frame(5, false, b"spdy-tty-out", &mut wire);
                    encode_spdy_data_frame(
                        1,
                        true,
                        br#"{"metadata":{},"status":"Success"}"#,
                        &mut wire,
                    );
                } else {
                    encode_spdy_data_frame(5, false, b"spdy-out", &mut wire);
                    encode_spdy_data_frame(7, false, b"spdy-err", &mut wire);
                    encode_spdy_ping(99, &mut wire);
                    encode_spdy_data_frame(1, true, EXIT7_STATUS.as_bytes(), &mut wire);
                }
                io.write_all(wire.as_slice()).await?;
                io.flush().await?;
            }
        }
    } else {
        Ok(())
    }
}

fn encode_server_frame(opcode: WsOpcode, payload: &[u8], out: &mut Vec<u8>) {
    out.push(0x80 | opcode.as_u8());
    if payload.len() <= 125 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 0xFFFF {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
}

async fn send_ws_frame<T: AsyncWrite + Unpin>(
    io: &mut T,
    opcode: WsOpcode,
    payload: &[u8],
) -> io::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    encode_server_frame(opcode, payload, &mut out);
    io.write_all(&out).await?;
    io.flush().await
}

async fn send_ws_channel<T: AsyncWrite + Unpin>(
    io: &mut T,
    channel: ChannelId,
    payload: &[u8],
) -> io::Result<()> {
    let mut message = Vec::with_capacity(payload.len() + 1);
    message.push(channel.as_u8());
    message.extend_from_slice(payload);
    send_ws_frame(io, WsOpcode::Binary, &message).await
}

async fn close_ws<T: AsyncWrite + Unpin>(io: &mut T) {
    let _result = send_ws_frame(io, WsOpcode::Close, &[]).await;
}

async fn run_ws_endpoint<T: AsyncRead + AsyncWrite + Unpin + Send>(
    mut io: T,
    route: &str,
    pod: String,
    query: String,
    state: Arc<Mutex<MockState>>,
) -> io::Result<()> {
    match route {
        "portforward" => run_portforward_ws(&mut io, &query).await,
        "attach" => {
            send_ws_channel(&mut io, ChannelId::Stdout, b"attach-out\n").await?;
            send_ws_channel(&mut io, ChannelId::Stderr, b"attach-err\n").await?;
            send_ws_channel(&mut io, ChannelId::Close, &[]).await?;
            close_ws(&mut io).await;
            Ok(())
        }
        _ => run_exec_ws(&mut io, &pod, &query, state).await,
    }
}

async fn run_portforward_ws<T: AsyncRead + AsyncWrite + Unpin>(
    io: &mut T,
    query: &str,
) -> io::Result<()> {
    let port: u16 = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("ports="))
        .and_then(|val| val.split(',').next())
        .and_then(|val| val.parse().ok())
        .unwrap_or(0);
    if port != 0 {
        let preamble = port.to_le_bytes();
        send_ws_channel(io, ChannelId::Stdin, &preamble).await?;
        send_ws_channel(io, ChannelId::Stdout, &preamble).await?;
    }
    let mut decoder = WsDecoder::new();
    let mut buf = vec![0u8; 8192];
    loop {
        let read = io.read(&mut buf).await?;
        if read == 0 {
            return Ok(());
        }
        decoder.feed(&buf[..read]).unwrap();
        while let Some(frame) = decoder.next_frame().unwrap() {
            if frame.opcode == WsOpcode::Close {
                return Ok(());
            }
            if frame.opcode != WsOpcode::Binary && frame.opcode != WsOpcode::Text {
                continue;
            }
            let Some(&first) = frame.payload.first() else {
                continue;
            };
            let Ok(channel) = ChannelId::from_u8(first) else {
                continue;
            };
            let payload = &frame.payload[1..];
            if channel == ChannelId::Stdin {
                send_ws_channel(io, ChannelId::Stdin, payload).await?;
            } else if channel == ChannelId::Close {
                send_ws_channel(io, ChannelId::Close, &[]).await?;
                close_ws(io).await;
                return Ok(());
            }
        }
    }
}

async fn run_exec_ws<T: AsyncRead + AsyncWrite + Unpin + Send>(
    io: &mut T,
    pod: &str,
    query: &str,
    state: Arc<Mutex<MockState>>,
) -> io::Result<()> {
    match pod {
        "exit42" => {
            send_ws_channel(io, ChannelId::Stdout, b"before-exit").await?;
            send_ws_channel(io, ChannelId::Stderr, b"bad-news").await?;
            send_ws_channel(io, ChannelId::Error, EXIT42_STATUS.as_bytes()).await?;
            send_ws_channel(io, ChannelId::Close, &[]).await?;
            close_ws(io).await;
            Ok(())
        }
        "download" | "cve" => {
            let archive = state.lock().expect("state lock").download_tar.clone();
            for chunk in archive.chunks(512) {
                send_ws_channel(io, ChannelId::Stdout, chunk).await?;
            }
            send_ws_channel(io, ChannelId::Close, &[]).await?;
            close_ws(io).await;
            Ok(())
        }
        "resize" => loop_exec_frames(io, "resize", query, state).await,
        "multi-resize" => loop_exec_frames(io, "multi-resize", query, state).await,
        "echo" => loop_exec_frames(io, "echo", query, state).await,
        "echo-eof" => loop_exec_frames(io, "echo-eof", query, state).await,
        "upload" if query.contains("command=test") => {
            send_ws_channel(io, ChannelId::Close, &[]).await?;
            close_ws(io).await;
            Ok(())
        }
        "upload" => loop_exec_frames(io, "upload", query, state).await,
        "exec-pending" => {
            send_ws_channel(io, ChannelId::Stdout, b"exec-ready\n").await?;
            send_ws_channel(io, ChannelId::Close, &[]).await?;
            close_ws(io).await;
            Ok(())
        }
        _ => {
            send_ws_channel(io, ChannelId::Close, &[]).await?;
            close_ws(io).await;
            Ok(())
        }
    }
}

async fn loop_exec_frames<T: AsyncRead + AsyncWrite + Unpin + Send>(
    io: &mut T,
    pod: &str,
    _query: &str,
    state: Arc<Mutex<MockState>>,
) -> io::Result<()> {
    let mut decoder = WsDecoder::new();
    let mut buf = vec![0u8; 8192];
    let mut upload_data = Vec::new();
    loop {
        let read = io.read(&mut buf).await?;
        if read == 0 {
            if pod == "upload" {
                state.lock().expect("state lock").upload_tar = upload_data;
            }
            return Ok(());
        }
        decoder.feed(&buf[..read]).unwrap();
        while let Some(frame) = decoder.next_frame().unwrap() {
            if frame.opcode == WsOpcode::Close {
                if pod == "upload" {
                    state.lock().expect("state lock").upload_tar = upload_data;
                }
                return Ok(());
            }
            if frame.opcode != WsOpcode::Binary && frame.opcode != WsOpcode::Text {
                continue;
            }
            let Some(&first) = frame.payload.first() else {
                continue;
            };
            let Ok(channel) = ChannelId::from_u8(first) else {
                continue;
            };
            if channel == ChannelId::Resize {
                if let Ok(event) = decode_resize_frame(frame.payload) {
                    let count = {
                        let mut locked = state.lock().expect("state lock");
                        locked.resize_events.push((event.width, event.height));
                        locked.resize_events.len()
                    };
                    if pod == "resize" {
                        let text = format!("resize:{}x{}", event.width, event.height);
                        send_ws_channel(io, ChannelId::Stdout, text.as_bytes()).await?;
                        send_ws_channel(io, ChannelId::Close, &[]).await?;
                        close_ws(io).await;
                        return Ok(());
                    }
                    if pod == "multi-resize" && count >= 2 {
                        send_ws_channel(io, ChannelId::Stdout, b"resized-2").await?;
                        send_ws_channel(io, ChannelId::Close, &[ChannelId::Stdout.as_u8()]).await?;
                        send_ws_channel(io, ChannelId::Close, &[ChannelId::Stderr.as_u8()]).await?;
                        close_ws(io).await;
                        return Ok(());
                    }
                }
                continue;
            }
            let payload = &frame.payload[1..];
            match channel {
                ChannelId::Stdin if pod == "echo" || pod == "echo-eof" => {
                    send_ws_channel(io, ChannelId::Stdout, payload).await?;
                    let mut error_text = b"err:".to_vec();
                    error_text.extend_from_slice(payload);
                    send_ws_channel(io, ChannelId::Stderr, &error_text).await?;
                }
                ChannelId::Stdin if pod == "upload" => {
                    upload_data.extend_from_slice(payload);
                }
                ChannelId::Close => {
                    {
                        let mut locked = state.lock().expect("state lock");
                        locked.close_payloads.push(payload.to_vec());
                        if pod == "upload" {
                            locked.upload_tar = upload_data;
                        }
                    }
                    if pod == "echo-eof" {
                        send_ws_channel(io, ChannelId::Stdout, b":after-eof").await?;
                    }
                    send_ws_channel(io, ChannelId::Close, &[]).await?;
                    close_ws(io).await;
                    return Ok(());
                }
                _ => {}
            }
        }
    }
}

fn test_client(server: &str, token: Option<&str>) -> KubeClient {
    let config = ResolvedClientConfig {
        server: server.to_owned(),
        namespace: "default".to_owned(),
        token: token.map(SecretString::new),
        ..ResolvedClientConfig::default()
    };
    KubeClient::from_config(config, ClientOptions::default()).expect("client")
}

fn test_context(server: &str) -> CommandContext {
    CommandContext::from_client_and_mapper(
        Some(test_client(server, None)),
        RestMapper::builtin_offline(),
        "default",
    )
}

fn test_context_with_token(server: &str, token: &str) -> CommandContext {
    CommandContext::from_client_and_mapper(
        Some(test_client(server, Some(token))),
        RestMapper::builtin_offline(),
        "default",
    )
}

struct MemoryReader {
    data: Vec<u8>,
    position: usize,
}

impl MemoryReader {
    fn new(data: impl Into<Vec<u8>>) -> Self {
        Self {
            data: data.into(),
            position: 0,
        }
    }
}

impl AsyncRead for MemoryReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = self.data.get(self.position..).unwrap_or(&[]);
        let take = remaining.len().min(buf.remaining());
        if take == 0 {
            return Poll::Ready(Ok(()));
        }
        let chunk = &remaining[..take];
        buf.put_slice(chunk);
        self.position += take;
        Poll::Ready(Ok(()))
    }
}

struct MemoryWriter {
    data: Vec<u8>,
}

impl MemoryWriter {
    fn new() -> Self {
        Self { data: Vec::new() }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }
}

impl AsyncWrite for MemoryWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.data.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl SharedWriter {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    fn text(&self) -> String {
        let bytes = self.0.lock().expect("writer lock").clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl std::io::Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("writer lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn temp_path(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join("kctl-cmd-stream-tests");
    fs::create_dir_all(&root).expect("create test root");
    root.join(format!("{label}-{}-{counter}", std::process::id()))
}

async fn wait_for_output(writer: &SharedWriter, needle: &str) -> String {
    for _ in 0..200 {
        let text = writer.text();
        if text.contains(needle) {
            return text;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for `{needle}` in `{}`", writer.text());
}

fn parse_port_after(text: &str, marker: &str) -> u16 {
    let tail = text
        .split(marker)
        .nth(1)
        .unwrap_or_else(|| panic!("missing marker `{marker}` in `{text}`"));
    let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u16>().expect("port digits")
}

#[test]
fn parse_port_mapping_forms() {
    assert_eq!(
        parse_port_mapping("8080:80").expect("mapping"),
        kctl_cmd_stream::PortMapping {
            local_port: 8080,
            remote_port: 80
        }
    );
    assert_eq!(
        parse_port_mapping("8080").expect("mapping"),
        kctl_cmd_stream::PortMapping {
            local_port: 8080,
            remote_port: 8080
        }
    );
    assert_eq!(
        parse_port_mapping(":80").expect("mapping"),
        kctl_cmd_stream::PortMapping {
            local_port: 0,
            remote_port: 80
        }
    );
    assert!(parse_port_mapping("").is_err());
    assert!(parse_port_mapping("abc:80").is_err());
}

#[tokio::test]
async fn logs_single_pod_prefix_tail_timestamps_and_workload() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = LogsArgs {
        target: "demo".to_owned(),
        container: Some("app".to_owned()),
        prefix: true,
        tail: Some(2),
        timestamps: true,
        ..LogsArgs::default()
    };
    run_logs(&ctx, &args, &mut out).await.expect("logs");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("[pod/demo/app] 2024-01-01T00:00:00Z log-demo-app-line1"));
    assert!(text.contains("[pod/demo/app] 2024-01-01T00:00:00Z log-demo-app-line2"));
    {
        let state = server.state();
        let log_request = state
            .requests
            .iter()
            .find(|(_, target)| target.contains("/pods/demo/log"))
            .expect("log request");
        assert!(log_request.1.contains("container=app"));
        assert!(log_request.1.contains("tailLines=2"));
        assert!(log_request.1.contains("timestamps=true"));
    }

    let mut workload_out = Vec::new();
    let workload_args = LogsArgs {
        target: "deploy/web".to_owned(),
        container: Some("app".to_owned()),
        ..LogsArgs::default()
    };
    run_logs(&ctx, &workload_args, &mut workload_out)
        .await
        .expect("workload logs");
    let workload_text = String::from_utf8(workload_out).expect("utf8");
    assert!(workload_text.contains("log-web-1-app-line1"));

    let mut follow_out = Vec::new();
    let follow_args = LogsArgs {
        target: "demo".to_owned(),
        container: Some("app".to_owned()),
        follow: true,
        ..LogsArgs::default()
    };
    run_logs(&ctx, &follow_args, &mut follow_out)
        .await
        .expect("follow logs");
    let follow_text = String::from_utf8(follow_out).expect("utf8");
    assert!(follow_text.contains("log-demo-app-line1"));
    assert!(
        server
            .state()
            .requests
            .iter()
            .any(|(_, target)| target.contains("/pods/demo/log") && target.contains("follow=true"))
    );
}

#[tokio::test]
async fn logs_multi_pod_selector_aggregation() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = LogsArgs {
        selector: Some("app=demo".to_owned()),
        container: Some("app".to_owned()),
        ..LogsArgs::default()
    };
    run_logs(&ctx, &args, &mut out)
        .await
        .expect("logs selector");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("log-demo-a-app-line1"));
    assert!(text.contains("log-demo-b-app-line1"));
    let state = server.state();
    assert!(state.requests.iter().any(|(_, target)| {
        target.contains("/pods?") && target.contains("labelSelector=app%3Ddemo")
    }));
    assert!(
        state
            .requests
            .iter()
            .any(|(_, target)| target.contains("/pods/demo-a/log"))
    );
    assert!(
        state
            .requests
            .iter()
            .any(|(_, target)| target.contains("/pods/demo-b/log"))
    );
}

#[tokio::test]
async fn exec_stdin_stdout_stderr_and_exit_code() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = ExecArgs {
        pod: "echo".to_owned(),
        container: Some("app".to_owned()),
        command: vec!["sh".to_owned(), "-c".to_owned(), "cat".to_owned()],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: false,
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &args,
        MemoryReader::new(b"hello".to_vec()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect("exec echo");
    assert_eq!(code, 0);
    assert_eq!(stdout.text(), "hello");
    assert!(stderr.text().contains("err:hello"));
    {
        let state = server.state();
        let exec_request = state
            .requests
            .iter()
            .find(|(_, target)| target.contains("/pods/echo/exec"))
            .expect("exec request");
        assert!(exec_request.1.contains("container=app"));
        assert!(exec_request.1.contains("command=sh"));
        assert!(exec_request.1.contains("command=-c"));
        assert!(exec_request.1.contains("command=cat"));
        assert!(exec_request.1.contains("stdin=true"));
        assert!(exec_request.1.contains("stdout=true"));
        assert!(exec_request.1.contains("stderr=true"));
    }

    let exit_args = ExecArgs {
        pod: "exit42".to_owned(),
        command: vec!["sh".to_owned(), "-c".to_owned(), "exit 42".to_owned()],
        stdout: true,
        stderr: true,
        ..ExecArgs::default()
    };
    let mut exit_stdout = MemoryWriter::new();
    let mut exit_stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &exit_args,
        MemoryReader::new(Vec::new()),
        &mut exit_stdout,
        &mut exit_stderr,
    )
    .await
    .expect("exec exit42");
    assert_eq!(code, 42);
    assert_eq!(exit_stdout.text(), "before-exit");
    assert!(exit_stderr.text().contains("bad-news"));
}

#[tokio::test]
async fn exec_file_multiple_objects_returns_error() {
    let (_server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let manifest = temp_path("exec-multi.yaml");
    fs::write(
        &manifest,
        b"apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-b\n",
    )
    .expect("write manifest");
    let args = ExecArgs {
        filename: Some(manifest.clone()),
        command: vec!["date".to_owned()],
        stdout: true,
        stderr: true,
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let error = run_exec(
        &ctx,
        &args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect_err("multiple objects must be rejected");
    assert!(
        error
            .detail()
            .contains("cannot exec into multiple objects at a time"),
        "unexpected error: {}",
        error.detail()
    );
    drop(fs::remove_file(&manifest));
}

#[tokio::test]
async fn exec_file_single_pod_uses_manifest_target() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let manifest = temp_path("exec-single.yaml");
    fs::write(
        &manifest,
        b"apiVersion: v1\nkind: Pod\nmetadata:\n  name: echo\n  namespace: default\n",
    )
    .expect("write manifest");
    let args = ExecArgs {
        filename: Some(manifest.clone()),
        container: Some("app".to_owned()),
        command: vec!["sh".to_owned(), "-c".to_owned(), "cat".to_owned()],
        stdin: true,
        stdout: true,
        stderr: true,
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &args,
        MemoryReader::new(b"hello".to_vec()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect("exec from manifest");
    assert_eq!(code, 0);
    assert_eq!(stdout.text(), "hello");
    assert!(
        server
            .state()
            .requests
            .iter()
            .any(|(_, target)| target.contains("/pods/echo/exec"))
    );
    drop(fs::remove_file(&manifest));
}

#[tokio::test]
async fn exec_invalid_container_returns_error() {
    let (_server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = ExecArgs {
        pod: "test-pod".to_owned(),
        container: Some("nonexistent".to_owned()),
        command: vec!["date".to_owned()],
        stdout: true,
        stderr: true,
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let error = run_exec(
        &ctx,
        &args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect_err("invalid container must be rejected");
    assert!(
        error.detail().contains(
            "container nonexistent is not valid for pod test-pod out of: kubernetes-pause"
        ),
        "unexpected error: {}",
        error.detail()
    );
}

#[tokio::test]
async fn exec_resize_frame_round_trip() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = ExecArgs {
        pod: "resize".to_owned(),
        command: vec!["sh".to_owned()],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: true,
        ..ExecArgs::default()
    };
    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(64);
    let (resize_tx, resize_rx) = mpsc::channel::<ResizeEvent>(4);
    resize_tx
        .send(ResizeEvent {
            width: 132,
            height: 43,
        })
        .await
        .expect("send resize");
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_exec_with_resize(
        &ctx,
        &args,
        stdin_reader,
        &mut stdout,
        &mut stderr,
        Some(resize_rx),
    )
    .await
    .expect("exec resize");
    assert_eq!(code, 0);
    assert!(stdout.text().contains("resize:132x43"));
    assert_eq!(server.state().resize_events, vec![(132, 43)]);
    drop(stdin_writer.write_all(b"unused").await);
}

/// `TYPE/NAME` names the pod; it is not itself the pod's name.
#[tokio::test]
async fn exec_and_attach_accept_a_type_and_name() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let exec = ExecArgs {
        pod: "pod/exit42".to_owned(),
        command: vec!["cat".to_owned()],
        stdout: true,
        ..ExecArgs::default()
    };
    let empty = || MemoryReader::new(Vec::new());
    let (mut out, mut err) = (MemoryWriter::new(), MemoryWriter::new());
    run_exec(&ctx, &exec, empty(), &mut out, &mut err)
        .await
        .expect("exec");
    let attach = AttachArgs {
        pod: "pods/attach".to_owned(),
        stdout: true,
        ..AttachArgs::default()
    };
    run_attach(&ctx, &attach, empty(), &mut out, &mut err)
        .await
        .expect("attach");
    let requests = server.state().requests.clone();
    for path in [
        "/api/v1/namespaces/default/pods/exit42/exec?",
        "/api/v1/namespaces/default/pods/attach/attach?",
    ] {
        assert!(
            requests.iter().any(|(_, target)| target.starts_with(path)),
            "{path}: {requests:?}"
        );
    }
}

#[tokio::test]
async fn unusable_pod_names_and_namespaces_are_never_requested() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let name = "invalid resource name \"a%b\": [may not contain '%']";
    let space = "invalid namespace \"..\": [may not be '..']";
    for (pod, namespace, message) in [("a%b", None, name), ("a", Some("..".to_owned()), space)] {
        let (mut out, mut err) = (MemoryWriter::new(), MemoryWriter::new());
        let exec = ExecArgs {
            pod: pod.to_owned(),
            namespace: namespace.clone(),
            command: vec!["cat".to_owned()],
            ..ExecArgs::default()
        };
        let error = run_exec(
            &ctx,
            &exec,
            MemoryReader::new(Vec::new()),
            &mut out,
            &mut err,
        )
        .await
        .expect_err("exec");
        assert_eq!(error.to_string(), message);
        let forward = PortForwardArgs {
            target: pod.to_owned(),
            namespace: namespace.clone(),
            ports: vec![":80".to_owned()],
            ..PortForwardArgs::default()
        };
        let (_stop, stopped) = oneshot::channel::<()>();
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            run_port_forward(&ctx, &forward, &mut Vec::new(), Some(stopped)),
        )
        .await
        .expect("must fail before listening")
        .expect_err("port-forward");
        assert_eq!(error.to_string(), message);
    }
    let requests = server.state().requests.clone();
    assert!(
        !requests
            .iter()
            .any(|(_, target)| target.contains("/namespaces/")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn attach_channel_demux() {
    let (_server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = AttachArgs {
        pod: "attach".to_owned(),
        stdout: true,
        stderr: true,
        ..AttachArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_attach(
        &ctx,
        &args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect("attach");
    assert_eq!(code, 0);
    assert_eq!(stdout.text(), "attach-out\n");
    assert_eq!(stderr.text(), "attach-err\n");
}

#[tokio::test]
async fn port_forward_round_trip_and_shutdown() {
    let (server, url) = MockServer::start().await;
    let ctx = Arc::new(test_context(&url));
    let args = PortForwardArgs {
        target: "pod/demo".to_owned(),
        address: "127.0.0.1".to_owned(),
        ports: vec![":80".to_owned()],
        ..PortForwardArgs::default()
    };
    let writer = SharedWriter::new();
    let mut task_writer = writer.clone();
    let task_ctx = Arc::clone(&ctx);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        run_port_forward(&task_ctx, &args, &mut task_writer, Some(shutdown_rx)).await
    });
    let output = wait_for_output(&writer, "Forwarding from 127.0.0.1:").await;
    let local_port = parse_port_after(&output, "Forwarding from 127.0.0.1:");
    let mut tcp = TcpStream::connect(("127.0.0.1", local_port))
        .await
        .expect("connect local port-forward");
    tcp.write_all(b"ping-forward").await.expect("tcp write");
    let mut response = vec![0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut response))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&response, b"ping-forward");
    drop(tcp);
    shutdown_tx.send(()).expect("shutdown send");
    let mappings = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("task join")
        .expect("port-forward result");
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].local_port, local_port);
    assert_eq!(mappings[0].remote_port, 80);
    assert!(
        server.state().requests.iter().any(
            |(_, target)| target == "/api/v1/namespaces/default/pods/demo/portforward?ports=80"
        )
    );
}

#[tokio::test]
async fn cp_upload_streams_tar_archive() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let local = temp_path("upload.txt");
    fs::write(&local, b"hello cp upload").expect("write local");
    let mut out = Vec::new();
    let args = CpArgs {
        src: local.to_string_lossy().into_owned(),
        dest: "upload:/tmp/dest".to_owned(),
        ..CpArgs::default()
    };
    run_cp(&ctx, &args, &mut out).await.expect("cp upload");
    let archive = server.state().upload_tar.clone();
    assert!(!archive.is_empty());
    let mut reader = kctl_stream::TarReader::new();
    reader.feed(&archive).expect("feed archive");
    let mut found = false;
    while let Some(entry) = reader.next_entry().expect("tar entry") {
        if entry.path.contains("upload.txt") {
            assert_eq!(entry.data, b"hello cp upload");
            found = true;
        }
    }
    assert!(found, "upload archive missing file entry");
    let state = server.state();
    assert!(
        state
            .requests
            .iter()
            .any(|(method, target)| { method == "GET" && target.contains("/pods/upload/exec") })
    );
    assert!(
        state
            .requests
            .iter()
            .any(|(_, target)| target.contains("command=tar") && target.contains("-xmf"))
    );
    drop(fs::remove_file(&local));
}

#[tokio::test]
async fn cp_download_extracts_and_rejects_cve_traversal() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut archive = kctl_dyndoc::ScratchBuf::with_capacity(2048);
    encode_tar_header("pkg/", 0, 0o755, true, &mut archive).expect("dir header");
    encode_tar_header("pkg/hello.txt", 10, 0o644, false, &mut archive).expect("file header");
    archive.push_bytes(b"downloaded");
    encode_tar_padding(10, &mut archive);
    encode_tar_end_of_archive(&mut archive);
    server.state().download_tar = archive.as_slice().to_vec();

    let dest = temp_path("download-dir");
    let mut out = Vec::new();
    let args = CpArgs {
        src: "download:/tmp/pkg".to_owned(),
        dest: dest.to_string_lossy().into_owned(),
        ..CpArgs::default()
    };
    run_cp(&ctx, &args, &mut out).await.expect("cp download");
    let extracted = fs::read(dest.join("pkg").join("hello.txt")).expect("extracted file");
    assert_eq!(extracted, b"downloaded");
    drop(fs::remove_dir_all(&dest));

    let mut malicious = kctl_dyndoc::ScratchBuf::with_capacity(2048);
    encode_tar_header("../escape", 7, 0o644, false, &mut malicious).expect("evil header");
    malicious.push_bytes(b"pwned!!");
    encode_tar_padding(7, &mut malicious);
    encode_tar_end_of_archive(&mut malicious);
    server.state().download_tar = malicious.as_slice().to_vec();
    let dest_root = temp_path("cve-root");
    fs::create_dir_all(&dest_root).expect("create cve root");
    let dest = dest_root.join("out");
    let mut out = Vec::new();
    let args = CpArgs {
        src: "cve:/tmp/x".to_owned(),
        dest: dest.to_string_lossy().into_owned(),
        ..CpArgs::default()
    };
    let error = run_cp(&ctx, &args, &mut out)
        .await
        .expect_err("must reject traversal tar");
    assert!(
        error.detail().contains("unsafe") || error.detail().contains("tar"),
        "unexpected error: {}",
        error.detail()
    );
    assert!(!dest_root.join("escape").exists());

    // Pre-existing symlink inside local destination directory must not be traversed.
    #[cfg(unix)]
    {
        let outside_dir = dest_root.join("outside");
        fs::create_dir_all(&outside_dir).expect("create outside dir");
        let dest_sym = dest_root.join("sym-dest");
        fs::create_dir_all(&dest_sym).expect("create sym dest");
        std::os::unix::fs::symlink(&outside_dir, dest_sym.join("link"))
            .expect("create preexisting symlink");

        let mut sym_tar = kctl_dyndoc::ScratchBuf::with_capacity(2048);
        encode_tar_header("link/escaped.txt", 4, 0o644, false, &mut sym_tar).expect("sym tar");
        sym_tar.push_bytes(b"nope");
        encode_tar_padding(4, &mut sym_tar);
        encode_tar_end_of_archive(&mut sym_tar);
        server.state().download_tar = sym_tar.as_slice().to_vec();

        let mut out = Vec::new();
        let args = CpArgs {
            src: "cve:/tmp/y".to_owned(),
            dest: dest_sym.to_string_lossy().into_owned(),
            ..CpArgs::default()
        };
        let error = run_cp(&ctx, &args, &mut out)
            .await
            .expect_err("must reject writing through preexisting symlink");
        assert!(
            error.detail().contains("symlink"),
            "unexpected error: {}",
            error.detail()
        );
        assert!(!outside_dir.join("escaped.txt").exists());

        // Upstream kubectl cp (v1.16+): even benign relative symlinks inside the
        // tar archive are skipped with a warning rather than created on disk.
        let dest_skip = dest_root.join("skip-symlink-dest");
        let mut benign_sym_header = [0u8; 512];
        let name = b"pkg/current";
        benign_sym_header[..name.len()].copy_from_slice(name);
        benign_sym_header[100..108].copy_from_slice(b"0000777\0");
        benign_sym_header[108..116].copy_from_slice(b"0000000\0");
        benign_sym_header[116..124].copy_from_slice(b"0000000\0");
        benign_sym_header[124..136].copy_from_slice(b"00000000000\0");
        benign_sym_header[136..148].copy_from_slice(b"00000000000\0");
        benign_sym_header[148..156].copy_from_slice(b"        ");
        benign_sym_header[156] = b'2';
        let target = b"hello.txt";
        benign_sym_header[157..157 + target.len()].copy_from_slice(target);
        benign_sym_header[257..263].copy_from_slice(b"ustar\0");
        benign_sym_header[263..265].copy_from_slice(b"00");
        let cksum: u32 = benign_sym_header.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        benign_sym_header[148..156].copy_from_slice(cksum_str.as_bytes());

        let mut sym_skip_tar = kctl_dyndoc::ScratchBuf::with_capacity(2048);
        encode_tar_header("pkg/hello.txt", 2, 0o644, false, &mut sym_skip_tar).expect("file");
        sym_skip_tar.push_bytes(b"ok");
        encode_tar_padding(2, &mut sym_skip_tar);
        sym_skip_tar.push_bytes(&benign_sym_header);
        encode_tar_end_of_archive(&mut sym_skip_tar);
        server.state().download_tar = sym_skip_tar.as_slice().to_vec();

        let mut out = Vec::new();
        let args = CpArgs {
            src: "cve:/tmp/z".to_owned(),
            dest: dest_skip.to_string_lossy().into_owned(),
            ..CpArgs::default()
        };
        run_cp(&ctx, &args, &mut out)
            .await
            .expect("cp skips symlink with warning");
        assert_eq!(
            fs::read(dest_skip.join("pkg").join("hello.txt")).expect("regular file extracted"),
            b"ok"
        );
        assert!(fs::symlink_metadata(dest_skip.join("pkg").join("current")).is_err());
        let warning = String::from_utf8_lossy(&out);
        assert!(
            warning.contains("skipping symlink"),
            "expected symlink skip warning, got: {warning}"
        );
    }

    drop(fs::remove_dir_all(&dest_root));
}

#[tokio::test]
async fn debug_ephemeral_container_and_node_pod() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = DebugArgs {
        target: "pod/demo".to_owned(),
        image: Some("nicolaka/netshoot".to_owned()),
        target_container: Some("app".to_owned()),
        container: Some("debugger".to_owned()),
        env: vec!["A=B".to_owned()],
        command: vec!["sh".to_owned()],
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug ephemeral");
    {
        let state = server.state();
        assert_eq!(state.ephemeral_patches.len(), 1);
        let patch = &state.ephemeral_patches[0];
        assert!(patch.contains("\"name\":\"debugger\""));
        assert!(patch.contains("\"image\":\"nicolaka/netshoot\""));
        assert!(patch.contains("\"targetContainerName\":\"app\""));
        assert!(patch.contains("\"name\":\"A\""));
        assert!(patch.contains("\"value\":\"B\""));
        assert!(patch.contains("\"sh\""));
        assert!(state.requests.iter().any(|(method, target)| {
            method == "PATCH" && target.contains("/pods/demo/ephemeralcontainers")
        }));
    }

    let mut node_out = Vec::new();
    let node_args = DebugArgs {
        target: "node/node-1".to_owned(),
        image: Some("busybox:1.36".to_owned()),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &node_args, &mut node_out)
        .await
        .expect("debug node");
    let state = server.state();
    assert_eq!(state.created_pods.len(), 1);
    let doc: DynDoc = parse_json(state.created_pods[0].as_bytes(), ParseLimits::default())
        .expect("created pod json");
    assert_eq!(
        doc.get_field(doc.root(), "kind")
            .and_then(|id| doc.as_str(id)),
        Some("Pod")
    );
    let spec = doc.get_field(doc.root(), "spec").expect("spec node");
    assert_eq!(
        doc.get_field(spec, "nodeName")
            .and_then(|id| doc.as_str(id)),
        Some("node-1")
    );
    assert_eq!(
        doc.get_field(spec, "hostNetwork")
            .and_then(|id| doc.as_bool(id)),
        Some(true)
    );
    let containers = doc
        .get_field(spec, "containers")
        .and_then(|id| doc.array(id))
        .expect("containers");
    let container = containers[0];
    assert_eq!(
        doc.get_field(container, "image")
            .and_then(|id| doc.as_str(id)),
        Some("busybox:1.36")
    );
    assert!(doc.get_field(container, "securityContext").is_none());
    let mount = doc
        .get_field(container, "volumeMounts")
        .and_then(|id| doc.array(id))
        .and_then(|mounts| mounts.first())
        .expect("volumeMounts");
    assert_eq!(
        doc.get_field(*mount, "mountPath")
            .and_then(|id| doc.as_str(id)),
        Some("/host")
    );
    let volume = doc
        .get_field(spec, "volumes")
        .and_then(|id| doc.array(id))
        .and_then(|volumes| volumes.first())
        .expect("volumes");
    let host_path = doc.get_field(*volume, "hostPath").expect("hostPath");
    assert_eq!(
        doc.get_field(host_path, "path")
            .and_then(|id| doc.as_str(id)),
        Some("/")
    );
    assert!(state.requests.iter().any(|(method, target)| {
        method == "POST" && target == "/api/v1/namespaces/default/pods"
    }));
}

fn first_ephemeral_container(patch: &str) -> DynDoc {
    let doc: DynDoc = parse_json(patch.as_bytes(), ParseLimits::default()).expect("patch json");
    let ops = doc.array(doc.root()).expect("json patch array");
    assert_eq!(ops.len(), 1);
    let op = ops[0];
    let path = doc
        .get_field(op, "path")
        .and_then(|id| doc.as_str(id))
        .expect("patch path");
    let value = doc.get_field(op, "value").expect("patch value");
    let container_id = if path == "/spec/ephemeralContainers/-" {
        value
    } else {
        assert_eq!(path, "/spec/ephemeralContainers");
        let containers = doc.array(value).expect("ephemeralContainers array");
        assert_eq!(containers.len(), 1);
        containers[0]
    };
    let mut container = DynDoc::new_null();
    let root = {
        let mut builder = container.builder();
        let copied = builder.copy_subtree(&doc, container_id);
        builder.set_root(copied);
        copied
    };
    assert_eq!(container.root(), root);
    container
}

fn created_pod_doc(raw: &str) -> DynDoc {
    parse_json(raw.as_bytes(), ParseLimits::default()).expect("created pod json")
}

fn pod_container_named(doc: &DynDoc, name: &str) -> Option<DynDoc> {
    let spec = doc.get_field(doc.root(), "spec")?;
    let containers = doc
        .get_field(spec, "containers")
        .and_then(|id| doc.array(id))?;
    for &container_id in containers {
        if doc
            .get_field(container_id, "name")
            .and_then(|id| doc.as_str(id))
            == Some(name)
        {
            let mut container = DynDoc::new_null();
            {
                let mut builder = container.builder();
                let copied = builder.copy_subtree(doc, container_id);
                builder.set_root(copied);
            }
            return Some(container);
        }
    }
    None
}

fn container_has_capability(container: &DynDoc, capability: &str) -> bool {
    let Some(security) = container.get_field(container.root(), "securityContext") else {
        return false;
    };
    let Some(caps) = container.get_field(security, "capabilities") else {
        return false;
    };
    let Some(add) = container
        .get_field(caps, "add")
        .and_then(|id| container.array(id))
    else {
        return false;
    };
    add.iter()
        .filter_map(|id| container.as_str(*id))
        .any(|name| name == capability)
}

fn created_pod_container(doc: &DynDoc) -> DynDoc {
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    let containers = doc
        .get_field(spec, "containers")
        .and_then(|id| doc.array(id))
        .expect("containers");
    let container_id = containers[0];
    let mut container = DynDoc::new_null();
    {
        let mut builder = container.builder();
        let copied = builder.copy_subtree(doc, container_id);
        builder.set_root(copied);
    }
    container
}

fn first_ephemeral_from_server(server: &MockServer) -> DynDoc {
    let patch = server
        .state()
        .ephemeral_patches
        .last()
        .cloned()
        .expect("ephemeral patch");
    first_ephemeral_container(&patch)
}

fn last_created_pod(server: &MockServer) -> DynDoc {
    let raw = server
        .state()
        .created_pods
        .last()
        .cloned()
        .expect("created pod");
    created_pod_doc(&raw)
}

#[tokio::test]
async fn debug_profiles_apply_to_ephemeral_containers() {
    for profile in [
        "legacy",
        "general",
        "baseline",
        "netadmin",
        "restricted",
        "sysadmin",
    ] {
        let (server, url) = MockServer::start().await;
        let ctx = test_context(&url);
        let mut out = Vec::new();
        let args = DebugArgs {
            target: "pod/demo".to_owned(),
            target_container: Some("app".to_owned()),
            profile: Some(profile.to_owned()),
            stdin: true,
            tty: true,
            ..DebugArgs::default()
        };
        run_debug(&ctx, &args, &mut out)
            .await
            .expect("debug ephemeral profile");
        let container = first_ephemeral_from_server(&server);
        assert_eq!(
            container
                .get_field(container.root(), "targetContainerName")
                .and_then(|id| container.as_str(id)),
            Some("app"),
            "profile {profile}"
        );
        assert_eq!(
            container
                .get_field(container.root(), "stdin")
                .and_then(|id| container.as_bool(id)),
            Some(true)
        );
        assert_eq!(
            container
                .get_field(container.root(), "tty")
                .and_then(|id| container.as_bool(id)),
            Some(true)
        );
        let security = container.get_field(container.root(), "securityContext");
        match profile {
            "legacy" | "baseline" => {
                assert!(
                    security.is_none(),
                    "{profile} adds no securityContext on ephemeral containers"
                );
            }
            "general" => {
                let security = security.expect("general securityContext");
                let caps = container
                    .get_field(security, "capabilities")
                    .expect("capabilities");
                let add = container
                    .get_field(caps, "add")
                    .and_then(|id| container.array(id))
                    .expect("add caps");
                let names: Vec<&str> = add.iter().filter_map(|id| container.as_str(*id)).collect();
                assert!(
                    names.contains(&"SYS_PTRACE"),
                    "general adds SYS_PTRACE, got {names:?}"
                );
            }
            "netadmin" => {
                let security = security.expect("securityContext");
                let caps = container
                    .get_field(security, "capabilities")
                    .expect("capabilities");
                let add = container
                    .get_field(caps, "add")
                    .and_then(|id| container.array(id))
                    .expect("add caps");
                let names: Vec<&str> = add.iter().filter_map(|id| container.as_str(*id)).collect();
                assert!(names.contains(&"NET_ADMIN"), "netadmin caps {names:?}");
                assert!(names.contains(&"NET_RAW"), "netadmin caps {names:?}");
            }
            "restricted" => {
                let security = security.expect("securityContext");
                assert_eq!(
                    container
                        .get_field(security, "allowPrivilegeEscalation")
                        .and_then(|id| container.as_bool(id)),
                    Some(false)
                );
                assert_eq!(
                    container
                        .get_field(security, "runAsNonRoot")
                        .and_then(|id| container.as_bool(id)),
                    Some(true)
                );
                let caps = container
                    .get_field(security, "capabilities")
                    .expect("capabilities");
                let drop = container
                    .get_field(caps, "drop")
                    .and_then(|id| container.array(id))
                    .expect("drop caps");
                assert!(
                    drop.iter()
                        .filter_map(|id| container.as_str(*id))
                        .any(|name| name == "ALL")
                );
                let seccomp = container
                    .get_field(security, "seccompProfile")
                    .expect("seccompProfile");
                assert_eq!(
                    container
                        .get_field(seccomp, "type")
                        .and_then(|id| container.as_str(id)),
                    Some("RuntimeDefault")
                );
            }
            "sysadmin" => {
                let security = security.expect("securityContext");
                assert_eq!(
                    container
                        .get_field(security, "privileged")
                        .and_then(|id| container.as_bool(id)),
                    Some(true)
                );
            }
            _ => panic!("unexpected profile `{profile}`"),
        }
    }
}

#[tokio::test]
async fn debug_profiles_apply_to_node_debug_pods() {
    for profile in [
        "legacy",
        "general",
        "baseline",
        "netadmin",
        "restricted",
        "sysadmin",
    ] {
        let (server, url) = MockServer::start().await;
        let ctx = test_context(&url);
        let mut out = Vec::new();
        let args = DebugArgs {
            target: "node/node-1".to_owned(),
            profile: Some(profile.to_owned()),
            ..DebugArgs::default()
        };
        run_debug(&ctx, &args, &mut out)
            .await
            .expect("debug node profile");
        let doc = last_created_pod(&server);
        let spec = doc.get_field(doc.root(), "spec").expect("spec");
        let bool_field = |field: &str| {
            doc.get_field(spec, field)
                .and_then(|id| doc.as_bool(id))
                .unwrap_or(false)
        };
        let has_host_volume = doc.get_field(spec, "volumes").is_some();
        let container = created_pod_container(&doc);
        let security = container.get_field(container.root(), "securityContext");
        match profile {
            "legacy" => {
                assert!(bool_field("hostNetwork"));
                assert!(bool_field("hostPID"));
                assert!(bool_field("hostIPC"));
                assert!(has_host_volume);
                assert!(
                    security.is_none(),
                    "legacy node debug mounts host namespaces without a securityContext"
                );
            }
            "general" => {
                assert!(bool_field("hostNetwork"));
                assert!(bool_field("hostPID"));
                assert!(bool_field("hostIPC"));
                assert!(has_host_volume);
                assert!(
                    security.is_none(),
                    "general node debug omits securityContext when empty"
                );
            }
            "baseline" => {
                assert!(!bool_field("hostNetwork"));
                assert!(!bool_field("hostPID"));
                assert!(!bool_field("hostIPC"));
                assert!(!has_host_volume);
                assert!(
                    security.is_none(),
                    "baseline node debug omits securityContext"
                );
            }
            "netadmin" => {
                assert!(bool_field("hostNetwork"));
                assert!(bool_field("hostPID"));
                assert!(bool_field("hostIPC"));
                assert!(!has_host_volume);
                let security = security.expect("netadmin securityContext");
                let caps = container
                    .get_field(security, "capabilities")
                    .expect("capabilities");
                let add = container
                    .get_field(caps, "add")
                    .and_then(|id| container.array(id))
                    .expect("add caps");
                let names: Vec<&str> = add.iter().filter_map(|id| container.as_str(*id)).collect();
                assert!(names.contains(&"NET_ADMIN"));
                assert!(names.contains(&"NET_RAW"));
            }
            "restricted" => {
                assert!(!bool_field("hostNetwork"));
                assert!(!bool_field("hostPID"));
                assert!(!bool_field("hostIPC"));
                assert!(!has_host_volume);
                let security = security.expect("restricted securityContext");
                assert_eq!(
                    container
                        .get_field(security, "allowPrivilegeEscalation")
                        .and_then(|id| container.as_bool(id)),
                    Some(false)
                );
                assert_eq!(
                    container
                        .get_field(security, "runAsNonRoot")
                        .and_then(|id| container.as_bool(id)),
                    Some(true)
                );
            }
            "sysadmin" => {
                assert!(bool_field("hostNetwork"));
                assert!(bool_field("hostPID"));
                assert!(bool_field("hostIPC"));
                assert!(has_host_volume);
                let security = security.expect("sysadmin securityContext");
                assert_eq!(
                    container
                        .get_field(security, "privileged")
                        .and_then(|id| container.as_bool(id)),
                    Some(true)
                );
            }
            _ => panic!("unexpected profile `{profile}`"),
        }
    }
}

#[tokio::test]
async fn debug_rejects_invalid_profile() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = DebugArgs {
        target: "pod/demo".to_owned(),
        profile: Some("bogus".to_owned()),
        ..DebugArgs::default()
    };
    let mut out = Vec::new();
    let error = run_debug(&ctx, &args, &mut out)
        .await
        .expect_err("invalid profile must fail");
    assert!(
        error.detail().contains("invalid debug profile"),
        "unexpected error: {}",
        error.detail()
    );
    assert!(server.state().ephemeral_patches.is_empty());
}

#[tokio::test]
async fn debug_copy_to_clones_pod_with_debug_container() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = DebugArgs {
        target: "pod/copy-src".to_owned(),
        copy_to: Some("copied-pod".to_owned()),
        profile: Some("restricted".to_owned()),
        image: Some("nicolaka/netshoot".to_owned()),
        stdin: true,
        tty: true,
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug copy-to");
    let doc = last_created_pod(&server);
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert_eq!(
        doc.get_field(metadata, "name")
            .and_then(|id| doc.as_str(id)),
        Some("copied-pod")
    );
    assert!(
        doc.get_field(metadata, "labels").is_none(),
        "restricted copy-to strips metadata labels by default"
    );
    for transient in [
        "uid",
        "resourceVersion",
        "creationTimestamp",
        "managedFields",
        "selfLink",
        "generation",
    ] {
        assert!(
            doc.get_field(metadata, transient).is_none(),
            "transient metadata {transient} must be stripped"
        );
    }
    assert!(doc.get_field(doc.root(), "status").is_none());
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    assert!(doc.get_field(spec, "nodeName").is_none());
    assert_eq!(
        doc.get_field(spec, "shareProcessNamespace")
            .and_then(|id| doc.as_bool(id)),
        Some(true)
    );
    let containers = doc
        .get_field(spec, "containers")
        .and_then(|id| doc.array(id))
        .expect("containers");
    assert_eq!(containers.len(), 2);
    let debug_id = containers[1];
    let mut debug = DynDoc::new_null();
    {
        let mut builder = debug.builder();
        let copied = builder.copy_subtree(&doc, debug_id);
        builder.set_root(copied);
    }
    assert_eq!(
        debug
            .get_field(debug.root(), "name")
            .and_then(|id| debug.as_str(id)),
        Some("debugger")
    );
    assert_eq!(
        debug
            .get_field(debug.root(), "image")
            .and_then(|id| debug.as_str(id)),
        Some("nicolaka/netshoot")
    );
    let security = debug
        .get_field(debug.root(), "securityContext")
        .expect("securityContext");
    assert_eq!(
        debug
            .get_field(security, "runAsNonRoot")
            .and_then(|id| debug.as_bool(id)),
        Some(true)
    );
    assert_eq!(
        debug
            .get_field(debug.root(), "stdin")
            .and_then(|id| debug.as_bool(id)),
        Some(true)
    );

    let mut same_node_out = Vec::new();
    let same_node_args = DebugArgs {
        target: "pod/copy-src".to_owned(),
        copy_to: Some("copied-same-node".to_owned()),
        same_node: true,
        share_processes: false,
        ..DebugArgs::default()
    };
    run_debug(&ctx, &same_node_args, &mut same_node_out)
        .await
        .expect("debug copy-to same-node");
    let same_doc = last_created_pod(&server);
    let same_spec = same_doc.get_field(same_doc.root(), "spec").expect("spec");
    assert_eq!(
        same_doc
            .get_field(same_spec, "nodeName")
            .and_then(|id| same_doc.as_str(id)),
        Some("node-a")
    );
    assert_eq!(
        same_doc
            .get_field(same_spec, "shareProcessNamespace")
            .and_then(|id| same_doc.as_bool(id)),
        Some(false)
    );
}

#[test]
fn debug_args_default_share_processes_enabled() {
    let args = DebugArgs::default();
    assert_eq!(DebugProfile::default(), DebugProfile::General);
    assert!(args.share_processes);
    assert!(args.set_image.is_empty());
    assert!(!args.replace);
    assert!(!args.keep_labels);
    assert!(!args.keep_annotations);
    assert!(!args.keep_liveness);
    assert!(!args.keep_readiness);
    assert!(!args.keep_startup);
    assert!(args.keep_init_containers);
}

async fn run_copy_rich(
    ctx: &CommandContext,
    server: &MockServer,
    name: &str,
    profile: &str,
    configure: impl FnOnce(&mut DebugArgs),
) -> DynDoc {
    let mut args = DebugArgs {
        target: "pod/copy-rich".to_owned(),
        copy_to: Some(name.to_owned()),
        profile: Some(profile.to_owned()),
        image: Some("busybox:1.36".to_owned()),
        ..DebugArgs::default()
    };
    configure(&mut args);
    let mut out = Vec::new();
    run_debug(ctx, &args, &mut out)
        .await
        .expect("debug copy-rich");
    last_created_pod(server)
}

#[tokio::test]
async fn debug_default_general_adds_sys_ptrace_and_legacy_does_not() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();

    let default_ephemeral = DebugArgs {
        target: "pod/demo".to_owned(),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &default_ephemeral, &mut out)
        .await
        .expect("default ephemeral debug");
    let container = first_ephemeral_from_server(&server);
    assert!(
        container_has_capability(&container, "SYS_PTRACE"),
        "default General ephemeral container must add SYS_PTRACE"
    );

    let mut legacy_out = Vec::new();
    let legacy_ephemeral = DebugArgs {
        target: "pod/demo".to_owned(),
        profile: Some("legacy".to_owned()),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &legacy_ephemeral, &mut legacy_out)
        .await
        .expect("legacy ephemeral debug");
    let legacy_container = first_ephemeral_from_server(&server);
    assert!(
        legacy_container
            .get_field(legacy_container.root(), "securityContext")
            .is_none(),
        "legacy ephemeral container must not add SYS_PTRACE"
    );

    let default_copy = DebugArgs {
        target: "pod/copy-src".to_owned(),
        copy_to: Some("copy-general-caps".to_owned()),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &default_copy, &mut out)
        .await
        .expect("default copy-to debug");
    let copied = last_created_pod(&server);
    let debug = pod_container_named(&copied, "debugger").expect("debug container");
    assert!(
        container_has_capability(&debug, "SYS_PTRACE"),
        "default General copy-to debug container must add SYS_PTRACE"
    );

    let legacy_copy = DebugArgs {
        target: "pod/copy-src".to_owned(),
        copy_to: Some("copy-legacy-caps".to_owned()),
        profile: Some("legacy".to_owned()),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &legacy_copy, &mut legacy_out)
        .await
        .expect("legacy copy-to debug");
    let legacy_copied = last_created_pod(&server);
    let legacy_debug = pod_container_named(&legacy_copied, "debugger").expect("debug container");
    assert!(
        legacy_debug
            .get_field(legacy_debug.root(), "securityContext")
            .is_none(),
        "legacy copy-to debug container must not add SYS_PTRACE"
    );
}

#[tokio::test]
async fn debug_copy_to_general_strips_metadata_and_probes_but_keeps_init_containers() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let doc = run_copy_rich(&ctx, &server, "copy-general-default", "general", |_| {}).await;
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert!(
        doc.get_field(metadata, "labels").is_none(),
        "general copy-to strips labels by default"
    );
    assert!(
        doc.get_field(metadata, "annotations").is_none(),
        "general copy-to strips annotations by default"
    );
    assert!(
        doc.get_field(metadata, "ownerReferences").is_none(),
        "copy-to strips ownerReferences"
    );
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    let init_containers = doc
        .get_field(spec, "initContainers")
        .and_then(|id| doc.array(id))
        .expect("initContainers kept by default");
    assert_eq!(init_containers.len(), 1);
    let app = pod_container_named(&doc, "app").expect("app container");
    for probe in ["livenessProbe", "readinessProbe", "startupProbe"] {
        assert!(
            app.get_field(app.root(), probe).is_none(),
            "general copy-to strips {probe} by default"
        );
    }
    let debug = pod_container_named(&doc, "debugger").expect("debug container");
    assert!(container_has_capability(&debug, "SYS_PTRACE"));
}

#[tokio::test]
async fn debug_copy_to_keep_flags_apply_in_general_and_are_ignored_in_legacy() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let probes = |doc: &DynDoc| {
        let app = pod_container_named(doc, "app").expect("app container");
        [
            app.get_field(app.root(), "livenessProbe").is_some(),
            app.get_field(app.root(), "readinessProbe").is_some(),
            app.get_field(app.root(), "startupProbe").is_some(),
        ]
    };

    let doc = run_copy_rich(&ctx, &server, "keep-labels", "general", |args| {
        args.keep_labels = true;
    })
    .await;
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert_eq!(
        doc.get_field(metadata, "labels")
            .and_then(|labels| doc.get_field(labels, "app"))
            .and_then(|id| doc.as_str(id)),
        Some("rich")
    );
    assert!(doc.get_field(metadata, "annotations").is_none());
    assert_eq!(probes(&doc), [false, false, false]);

    let doc = run_copy_rich(&ctx, &server, "keep-annotations", "general", |args| {
        args.keep_annotations = true;
    })
    .await;
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert!(doc.get_field(metadata, "labels").is_none());
    assert_eq!(
        doc.get_field(metadata, "annotations")
            .and_then(|annotations| doc.get_field(annotations, "note"))
            .and_then(|id| doc.as_str(id)),
        Some("keep")
    );
    assert_eq!(probes(&doc), [false, false, false]);

    let doc = run_copy_rich(&ctx, &server, "keep-liveness", "general", |args| {
        args.keep_liveness = true;
    })
    .await;
    assert_eq!(probes(&doc), [true, false, false]);

    let doc = run_copy_rich(&ctx, &server, "keep-readiness", "general", |args| {
        args.keep_readiness = true;
    })
    .await;
    assert_eq!(probes(&doc), [false, true, false]);

    let doc = run_copy_rich(&ctx, &server, "keep-startup", "general", |args| {
        args.keep_startup = true;
    })
    .await;
    assert_eq!(probes(&doc), [false, false, true]);

    let doc = run_copy_rich(&ctx, &server, "drop-init", "general", |args| {
        args.keep_init_containers = false;
    })
    .await;
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    assert!(doc.get_field(spec, "initContainers").is_none());
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert!(doc.get_field(metadata, "labels").is_none());
    assert!(doc.get_field(metadata, "annotations").is_none());
    assert_eq!(probes(&doc), [false, false, false]);

    let doc = run_copy_rich(&ctx, &server, "legacy-keeps", "legacy", |args| {
        args.keep_labels = true;
        args.keep_annotations = true;
        args.keep_liveness = true;
        args.keep_readiness = true;
        args.keep_startup = true;
        args.keep_init_containers = false;
    })
    .await;
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert!(
        doc.get_field(metadata, "labels").is_none(),
        "legacy always strips labels"
    );
    assert_eq!(
        doc.get_field(metadata, "annotations")
            .and_then(|annotations| doc.get_field(annotations, "note"))
            .and_then(|id| doc.as_str(id)),
        Some("keep"),
        "legacy keeps annotations"
    );
    assert_eq!(probes(&doc), [true, true, true], "legacy keeps probes");
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    assert!(
        doc.get_field(spec, "initContainers").is_some(),
        "legacy keeps initContainers regardless of keep flags"
    );
}

#[tokio::test]
async fn debug_copy_to_share_processes_false_omits_namespace_sharing() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = DebugArgs {
        target: "pod/copy-plain".to_owned(),
        copy_to: Some("copied-no-share".to_owned()),
        share_processes: false,
        image: Some("busybox:1.36".to_owned()),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug copy-to without share processes");
    let doc = last_created_pod(&server);
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    assert!(
        doc.get_field(spec, "shareProcessNamespace").is_none(),
        "share_processes=false must not enable process namespace sharing"
    );
}

#[tokio::test]
async fn debug_copy_to_set_image_without_image() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = DebugArgs {
        target: "pod/copy-src".to_owned(),
        copy_to: Some("copied-set-image".to_owned()),
        set_image: vec!["app=busybox:1.36".to_owned()],
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug copy-to set-image");
    let doc = last_created_pod(&server);
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    assert_eq!(
        doc.get_field(spec, "shareProcessNamespace")
            .and_then(|id| doc.as_bool(id)),
        Some(true),
        "copy-to defaults shareProcessNamespace to true"
    );
    let containers = doc
        .get_field(spec, "containers")
        .and_then(|id| doc.array(id))
        .expect("containers");
    assert_eq!(
        containers.len(),
        1,
        "set-image-only copy adds no debug container"
    );
    let container = containers[0];
    assert_eq!(
        doc.get_field(container, "name")
            .and_then(|id| doc.as_str(id)),
        Some("app")
    );
    assert_eq!(
        doc.get_field(container, "image")
            .and_then(|id| doc.as_str(id)),
        Some("busybox:1.36")
    );

    let mut wildcard_writer = Vec::new();
    let wildcard_args = DebugArgs {
        target: "pod/copy-plain".to_owned(),
        copy_to: Some("copied-wildcard".to_owned()),
        set_image: vec![
            "*=alpine:3.19".to_owned(),
            "sidecar=busybox:1.36".to_owned(),
        ],
        ..DebugArgs::default()
    };
    run_debug(&ctx, &wildcard_args, &mut wildcard_writer)
        .await
        .expect("debug copy-to set-image wildcard");
    let wildcard_doc = last_created_pod(&server);
    let wildcard_spec = wildcard_doc
        .get_field(wildcard_doc.root(), "spec")
        .expect("spec");
    let wildcard_containers = wildcard_doc
        .get_field(wildcard_spec, "containers")
        .and_then(|id| wildcard_doc.array(id))
        .expect("containers");
    assert_eq!(wildcard_containers.len(), 2);
    let images: Vec<Option<&str>> = wildcard_containers
        .iter()
        .map(|id| {
            wildcard_doc
                .get_field(*id, "image")
                .and_then(|image_id| wildcard_doc.as_str(image_id))
        })
        .collect();
    assert_eq!(images, vec![Some("alpine:3.19"), Some("busybox:1.36")]);
}

#[tokio::test]
async fn debug_copy_to_container_matching_existing_updates_in_place() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = DebugArgs {
        target: "pod/copy-target".to_owned(),
        copy_to: Some("target-copy".to_owned()),
        container: Some("target".to_owned()),
        image: Some("busybox".to_owned()),
        command: vec!["sleep".to_owned(), "1m".to_owned()],
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug copy-to in-place container");
    let doc = last_created_pod(&server);
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    let containers = doc
        .get_field(spec, "containers")
        .and_then(|id| doc.array(id))
        .expect("containers");
    assert_eq!(
        containers.len(),
        1,
        "matching --container must be updated in place without a duplicate"
    );
    let container = containers[0];
    assert_eq!(
        doc.get_field(container, "name")
            .and_then(|id| doc.as_str(id)),
        Some("target")
    );
    assert_eq!(
        doc.get_field(container, "image")
            .and_then(|id| doc.as_str(id)),
        Some("busybox")
    );
    let command = doc
        .get_field(container, "command")
        .and_then(|id| doc.array(id))
        .expect("command");
    let command: Vec<&str> = command.iter().filter_map(|id| doc.as_str(*id)).collect();
    assert_eq!(command, vec!["sleep", "1m"]);
    assert!(
        doc.get_field(container, "args").is_none(),
        "stale args must be removed when command is overridden"
    );
    assert!(
        doc.get_field(container, "volumeMounts").is_some(),
        "existing container fields must be preserved"
    );
}

#[tokio::test]
async fn debug_filename_copy_uses_manifest_without_getting_source_pod() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let path = temp_path("debug-pod.yaml");
    fs::write(
        &path,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: file-pod\n  namespace: default\n  uid: uid-file\n  resourceVersion: \"99\"\n  creationTimestamp: \"2024-01-01T00:00:00Z\"\n  managedFields: []\nspec:\n  containers:\n  - name: target\n    image: nginx\nstatus:\n  phase: Running\n",
    )
    .expect("write debug pod manifest");
    let mut out = Vec::new();
    let args = DebugArgs {
        target: String::new(),
        filename: Some(path.clone()),
        copy_to: Some("target-copy".to_owned()),
        container: Some("target".to_owned()),
        image: Some("busybox".to_owned()),
        command: vec!["sleep".to_owned(), "1m".to_owned()],
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug from filename");
    let state = server.state();
    assert!(
        !state
            .requests
            .iter()
            .any(|(method, target)| method == "GET" && target.contains("/pods/")),
        "debug -f must not GET the source pod"
    );
    assert!(
        state
            .requests
            .iter()
            .any(|(method, target)| method == "POST"
                && target == "/api/v1/namespaces/default/pods"),
        "debug -f must POST the copied pod"
    );
    drop(state);
    let doc = last_created_pod(&server);
    let metadata = doc.get_field(doc.root(), "metadata").expect("metadata");
    assert_eq!(
        doc.get_field(metadata, "name")
            .and_then(|id| doc.as_str(id)),
        Some("target-copy")
    );
    for transient in [
        "uid",
        "resourceVersion",
        "creationTimestamp",
        "managedFields",
        "selfLink",
        "generation",
        "ownerReferences",
    ] {
        assert!(
            doc.get_field(metadata, transient).is_none(),
            "transient metadata {transient} must be stripped"
        );
    }
    assert!(doc.get_field(doc.root(), "status").is_none());
    let spec = doc.get_field(doc.root(), "spec").expect("spec");
    let containers = doc
        .get_field(spec, "containers")
        .and_then(|id| doc.array(id))
        .expect("containers");
    assert_eq!(containers.len(), 1);
    let container = containers[0];
    assert_eq!(
        doc.get_field(container, "name")
            .and_then(|id| doc.as_str(id)),
        Some("target")
    );
    assert_eq!(
        doc.get_field(container, "image")
            .and_then(|id| doc.as_str(id)),
        Some("busybox")
    );
    drop(fs::remove_file(&path));
}

#[tokio::test]
async fn debug_copy_to_replace_deletes_source_pod() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = DebugArgs {
        target: "pod/copy-src".to_owned(),
        copy_to: Some("replacement".to_owned()),
        replace: true,
        image: Some("busybox:1.36".to_owned()),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug copy-to replace");
    let state = server.state();
    assert_eq!(state.created_pods.len(), 1);
    let create_index = state
        .requests
        .iter()
        .position(|(method, target)| {
            method == "POST" && target == "/api/v1/namespaces/default/pods"
        })
        .expect("create request");
    let delete_index = state
        .requests
        .iter()
        .position(|(method, target)| {
            method == "DELETE" && target.starts_with("/api/v1/namespaces/default/pods/copy-src")
        })
        .expect("delete request");
    assert!(
        create_index < delete_index,
        "source pod must be deleted after the copy is created"
    );
}

#[tokio::test]
async fn debug_custom_profile_merges_container_patch() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let path = temp_path("custom-profile.yaml");
    fs::write(&path, "securityContext:\n  runAsUser: 0\n").expect("write custom profile");
    let mut out = Vec::new();
    let args = DebugArgs {
        target: "pod/demo".to_owned(),
        profile: Some("restricted".to_owned()),
        custom_profile: Some(path.clone()),
        ..DebugArgs::default()
    };
    run_debug(&ctx, &args, &mut out)
        .await
        .expect("debug custom profile");
    let container = first_ephemeral_from_server(&server);
    let security = container
        .get_field(container.root(), "securityContext")
        .expect("securityContext");
    assert_eq!(
        container
            .get_field(security, "runAsUser")
            .and_then(|id| container.as_i64(id)),
        Some(0)
    );
    assert_eq!(
        container
            .get_field(security, "runAsNonRoot")
            .and_then(|id| container.as_bool(id)),
        Some(true)
    );
    drop(fs::remove_file(&path));
}

#[tokio::test]
async fn proxy_forwards_version_with_kubeconfig_auth() {
    let (server, url) = MockServer::start().await;
    let ctx = Arc::new(test_context_with_token(&url, "test-token"));
    let args = ProxyArgs {
        address: "127.0.0.1".to_owned(),
        port: 0,
        ..ProxyArgs::default()
    };
    let writer = SharedWriter::new();
    let mut task_writer = writer.clone();
    let task_ctx = Arc::clone(&ctx);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        run_proxy(&task_ctx, &args, &mut task_writer, Some(shutdown_rx)).await
    });
    let output = wait_for_output(&writer, "Starting to serve on ").await;
    let port = parse_port_after(&output, "Starting to serve on 127.0.0.1:");
    let mut tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect proxy");
    tcp.write_all(b"GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("proxy request write");
    let mut raw_response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut raw_response))
        .await
        .expect("proxy response timeout")
        .expect("proxy response read");
    let response_text = String::from_utf8_lossy(&raw_response);
    assert!(response_text.starts_with("HTTP/1.1 200"));
    assert!(response_text.contains("\"gitVersion\":\"v1.30.0\""));
    assert!(
        server
            .state()
            .auth_headers
            .iter()
            .any(|value| value == "Bearer test-token")
    );
    shutdown_tx.send(()).expect("proxy shutdown send");
    let addr = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("proxy shutdown timeout")
        .expect("proxy task join")
        .expect("proxy result");
    assert_eq!(addr.port(), port);
}

#[tokio::test]
async fn logs_since_time_and_ignore_errors() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let mut out = Vec::new();
    let args = LogsArgs {
        target: "good-pod".to_owned(),
        container: Some("app".to_owned()),
        since_time: Some("2024-01-01T00:00:00Z".to_owned()),
        ..LogsArgs::default()
    };
    run_logs(&ctx, &args, &mut out)
        .await
        .expect("logs since-time");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("log-good-pod-app-line1"));
    let since_request = server
        .state()
        .requests
        .iter()
        .find(|(_, target)| target.contains("/pods/good-pod/log"))
        .cloned()
        .expect("log request");
    assert_eq!(
        query_value(
            since_request
                .1
                .split_once('?')
                .map_or("", |(_, query)| query),
            "sinceTime"
        ),
        Some("2024-01-01T00:00:00Z".to_owned())
    );

    let mut ignored = Vec::new();
    let ignore_args = LogsArgs {
        selector: Some("app=mixed".to_owned()),
        container: Some("app".to_owned()),
        ignore_errors: true,
        max_log_requests: Some(1),
        ..LogsArgs::default()
    };
    run_logs(&ctx, &ignore_args, &mut ignored)
        .await
        .expect("logs ignore errors");
    let ignored_text = String::from_utf8(ignored).expect("utf8");
    assert!(ignored_text.contains("log-good-pod-app-line1"));
    assert!(
        ignored_text.contains("bad-pod") && ignored_text.contains("error:"),
        "expected logged error for failing pod, got `{ignored_text}`"
    );

    let mut strict = Vec::new();
    let strict_args = LogsArgs {
        selector: Some("app=mixed".to_owned()),
        container: Some("app".to_owned()),
        ..LogsArgs::default()
    };
    let error = run_logs(&ctx, &strict_args, &mut strict)
        .await
        .expect_err("without ignore-errors failing pod aborts");
    assert!(error.detail().contains("bad-pod log unavailable"));
}

#[tokio::test]
async fn exec_websocket_rejected_falls_back_to_spdy() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = ExecArgs {
        pod: "spdy7".to_owned(),
        container: Some("app".to_owned()),
        command: vec!["sh".to_owned(), "-c".to_owned(), "exit 7".to_owned()],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: false,
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect("spdy exec fallback");
    assert_eq!(code, 7);
    assert_eq!(stdout.text(), "spdy-out");
    assert!(stderr.text().contains("spdy-err"));
    assert!(stderr.text().contains("spdy command failed"));
    for _ in 0..200 {
        let ready = {
            let state = server.state();
            state.spdy_ping_replies.contains(&99) && state.spdy_window_updates.len() >= 3
        };
        if ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let state = server.state();
    assert_eq!(
        state.upgrade_headers,
        vec!["websocket".to_owned(), "SPDY/3.1".to_owned()]
    );
    let mut streams = state.spdy_streams.clone();
    streams.sort_by_key(|(stream_id, _, _)| *stream_id);
    let mapping: Vec<(u32, &str)> = streams
        .iter()
        .map(|(stream_id, stream_type, _)| (*stream_id, stream_type.as_str()))
        .collect();
    assert_eq!(
        mapping,
        vec![(1, "error"), (3, "stdin"), (5, "stdout"), (7, "stderr")]
    );
    assert_eq!(state.spdy_ping_replies, vec![99]);
    assert!(
        state
            .spdy_window_updates
            .iter()
            .any(|(stream_id, delta)| *stream_id == 5 && *delta == 8),
        "expected WINDOW_UPDATE for stdout stream: {:?}",
        state.spdy_window_updates
    );
    assert!(
        state
            .spdy_window_updates
            .iter()
            .any(|(stream_id, delta)| *stream_id == 7 && *delta == 8),
        "expected WINDOW_UPDATE for stderr stream"
    );
}

#[tokio::test]
async fn proxy_www_directory_listing_and_index() {
    let (_server, url) = MockServer::start().await;
    let ctx = Arc::new(test_context_with_token(&url, "test-token"));
    let www_base = temp_path("proxy-www-dir");
    let www_root = www_base.join("public");
    fs::create_dir_all(&www_root).expect("create www dir");
    fs::write(www_root.join("b.txt"), b"b").expect("write b");
    fs::write(www_root.join("a&<x>.txt"), b"a").expect("write a");
    let args = ProxyArgs {
        address: "127.0.0.1".to_owned(),
        port: 0,
        api_prefix: Some("/".to_owned()),
        www: Some(www_root.clone()),
        www_prefix: Some("/static/".to_owned()),
        disable_filter: false,
    };
    let writer = SharedWriter::new();
    let mut task_writer = writer.clone();
    let task_ctx = Arc::clone(&ctx);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        run_proxy(&task_ctx, &args, &mut task_writer, Some(shutdown_rx)).await
    });
    let output = wait_for_output(&writer, "Starting to serve on ").await;
    let port = parse_port_after(&output, "Starting to serve on 127.0.0.1:");

    let listing = raw_proxy_request(port, "/static/").await;
    assert!(listing.starts_with("HTTP/1.1 200"), "response: {listing}");
    assert!(
        listing.contains("text/html; charset=utf-8"),
        "response: {listing}"
    );
    assert!(listing.contains("<pre>"), "response: {listing}");
    let a_pos = listing.find("a&amp;&lt;x&gt;.txt").expect("escaped entry");
    let b_pos = listing.find("b.txt").expect("b entry");
    assert!(a_pos < b_pos, "entries must be sorted: {listing}");

    fs::write(www_root.join("index.html"), b"<h1>index page</h1>").expect("write index");
    let index = raw_proxy_request(port, "/static/").await;
    assert!(index.starts_with("HTTP/1.1 200"), "response: {index}");
    assert!(index.contains("<h1>index page</h1>"), "response: {index}");
    assert!(
        index.contains("text/html; charset=utf-8"),
        "response: {index}"
    );

    shutdown_tx.send(()).expect("proxy shutdown send");
    let _addr = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("proxy shutdown timeout")
        .expect("proxy task join")
        .expect("proxy result");
    drop(fs::remove_dir_all(&www_base));
}

#[tokio::test]
async fn proxy_api_prefix_www_and_traversal_rejection() {
    let (_server, url) = MockServer::start().await;
    let ctx = Arc::new(test_context_with_token(&url, "test-token"));
    let www_base = temp_path("proxy-www");
    let www_root = www_base.join("public");
    fs::create_dir_all(&www_root).expect("create www dir");
    fs::write(www_root.join("hello.txt"), b"hello static").expect("write static file");
    fs::write(www_base.join("secret.txt"), b"top secret").expect("write secret file");
    let args = ProxyArgs {
        address: "127.0.0.1".to_owned(),
        port: 0,
        api_prefix: Some("/api-proxy/".to_owned()),
        www: Some(www_root.clone()),
        www_prefix: Some("/static/".to_owned()),
        disable_filter: false,
    };
    let writer = SharedWriter::new();
    let mut task_writer = writer.clone();
    let task_ctx = Arc::clone(&ctx);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        run_proxy(&task_ctx, &args, &mut task_writer, Some(shutdown_rx)).await
    });
    let output = wait_for_output(&writer, "Starting to serve on ").await;
    let port = parse_port_after(&output, "Starting to serve on 127.0.0.1:");

    let response = raw_proxy_request(port, "/api-proxy/version").await;
    assert!(response.starts_with("HTTP/1.1 200"), "response: {response}");
    assert!(response.contains("\"gitVersion\":\"v1.30.0\""));

    let outside = raw_proxy_request(port, "/version").await;
    assert!(outside.starts_with("HTTP/1.1 404"), "response: {outside}");

    let static_response = raw_proxy_request(port, "/static/hello.txt").await;
    assert!(
        static_response.starts_with("HTTP/1.1 200"),
        "response: {static_response}"
    );
    assert!(static_response.contains("hello static"));

    let traversal = raw_proxy_request(port, "/static/../secret.txt").await;
    assert!(
        traversal.starts_with("HTTP/1.1 403") || traversal.starts_with("HTTP/1.1 404"),
        "response: {traversal}"
    );
    assert!(!traversal.contains("top secret"));

    let encoded_traversal = raw_proxy_request(port, "/static/%2e%2e/secret.txt").await;
    assert!(
        encoded_traversal.starts_with("HTTP/1.1 403")
            || encoded_traversal.starts_with("HTTP/1.1 404"),
        "response: {encoded_traversal}"
    );
    assert!(!encoded_traversal.contains("top secret"));

    shutdown_tx.send(()).expect("proxy shutdown send");
    let _addr = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("proxy shutdown timeout")
        .expect("proxy task join")
        .expect("proxy result");
    drop(fs::remove_dir_all(&www_base));
}

#[tokio::test]
async fn proxy_default_paths_match_upstream_proxy_sh() {
    let (server, url) = MockServer::start().await;
    let ctx = Arc::new(test_context_with_token(&url, "test-token"));
    let www_base = temp_path("proxy-sh-default-www");
    let www_root = www_base.join("public");
    fs::create_dir_all(&www_root).expect("create www dir");
    fs::write(www_root.join("index.html"), b"<h1>default</h1>").expect("write index");
    let args = ProxyArgs {
        address: "127.0.0.1".to_owned(),
        port: 0,
        www: Some(www_root),
        ..ProxyArgs::default()
    };
    let writer = SharedWriter::new();
    let mut task_writer = writer.clone();
    let task_ctx = Arc::clone(&ctx);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        run_proxy(&task_ctx, &args, &mut task_writer, Some(shutdown_rx)).await
    });
    let output = wait_for_output(&writer, "Starting to serve on ").await;
    let port = parse_port_after(&output, "Starting to serve on 127.0.0.1:");

    let missing = raw_proxy_request(port, "/api/kubernetes").await;
    assert!(missing.starts_with("HTTP/1.1 404"), "response: {missing}");
    assert!(
        missing.to_ascii_lowercase().contains("content-length:"),
        "proxied error must be framed for keep-alive clients: {missing}"
    );
    let namespaces = raw_proxy_request(port, "/api/v1/namespaces").await;
    assert!(
        namespaces.starts_with("HTTP/1.1 200"),
        "response: {namespaces}"
    );
    assert!(
        namespaces.to_ascii_lowercase().contains("content-length:"),
        "proxied response must be framed for keep-alive clients: {namespaces}"
    );
    let metrics = raw_proxy_request(port, "/metrics").await;
    assert!(metrics.starts_with("HTTP/1.1 200"), "response: {metrics}");
    let static_index = raw_proxy_request(port, "/static/").await;
    assert!(
        static_index.starts_with("HTTP/1.1 200"),
        "response: {static_index}"
    );
    assert!(static_index.contains("<h1>default</h1>"));
    let apis = raw_proxy_request(port, "/apis").await;
    assert!(apis.starts_with("HTTP/1.1 200"), "response: {apis}");
    let apis_apps = raw_proxy_request(port, "/apis/apps/").await;
    assert!(
        apis_apps.starts_with("HTTP/1.1 200"),
        "response: {apis_apps}"
    );
    let healthz = raw_proxy_request(port, "/healthz").await;
    assert!(healthz.starts_with("HTTP/1.1 200"), "response: {healthz}");

    let double_slash = raw_proxy_request(port, "//healthz?probe=1").await;
    assert!(
        double_slash.starts_with("HTTP/1.1 301"),
        "response: {double_slash}"
    );
    assert!(
        double_slash.contains("location: /healthz?probe=1"),
        "response: {double_slash}"
    );
    assert!(
        double_slash
            .to_ascii_lowercase()
            .contains("content-length: 0"),
        "redirect must be bodyless and framed: {double_slash}"
    );

    {
        let state = server.state();
        for expected in [
            "/api/kubernetes",
            "/api/v1/namespaces",
            "/metrics",
            "/apis",
            "/apis/apps/",
            "/healthz",
        ] {
            assert!(
                state
                    .requests
                    .iter()
                    .any(|(method, target)| { method == "GET" && target == expected }),
                "expected forwarded request {expected}, got {:?}",
                state.requests
            );
        }
    }

    shutdown_tx.send(()).expect("proxy shutdown send");
    let _addr = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("proxy shutdown timeout")
        .expect("proxy task join")
        .expect("proxy result");
    drop(fs::remove_dir_all(&www_base));
}

#[tokio::test]
async fn proxy_custom_api_prefix_readiness_and_trailing_slashes() {
    let (_server, url) = MockServer::start().await;
    let ctx = Arc::new(test_context_with_token(&url, "test-token"));
    let www_base = temp_path("proxy-sh-custom-www");
    let www_root = www_base.join("public");
    fs::create_dir_all(&www_root).expect("create www dir");
    fs::write(www_root.join("index.html"), b"<h1>custom</h1>").expect("write index");
    let args = ProxyArgs {
        address: "127.0.0.1".to_owned(),
        port: 0,
        api_prefix: Some("/custom".to_owned()),
        www: Some(www_root),
        www_prefix: Some("/static/".to_owned()),
        disable_filter: false,
    };
    let writer = SharedWriter::new();
    let mut task_writer = writer.clone();
    let task_ctx = Arc::clone(&ctx);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        run_proxy(&task_ctx, &args, &mut task_writer, Some(shutdown_rx)).await
    });
    let output = wait_for_output(&writer, "Starting to serve on ").await;
    let port = parse_port_after(&output, "Starting to serve on 127.0.0.1:");

    // `start-proxy /custom` in upstream proxy.sh probes `/$1/healthz`, i.e.
    // `//custom/healthz`. Prefixed readiness must succeed (via clean-path redirect).
    let double_slash_readiness = raw_proxy_request(port, "//custom/healthz").await;
    assert!(
        double_slash_readiness.starts_with("HTTP/1.1 301"),
        "response: {double_slash_readiness}"
    );
    assert!(
        double_slash_readiness.contains("location: /custom/healthz"),
        "response: {double_slash_readiness}"
    );
    let readiness_query = raw_proxy_request(port, "//custom/healthz?probe=1").await;
    assert!(
        readiness_query.contains("location: /custom/healthz?probe=1"),
        "response: {readiness_query}"
    );
    let readiness = raw_proxy_request(port, "/custom/healthz").await;
    assert!(
        readiness.starts_with("HTTP/1.1 200"),
        "response: {readiness}"
    );

    let base_redirect = raw_proxy_request(port, "/custom").await;
    assert!(
        base_redirect.starts_with("HTTP/1.1 301"),
        "response: {base_redirect}"
    );
    assert!(
        base_redirect.contains("location: /custom/"),
        "response: {base_redirect}"
    );

    let missing = raw_proxy_request(port, "/custom/api/kubernetes").await;
    assert!(missing.starts_with("HTTP/1.1 404"), "response: {missing}");
    let namespaces = raw_proxy_request(port, "/custom/api/v1/namespaces").await;
    assert!(
        namespaces.starts_with("HTTP/1.1 200"),
        "response: {namespaces}"
    );
    let metrics = raw_proxy_request(port, "/custom/metrics").await;
    assert!(metrics.starts_with("HTTP/1.1 200"), "response: {metrics}");
    let again = raw_proxy_request(port, "/custom/api/v1/namespaces").await;
    assert!(again.starts_with("HTTP/1.1 200"), "response: {again}");
    let outside = raw_proxy_request(port, "/version").await;
    assert!(outside.starts_with("HTTP/1.1 404"), "response: {outside}");

    let static_redirect = raw_proxy_request(port, "/static").await;
    assert!(
        static_redirect.starts_with("HTTP/1.1 301"),
        "response: {static_redirect}"
    );
    assert!(
        static_redirect.contains("location: /static/"),
        "response: {static_redirect}"
    );
    let static_index = raw_proxy_request(port, "/static/").await;
    assert!(
        static_index.starts_with("HTTP/1.1 200"),
        "response: {static_index}"
    );
    assert!(static_index.contains("<h1>custom</h1>"));

    shutdown_tx.send(()).expect("proxy shutdown send");
    let _addr = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("proxy shutdown timeout")
        .expect("proxy task join")
        .expect("proxy result");
    drop(fs::remove_dir_all(&www_base));
}

#[tokio::test]
async fn proxy_www_prefix_without_trailing_slash_is_normalized() {
    let (_server, url) = MockServer::start().await;
    let ctx = Arc::new(test_context_with_token(&url, "test-token"));
    let www_base = temp_path("proxy-www-prefix-www");
    let www_root = www_base.join("public");
    fs::create_dir_all(&www_root).expect("create www dir");
    fs::write(www_root.join("hello.txt"), b"hello assets").expect("write static file");
    let args = ProxyArgs {
        address: "127.0.0.1".to_owned(),
        port: 0,
        api_prefix: Some("/custom".to_owned()),
        www: Some(www_root),
        www_prefix: Some("/assets".to_owned()),
        disable_filter: false,
    };
    let writer = SharedWriter::new();
    let mut task_writer = writer.clone();
    let task_ctx = Arc::clone(&ctx);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        run_proxy(&task_ctx, &args, &mut task_writer, Some(shutdown_rx)).await
    });
    let output = wait_for_output(&writer, "Starting to serve on ").await;
    let port = parse_port_after(&output, "Starting to serve on 127.0.0.1:");

    let file = raw_proxy_request(port, "/assets/hello.txt").await;
    assert!(file.starts_with("HTTP/1.1 200"), "response: {file}");
    assert!(file.contains("hello assets"));
    let base = raw_proxy_request(port, "/assets").await;
    assert!(base.starts_with("HTTP/1.1 301"), "response: {base}");
    assert!(base.contains("location: /assets/"), "response: {base}");
    let listing = raw_proxy_request(port, "/assets/").await;
    assert!(listing.starts_with("HTTP/1.1 200"), "response: {listing}");
    assert!(listing.contains("hello.txt"));

    shutdown_tx.send(()).expect("proxy shutdown send");
    let _addr = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("proxy shutdown timeout")
        .expect("proxy task join")
        .expect("proxy result");
    drop(fs::remove_dir_all(&www_base));
}

async fn raw_proxy_request(port: u16, path: &str) -> String {
    let mut tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect proxy");
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    tcp.write_all(request.as_bytes())
        .await
        .expect("proxy request write");
    let mut raw_response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut raw_response))
        .await
        .expect("proxy response timeout")
        .expect("proxy response read");
    String::from_utf8_lossy(&raw_response).into_owned()
}

#[tokio::test]
async fn wait_for_container_running_states_and_timeout() {
    let (_server, url) = MockServer::start().await;
    let ctx = test_context(&url);

    wait_for_container_running(
        &ctx,
        "default",
        "wait-running",
        None,
        false,
        Duration::from_secs(2),
    )
    .await
    .expect("already running");
    wait_for_container_running(
        &ctx,
        "default",
        "wait-terminated",
        Some("app"),
        false,
        Duration::from_secs(2),
    )
    .await
    .expect("terminated exits cleanly");
    wait_for_container_running(
        &ctx,
        "default",
        "wait-ephemeral",
        Some("dbg"),
        true,
        Duration::from_secs(2),
    )
    .await
    .expect("ephemeral transitions to running via watch");

    let error = wait_for_container_running(
        &ctx,
        "default",
        "wait-timeout",
        Some("app"),
        false,
        Duration::from_millis(150),
    )
    .await
    .expect_err("waiting container should time out");
    assert!(
        error
            .detail()
            .contains("timed out waiting for container app in pod wait-timeout to be running"),
        "unexpected error: {}",
        error.detail()
    );
    assert!(
        error.detail().contains("ImagePullBackOff"),
        "expected waiting reason in error: {}",
        error.detail()
    );
}

#[tokio::test]
async fn debug_with_attach_waits_and_attaches() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let _target_type_check = DebugTarget {
        namespace: "default".to_owned(),
        pod_name: "debug-attach".to_owned(),
        container_name: "dbg".to_owned(),
        is_ephemeral: true,
    };

    let no_attach_args = DebugArgs {
        target: "pod/demo".to_owned(),
        container: Some("dbg".to_owned()),
        attach: false,
        ..DebugArgs::default()
    };
    let mut out = Vec::new();
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_debug_with_attach(
        &ctx,
        &no_attach_args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
        &mut out,
        None,
    )
    .await
    .expect("debug without attach");
    assert_eq!(code, 0);

    server.state().ephemeral_patches.clear();
    let attach_args = DebugArgs {
        target: "pod/debug-attach".to_owned(),
        container: Some("dbg".to_owned()),
        attach: true,
        stdin: true,
        tty: true,
        ..DebugArgs::default()
    };
    let mut out = Vec::new();
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_debug_with_attach(
        &ctx,
        &attach_args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
        &mut out,
        None,
    )
    .await
    .expect("debug with attach");
    assert_eq!(code, 0);
    let info = String::from_utf8(out).expect("utf8");
    assert!(info.contains("Ephemeral container dbg added to pod/debug-attach"));
    assert!(info.contains("If you don't see a command prompt, try pressing enter.\n"));
    assert_eq!(stdout.text(), "attach-out\n");
    assert!(stderr.text().is_empty());

    let state = server.state();
    let attach_req = state
        .requests
        .iter()
        .find(|(_, target)| target.contains("/pods/debug-attach/attach"))
        .expect("attach request");
    assert!(attach_req.1.contains("container=dbg"), "{}", attach_req.1);
    assert!(attach_req.1.contains("tty=true"), "{}", attach_req.1);
    assert!(attach_req.1.contains("stderr=false"), "{}", attach_req.1);
    assert!(attach_req.1.contains("stdin=true"), "{}", attach_req.1);
    assert!(attach_req.1.contains("stdout=true"), "{}", attach_req.1);
}

#[tokio::test]
async fn exec_tty_sets_stderr_false_and_skips_spdy_stderr() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);

    let ws_args = ExecArgs {
        pod: "exit42".to_owned(),
        command: vec!["sh".to_owned()],
        stdout: true,
        stderr: true,
        tty: true,
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &ws_args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect("exec tty ws");
    assert_eq!(code, 42);
    assert_eq!(stdout.text(), "before-exit");
    assert!(!stderr.text().contains("bad-news"));
    {
        let state = server.state();
        let req = state
            .requests
            .iter()
            .find(|(_, target)| target.contains("/pods/exit42/exec"))
            .expect("exec tty request");
        assert!(req.1.contains("tty=true"), "{}", req.1);
        assert!(req.1.contains("stderr=false"), "{}", req.1);
        assert!(!req.1.contains("stderr=true"), "{}", req.1);
    }

    let spdy_args = ExecArgs {
        pod: "spdy-tty".to_owned(),
        command: vec!["sh".to_owned()],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: true,
        ..ExecArgs::default()
    };
    let mut spdy_stdout = MemoryWriter::new();
    let mut spdy_stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &spdy_args,
        MemoryReader::new(Vec::new()),
        &mut spdy_stdout,
        &mut spdy_stderr,
    )
    .await
    .expect("exec tty spdy");
    assert_eq!(code, 0);
    assert_eq!(spdy_stdout.text(), "spdy-tty-out");
    let state = server.state();
    let mut streams = state.spdy_streams.clone();
    streams.sort_by_key(|(stream_id, _, _)| *stream_id);
    let mapping: Vec<(u32, &str)> = streams
        .iter()
        .map(|(stream_id, stream_type, _)| (*stream_id, stream_type.as_str()))
        .collect();
    assert_eq!(
        mapping,
        vec![(1, "error"), (3, "stdin"), (5, "stdout"), (9, "resize")]
    );
}

#[tokio::test]
async fn exec_resize_forwards_multiple_events_and_exits_with_open_stdin() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = ExecArgs {
        pod: "multi-resize".to_owned(),
        command: vec!["sh".to_owned()],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: true,
        ..ExecArgs::default()
    };
    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(64);
    let (resize_tx, resize_rx) = mpsc::channel::<ResizeEvent>(4);
    resize_tx
        .send(ResizeEvent {
            width: 100,
            height: 30,
        })
        .await
        .expect("send resize 1");
    resize_tx
        .send(ResizeEvent {
            width: 160,
            height: 50,
        })
        .await
        .expect("send resize 2");
    drop(resize_tx);

    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = tokio::time::timeout(
        Duration::from_secs(5),
        run_exec_with_resize(
            &ctx,
            &args,
            stdin_reader,
            &mut stdout,
            &mut stderr,
            Some(resize_rx),
        ),
    )
    .await
    .expect("session exits without waiting for stdin EOF")
    .expect("exec multi-resize");
    assert_eq!(code, 0);
    assert_eq!(stdout.text(), "resized-2");
    assert!(
        stderr.text().is_empty(),
        "unexpected stderr: {}",
        stderr.text()
    );
    assert_eq!(server.state().resize_events, vec![(100, 30), (160, 50)]);
    drop(stdin_writer.write_all(b"still-open").await);
}

#[tokio::test]
async fn exec_stdin_eof_sends_v5_close_channel_id() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = ExecArgs {
        pod: "echo-eof".to_owned(),
        command: vec!["cat".to_owned()],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: false,
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &args,
        MemoryReader::new(b"hi".to_vec()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect("exec echo");
    assert_eq!(code, 0);
    assert_eq!(stdout.text(), "hi:after-eof");
    assert_eq!(
        server.state().close_payloads,
        vec![vec![ChannelId::Stdin.as_u8()]]
    );
}

#[tokio::test]
async fn exec_waits_for_pending_pod_when_timeout_set() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = ExecArgs {
        pod: "exec-pending".to_owned(),
        container: Some("app".to_owned()),
        command: vec!["echo".to_owned(), "ready".to_owned()],
        stdout: true,
        stderr: true,
        pod_running_timeout_secs: Some(5),
        ..ExecArgs::default()
    };
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_exec(
        &ctx,
        &args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
    )
    .await
    .expect("exec waits for pending pod");
    assert_eq!(code, 0);
    assert_eq!(stdout.text(), "exec-ready\n");
    assert!(stderr.text().is_empty());

    let state = server.state();
    let watch_idx = state
        .requests
        .iter()
        .position(|(method, target)| {
            method == "GET" && target.contains("watch=true") && target.contains("exec-pending")
        })
        .expect("watch request for exec-pending");
    let exec_idx = state
        .requests
        .iter()
        .position(|(_, target)| target.contains("/pods/exec-pending/exec"))
        .expect("exec upgrade request");
    assert!(
        watch_idx < exec_idx,
        "expected watch before exec upgrade: {:?}",
        state.requests
    );
}

#[tokio::test]
async fn debug_attach_without_tty_omits_container_tty() {
    let (server, url) = MockServer::start().await;
    let ctx = test_context(&url);
    let args = DebugArgs {
        target: "pod/debug-attach".to_owned(),
        container: Some("dbg".to_owned()),
        attach: true,
        stdin: false,
        tty: false,
        ..DebugArgs::default()
    };
    let mut out = Vec::new();
    let mut stdout = MemoryWriter::new();
    let mut stderr = MemoryWriter::new();
    let code = run_debug_with_attach(
        &ctx,
        &args,
        MemoryReader::new(Vec::new()),
        &mut stdout,
        &mut stderr,
        &mut out,
        None,
    )
    .await
    .expect("debug attach without tty");
    assert_eq!(code, 0);
    let info = String::from_utf8(out).expect("utf8");
    assert!(!info.contains("If you don't see a command prompt"));

    let container = first_ephemeral_from_server(&server);
    let stdin = container
        .get_field(container.root(), "stdin")
        .and_then(|id| container.as_bool(id));
    let tty = container.get_field(container.root(), "tty");
    assert_eq!(stdin, Some(true));
    assert!(tty.is_none(), "expected tty omitted when args.tty is false");

    let state = server.state();
    let attach_req = state
        .requests
        .iter()
        .find(|(_, target)| target.contains("/pods/debug-attach/attach"))
        .expect("attach request");
    assert!(!attach_req.1.contains("tty=true"), "{}", attach_req.1);
    assert!(attach_req.1.contains("stderr=true"), "{}", attach_req.1);
}
