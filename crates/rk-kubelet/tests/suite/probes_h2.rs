//! Kubernetes 1.38 probe transports against real loopback servers: `httpGet`
//! with `protocol: HTTP2` (HTTP/2 cleartext, upstream `TestProbeH2C_*`) and
//! `grpc` with `mode: TLS` (upstream `TestGrpcProber_Probe` TLS cases).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::IntOrString;
use rk_kubelet::fake::FakeRuntime;
use rk_kubelet::probes::{HandlerOutcome, run_hook, run_probe};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::harness::container;
use crate::probes::test_identity;

type Request = http::Request<h2::RecvStream>;
type Respond = h2::server::SendResponse<Bytes>;

/// Serves `io` as HTTP/2, answering each request with `answer`.
async fn serve<S, F, Fut>(io: S, answer: F)
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request, Respond) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let Ok(mut conn) = h2::server::handshake(io).await else {
        return;
    };
    while let Some(Ok((request, respond))) = conn.accept().await {
        tokio::spawn(answer(request, respond));
    }
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    (listener, port)
}

fn respond_with(mut respond: Respond, response: http::response::Builder, body: &'static str) {
    let response = response.body(()).expect("response");
    if let Ok(mut stream) = respond.send_response(response, false) {
        drop(stream.send_data(Bytes::from_static(body.as_bytes()), true));
    }
}

/// `startH2CServer`: `/` 200, `/fail` 500, `/hang` never answers, `/stall`
/// answers without ending its body, `/start` → `/`, `/loop` → itself,
/// `/away` → another host, `/tls` → `https` on the same host.
async fn h2c_server(hits: Arc<AtomicU32>) -> (u16, JoinHandle<()>) {
    let (listener, port) = listen().await;
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let hits = Arc::clone(&hits);
            tokio::spawn(serve(
                sock,
                move |request: Request, mut respond: Respond| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    async move {
                        assert_eq!(request.version(), http::Version::HTTP_2);
                        assert_eq!(request.headers()["user-agent"], "kube-probe/1.38");
                        let redirect = |to: String| {
                            http::Response::builder().status(302).header("location", to)
                        };
                        match request.uri().path() {
                            "/" => respond_with(respond, http::Response::builder(), "h2c ok"),
                            "/fail" => {
                                respond_with(
                                    respond,
                                    http::Response::builder().status(500),
                                    "h2c error",
                                );
                            }
                            "/start" => respond_with(respond, redirect("/".to_owned()), ""),
                            "/loop" => respond_with(respond, redirect("/loop".to_owned()), ""),
                            "/away" => {
                                let to = "http://elsewhere.invalid/".to_owned();
                                respond_with(respond, redirect(to), "gone");
                            }
                            "/tls" => {
                                let to = format!("https://127.0.0.1:{port}/");
                                respond_with(respond, redirect(to), "");
                            }
                            "/stall" => {
                                let head = http::Response::new(());
                                let _open = respond.send_response(head, false);
                                std::future::pending::<()>().await;
                            }
                            _ => {
                                let _open = respond;
                                std::future::pending::<()>().await;
                            }
                        }
                    }
                },
            ));
        }
    });
    (port, task)
}

fn http_get(port: u16, path: &str, protocol: Option<&str>) -> v1::HTTPGetAction {
    v1::HTTPGetAction {
        port: IntOrString::from_int(i32::from(port)),
        path: path.to_owned(),
        protocol: protocol.map(str::to_owned),
        ..v1::HTTPGetAction::default()
    }
}

async fn probe(handler: v1::ProbeHandler, timeout: Duration) -> HandlerOutcome {
    let rt = FakeRuntime::default();
    run_probe(
        &rt,
        "cid",
        &handler,
        &container("app"),
        "127.0.0.1",
        timeout,
    )
    .await
}

async fn probe_h2c(port: u16, path: &str, timeout: Duration) -> HandlerOutcome {
    let handler = v1::ProbeHandler {
        http_get: Some(Box::new(http_get(port, path, Some("HTTP2")))),
        ..v1::ProbeHandler::default()
    };
    probe(handler, timeout).await
}

const LONG: Duration = Duration::from_secs(20);

/// Upstream `TestProbeH2C_H2C_Success`, `_Failure` and `_Timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2c_probe_success_failure_and_timeout() {
    let (port, server) = h2c_server(Arc::default()).await;

    let out = probe_h2c(port, "/", LONG).await;
    assert!(out.ok && !out.warning, "{out:?}");

    let out = probe_h2c(port, "/fail", LONG).await;
    assert!(!out.ok);
    assert_eq!(out.message, "HTTP probe failed with statuscode: 500");

    for path in ["/hang", "/stall"] {
        let out = probe_h2c(port, path, Duration::from_secs(1)).await;
        assert!(!out.ok, "{path}");
        assert!(
            out.message.contains("context deadline exceeded"),
            "{path}: {}",
            out.message
        );
    }
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2c_probe_follows_only_same_host_redirects() {
    let hits = Arc::new(AtomicU32::new(0));
    let (port, server) = h2c_server(Arc::clone(&hits)).await;

    let out = probe_h2c(port, "/start", LONG).await;
    assert!(out.ok && !out.warning, "{out:?}");
    assert_eq!(hits.swap(0, Ordering::SeqCst), 2);

    let out = probe_h2c(port, "/away", LONG).await;
    assert!(out.ok && out.warning, "{out:?}");
    assert_eq!(
        out.message,
        "Probe terminated redirects, Response body: gone"
    );
    assert_eq!(hits.swap(0, Ordering::SeqCst), 1);

    let out = probe_h2c(port, "/loop", LONG).await;
    assert!(!out.ok);
    assert!(
        out.message.ends_with("stopped after 10 redirects"),
        "{}",
        out.message
    );
    assert_eq!(hits.swap(0, Ordering::SeqCst), 10);

    let out = probe_h2c(port, "/tls", LONG).await;
    assert!(!out.ok, "certificates are verified after an https redirect");
    server.abort();
}

/// Without `protocol: HTTP2` the same server only sees HTTP/1.1, which an
/// HTTP/2 prior-knowledge server refuses; lifecycle hooks never use h2c.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_protocols_and_hooks_stay_on_http1() {
    let hits = Arc::new(AtomicU32::new(0));
    let (port, server) = h2c_server(Arc::clone(&hits)).await;
    for protocol in [None, Some("HTTP1")] {
        let handler = v1::ProbeHandler {
            http_get: Some(Box::new(http_get(port, "/", protocol))),
            ..v1::ProbeHandler::default()
        };
        let out = probe(handler, Duration::from_secs(2)).await;
        assert!(!out.ok, "{protocol:?}: {out:?}");
    }
    let hook = v1::LifecycleHandler {
        http_get: Some(Box::new(http_get(port, "/", Some("HTTP2")))),
        ..v1::LifecycleHandler::default()
    };
    let rt = FakeRuntime::default();
    let app = container("app");
    let out = run_hook(&rt, "cid", &hook, &app, "127.0.0.1", Duration::from_secs(2)).await;
    assert!(!out.ok, "{out:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    server.abort();
}

/// A server that answers and closes the connection at once is healthy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2c_answer_followed_by_a_close_counts() {
    let (listener, port) = listen().await;
    let server = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(sock).await else {
                    return;
                };
                if let Some(Ok((_request, respond))) = conn.accept().await {
                    respond_with(respond, http::Response::builder(), "bye");
                }
                conn.graceful_shutdown();
                while conn.accept().await.is_some() {}
            });
        }
    });
    for _ in 0..20 {
        let out = probe_h2c(port, "/", LONG).await;
        assert!(out.ok, "{out:?}");
    }
    server.abort();
}

#[derive(Clone, Copy)]
enum Health {
    Serving,
    Status(&'static str, &'static str),
}

async fn answer_health(health: Health, mut respond: Respond) {
    let head = http::Response::builder().header("content-type", "application/grpc");
    match health {
        Health::Serving => {
            let mut stream = respond
                .send_response(head.body(()).expect("response"), false)
                .expect("send");
            let message = Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 1]);
            drop(stream.send_data(message, false));
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            drop(stream.send_trailers(trailers));
        }
        Health::Status(code, message) => {
            let head = head
                .header("grpc-status", code)
                .header("grpc-message", message);
            drop(respond.send_response(head.body(()).expect("response"), true));
        }
    }
}

/// A gRPC health server, over TLS offering `alpn` when given.
async fn grpc_server(alpn: Option<&[&str]>, health: Health) -> (u16, JoinHandle<()>) {
    let acceptor = alpn.map(|alpn| {
        let (cert, key) = test_identity();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cfg");
        cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    });
    let (listener, port) = listen().await;
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let answer = move |request: Request, respond: Respond| async move {
                    assert_eq!(request.uri().path(), "/grpc.health.v1.Health/Check");
                    assert_eq!(request.headers()["user-agent"], "kube-probe/1.38");
                    answer_health(health, respond).await;
                };
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(tls) = acceptor.accept(sock).await {
                            serve(tls, answer).await;
                        }
                    }
                    None => serve(sock, answer).await,
                }
            });
        }
    });
    (port, task)
}

async fn probe_grpc(port: u16, mode: Option<&str>) -> HandlerOutcome {
    let handler = v1::ProbeHandler {
        grpc: Some(Box::new(v1::GRPCAction {
            port: i32::from(port),
            mode: mode.map(str::to_owned),
            ..v1::GRPCAction::default()
        })),
        ..v1::ProbeHandler::default()
    };
    probe(handler, Duration::from_secs(5)).await
}

/// Upstream `TestGrpcProber_Probe` ("TLS probe" cases): the client mode has
/// to match the server; the certificate itself is not verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_probe_mode_has_to_match_the_server() {
    let (tls, tls_task) = grpc_server(Some(&["h2"]), Health::Serving).await;
    let (plain, plain_task) = grpc_server(None, Health::Serving).await;
    for (port, mode, healthy) in [
        (tls, Some("TLS"), true),
        (tls, Some("Plaintext"), false),
        (tls, None, false),
        (plain, Some("TLS"), false),
        (plain, Some("Plaintext"), true),
        (plain, None, true),
    ] {
        let out = probe_grpc(port, mode).await;
        assert_eq!(out.ok, healthy, "tls={} {mode:?}: {out:?}", port == tls);
        if !healthy {
            let want = format!("error: failed to connect service at \"127.0.0.1:{port}\": ");
            assert!(out.message.starts_with(&want), "{}", out.message);
        }
    }
    tls_task.abort();
    plain_task.abort();

    // grpc-go enforces ALPN.
    let (port, task) = grpc_server(Some(&[]), Health::Serving).await;
    let out = probe_grpc(port, Some("TLS")).await;
    assert!(!out.ok);
    assert!(
        out.message.ends_with("missing selected ALPN property"),
        "{}",
        out.message
    );
    task.abort();
}

/// Upstream 1.38 `grpcProber.Probe` failure texts, including "Should: fail
/// fast when the connection is refused".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_probe_failure_messages() {
    let (listener, port) = listen().await;
    drop(listener);
    let start = std::time::Instant::now();
    let out = probe_grpc(port, None).await;
    let want = format!("error: failed to connect service at \"127.0.0.1:{port}\": ");
    assert!(out.message.starts_with(&want), "{}", out.message);
    assert!(start.elapsed() < Duration::from_secs(4), "fails fast");

    for (code, message, want) in [
        (
            "12",
            "unknown service grpc.health.v1.Health",
            "error: this server does not implement the grpc health protocol \
             (grpc.health.v1.Health): unknown service grpc.health.v1.Health"
                .to_owned(),
        ),
        (
            "4",
            "late",
            "timeout: health rpc did not complete within 5s".to_owned(),
        ),
        (
            "5",
            "unknown service",
            "error: health rpc probe failed: rpc error: code = 5 desc = unknown service".to_owned(),
        ),
    ] {
        let (port, task) = grpc_server(None, Health::Status(code, message)).await;
        let out = probe_grpc(port, None).await;
        assert!(!out.ok);
        assert_eq!(out.message, want);
        task.abort();
    }
    let (port, task) = grpc_server(None, Health::Status("14", "shutting down")).await;
    let out = probe_grpc(port, None).await;
    let want = format!("error: failed to connect service at \"127.0.0.1:{port}\": shutting down");
    assert_eq!(out.message, want);
    task.abort();
}
