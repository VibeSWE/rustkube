//! Startup / liveness / readiness probes: exec (fake runtime, virtual time),
//! httpGet + tcpSocket against real loopback sockets (real time), HTTPS
//! with redirects against a real TLS server, gRPC health checks against a
//! real h2 server, startup gating and the probe-level
//! `terminationGracePeriodSeconds` override.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::IntOrString;
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::probes::{grpc_health_check, grpc_health_status, run_probe};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::harness::{
    Harness, condition, config, container, exec_probe, pod, status_of, wait_until,
};

fn ready(h: &Harness, name: &str) -> Option<String> {
    h.pod(name).and_then(|p| condition(&p, "Ready"))
}

#[tokio::test(start_paused = true)]
async fn startup_probe_gates_liveness_and_readiness() {
    let h = Harness::start().await;
    let startup_calls = Arc::new(AtomicU32::new(0));
    let calls = Arc::clone(&startup_calls);
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |cmd| {
            if cmd.first().map(String::as_str) == Some("startup") {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                return (Duration::ZERO, i32::from(n < 3), String::new());
            }
            (Duration::ZERO, 0, String::new())
        }),
    );
    let mut c = container("app");
    c.startup_probe = Some(exec_probe(&["startup"], 1, 10));
    c.liveness_probe = Some(exec_probe(&["live"], 1, 3));
    // A 10s readiness interval should not hide the startup success at 3s.
    c.readiness_probe = Some(exec_probe(&["ready"], 10, 3));
    h.create_pod(&pod("web", vec![c]));

    wait_until("probes after startup", Duration::from_secs(5), || {
        ready(&h, "web").as_deref() == Some("True") && !h.ops_matching("exec app live").is_empty()
    })
    .await;
    let names = h.rt.op_names();
    let startup_ok = names
        .iter()
        .enumerate()
        .filter(|(_, o)| o.starts_with("exec app startup"))
        .nth(3)
        .map(|(i, _)| i)
        .expect("4th startup probe succeeded");
    let first_live = names.iter().position(|o| o.starts_with("exec app live"));
    let first_ready = names.iter().position(|o| o.starts_with("exec app ready"));
    assert!(first_live.is_some_and(|i| i > startup_ok), "{names:?}");
    assert!(first_ready.is_some_and(|i| i > startup_ok), "{names:?}");
    let p = h.pod("web").expect("pod");
    assert_eq!(status_of(&p, "app").and_then(|s| s.started), Some(true));
    assert!(h.has_event("Unhealthy", "Startup probe failed"));
    h.kubelet.shutdown().await;
}

/// Upstream `prober_manager.UpdatePodStatus` runs a readiness probe with no
/// result at once when the container becomes started; the node e2e
/// "should be ready immediately after startupProbe succeeds" specs
/// (regular and restartable init containers) allow 25 s with a 30 s
/// readiness period.
#[tokio::test(start_paused = true)]
async fn readiness_runs_as_soon_as_the_startup_probe_succeeds() {
    let h = Harness::start().await;
    let startup_calls = Arc::new(AtomicU32::new(0));
    let calls = Arc::clone(&startup_calls);
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |cmd| {
            if cmd.first().map(String::as_str) == Some("startup") {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                return (Duration::ZERO, i32::from(n < 2), String::new());
            }
            (Duration::ZERO, 0, String::new())
        }),
    );
    let mut c = container("app");
    c.startup_probe = Some(exec_probe(&["startup"], 1, 120));
    c.readiness_probe = Some(exec_probe(&["ready"], 30, 3));
    h.create_pod(&pod("web", vec![c]));

    wait_until("started", Duration::from_secs(30), || {
        h.pod("web")
            .and_then(|p| status_of(&p, "app").and_then(|s| s.started))
            == Some(true)
    })
    .await;
    let started_at = tokio::time::Instant::now();
    wait_until("Ready", Duration::from_secs(60), || {
        ready(&h, "web").as_deref() == Some("True")
    })
    .await;
    let took = started_at.elapsed();
    assert!(
        took < Duration::from_secs(5),
        "ready {took:?} after started; the 30 s readiness period was waited out"
    );
    let names = h.rt.op_names();
    let startup_ok = names
        .iter()
        .enumerate()
        .filter(|(_, o)| o.starts_with("exec app startup"))
        .nth(2)
        .map(|(i, _)| i)
        .expect("3rd startup probe succeeded");
    let first_ready = names.iter().position(|o| o.starts_with("exec app ready"));
    assert!(first_ready.is_some_and(|i| i > startup_ok), "{names:?}");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn liveness_failure_restarts_with_probe_grace_override() {
    let h = Harness::start().await;
    let healthy = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&healthy);
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(move |_| {
                let code = i32::from(!flag.load(Ordering::SeqCst));
                (Duration::ZERO, code, "boom".to_owned())
            }),
    );
    let mut c = container("app");
    let mut live = exec_probe(&["live"], 1, 2);
    live.termination_grace_period_seconds = Some(3);
    c.liveness_probe = Some(live);
    let mut p = pod("web", vec![c]);
    p.spec.termination_grace_period_seconds = Some(60);
    h.create_pod(&p);
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    healthy.store(false, Ordering::SeqCst);
    wait_until("restarted", Duration::from_secs(60), || {
        h.pod("web")
            .and_then(|p| status_of(&p, "app").map(|s| s.restart_count))
            .is_some_and(|n| n >= 1)
    })
    .await;
    healthy.store(true, Ordering::SeqCst);
    assert_eq!(
        h.ops_matching("stop app#0").first().map(|o| o.op.clone()),
        Some("stop app#0 grace=3s".to_owned()),
        "probe-level terminationGracePeriodSeconds wins over the pod's 60s"
    );
    assert!(h.has_event("Unhealthy", "Liveness probe failed"));
    assert!(h.has_event(
        "Killing",
        "Container app failed liveness probe, will be restarted"
    ));
    assert!(h.ops_matching("start app#1").len() == 1);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn readiness_toggles_ready_without_restarts() {
    let h = Harness::start().await;
    let ok = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&ok);
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |_| {
            (
                Duration::ZERO,
                i32::from(!flag.load(Ordering::SeqCst)),
                String::new(),
            )
        }),
    );
    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["ready"], 1, 1));
    h.create_pod(&pod("web", vec![c]));
    wait_until("Ready", Duration::from_secs(10), || {
        ready(&h, "web").as_deref() == Some("True")
    })
    .await;
    ok.store(false, Ordering::SeqCst);
    wait_until("NotReady", Duration::from_secs(10), || {
        ready(&h, "web").as_deref() == Some("False")
    })
    .await;
    let p = h.pod("web").expect("pod");
    let ready_cond = p
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .expect("cond");
    assert_eq!(ready_cond.reason, "ContainersNotReady");
    assert_eq!(ready_cond.message, "containers with unready status: [app]");
    ok.store(true, Ordering::SeqCst);
    wait_until("Ready again", Duration::from_secs(10), || {
        ready(&h, "web").as_deref() == Some("True")
    })
    .await;
    assert_eq!(
        h.ops_matching("start app#").len(),
        1,
        "readiness never restarts"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_health_probe_against_a_real_h2_server() {
    let (port, server) = grpc_server().await;
    let mut cfg = config();
    cfg.internal_ips = vec!["127.0.0.1".to_owned()];
    let h = Harness::start_with(cfg).await;
    let grpc = |service: Option<&str>| {
        Some(Box::new(v1::Probe {
            probe_handler: v1::ProbeHandler {
                grpc: Some(Box::new(v1::GRPCAction {
                    port: i32::from(port),
                    service: service.map(str::to_owned),
                    ..v1::GRPCAction::default()
                })),
                ..v1::ProbeHandler::default()
            },
            period_seconds: 1,
            failure_threshold: 1,
            ..v1::Probe::default()
        }))
    };
    let mut ok = container("app");
    ok.readiness_probe = grpc(None);
    let mut p = pod("serving", vec![ok]);
    p.spec.host_network = true;
    h.create_pod(&p);
    let mut bad = container("app");
    bad.readiness_probe = grpc(Some("db"));
    let mut p = pod("not-serving", vec![bad]);
    p.spec.host_network = true;
    h.create_pod(&p);
    wait_until("SERVING → Ready", Duration::from_secs(15), || {
        ready(&h, "serving").as_deref() == Some("True")
    })
    .await;
    wait_until("NOT_SERVING event", Duration::from_secs(15), || {
        h.has_event(
            "Unhealthy",
            "Readiness probe failed: service unhealthy (responded with \"NOT_SERVING\")",
        )
    })
    .await;
    assert_eq!(ready(&h, "not-serving").as_deref(), Some("False"));
    h.kubelet.shutdown().await;
    server.abort();
}

/// `grpc.health.v1.Health/Check` over h2c: `""` → SERVING, `"db"` →
/// NOT_SERVING, `"gone"` → `grpc-status: 5` (trailers-only).
async fn grpc_server() -> (u16, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(sock).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        assert_eq!(req.uri().path(), "/grpc.health.v1.Health/Check");
                        let mut body = req.into_body();
                        let mut buf = Vec::new();
                        while let Some(Ok(c)) = body.data().await {
                            body.flow_control().release_capacity(c.len()).ok();
                            buf.extend_from_slice(&c);
                        }
                        let service =
                            String::from_utf8_lossy(buf.get(7..).unwrap_or_default()).into_owned();
                        let ok = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc");
                        if service == "truncated" {
                            // SERVING message, then the stream ends without
                            // any grpc-status (truncated / incomplete RPC).
                            let Ok(mut send) =
                                respond.send_response(ok.body(()).expect("resp"), false)
                            else {
                                return;
                            };
                            let frame = vec![0u8, 0, 0, 0, 2, 0x08, 1];
                            send.send_data(bytes::Bytes::from(frame), true).ok();
                            return;
                        }
                        if service == "short" || service == "compressed" {
                            // A SERVING frame whose header declares 5 bytes
                            // but carries only 2 (or is flagged compressed),
                            // followed by a clean `grpc-status: 0`.
                            let Ok(mut send) =
                                respond.send_response(ok.body(()).expect("resp"), false)
                            else {
                                return;
                            };
                            let frame = if service == "short" {
                                vec![0u8, 0, 0, 0, 5, 0x08, 1]
                            } else {
                                vec![1u8, 0, 0, 0, 2, 0x08, 1]
                            };
                            send.send_data(bytes::Bytes::from(frame), false).ok();
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            send.send_trailers(trailers).ok();
                            return;
                        }
                        if service == "head-status" {
                            // `grpc-status: 0` in the *initial* HEADERS of a
                            // non-Trailers-Only response, a SERVING message,
                            // then end of stream without trailers.
                            let resp = ok.header("grpc-status", "0").body(()).expect("resp");
                            let Ok(mut send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let frame = vec![0u8, 0, 0, 0, 2, 0x08, 1];
                            send.send_data(bytes::Bytes::from(frame), true).ok();
                            return;
                        }
                        if service == "gone" {
                            let resp = ok
                                .header("grpc-status", "5")
                                .header("grpc-message", "unknown service")
                                .body(())
                                .expect("resp");
                            respond.send_response(resp, true).ok();
                            return;
                        }
                        let status = if service.is_empty() { 1 } else { 2 };
                        let Ok(mut send) = respond.send_response(ok.body(()).expect("resp"), false)
                        else {
                            return;
                        };
                        let frame = vec![0u8, 0, 0, 0, 2, 0x08, status];
                        send.send_data(bytes::Bytes::from(frame), false).ok();
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                        send.send_trailers(trailers).ok();
                    });
                }
            });
        }
    });
    (port, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_health_check_maps_serving_status_and_rpc_errors() {
    let (port, server) = grpc_server().await;
    assert_eq!(grpc_health_check("127.0.0.1", port, "").await, Ok(1));
    assert_eq!(grpc_health_check("127.0.0.1", port, "db").await, Ok(2));
    let e = grpc_health_check("127.0.0.1", port, "gone")
        .await
        .expect_err("rpc error");
    assert!(e.contains("rpc error: code = 5"), "{e}");
    let e = grpc_health_check("127.0.0.1", port, "truncated")
        .await
        .expect_err("SERVING without a final grpc-status is not healthy");
    assert!(e.contains("without grpc-status"), "{e}");
    // R3 P2.3: once a DATA frame arrived, `grpc-status` from the initial
    // HEADERS no longer counts — the trailers must carry it.
    let e = grpc_health_check("127.0.0.1", port, "head-status")
        .await
        .expect_err("SERVING + head grpc-status without trailers is truncated");
    assert!(e.contains("without grpc-status"), "{e}");
    // R4 P2-7: the 5-byte frame header is honoured — a truncated SERVING
    // frame (declared length > received bytes) followed by a clean
    // `grpc-status: 0` trailer is a probe failure, as is a compressed one.
    let e = grpc_health_check("127.0.0.1", port, "short")
        .await
        .expect_err("truncated SERVING frame is not healthy");
    assert!(e.contains("truncated health response"), "{e}");
    let e = grpc_health_check("127.0.0.1", port, "compressed")
        .await
        .expect_err("compressed frame is rejected");
    assert!(e.contains("compressed"), "{e}");
    assert_eq!(grpc_health_status(&[0, 0, 0, 0, 2, 0x08, 1]), Some(1));
    assert_eq!(grpc_health_status(&[0, 0, 0, 0, 5, 0x08, 1]), None);
    assert_eq!(grpc_health_status(&[0, 0, 0, 0, 2, 0x08]), None);
    assert_eq!(
        grpc_health_status(&[0, 0, 0, 0, 2, 0x08, 1, 0, 0, 0, 0, 2, 0x08, 2]),
        None,
        "trailing data / a second message"
    );
    assert_eq!(grpc_health_status(&[0, 0, 0]), None);
    assert_eq!(
        grpc_health_status(&[0, 0, 0, 0, 3, 0x12, 9, 0]),
        None,
        "length-delimited field past the message end"
    );
    server.abort();
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead = closed.local_addr().expect("addr").port();
    drop(closed);
    let e = grpc_health_check("127.0.0.1", dead, "")
        .await
        .expect_err("refused");
    assert!(e.contains("failed to connect service"), "{e}");
}

/// Throwaway self-signed P-256 certificate (`CN=probe.test`); HTTPS probes
/// skip verification exactly like upstream, so its identity is irrelevant.
const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBgTCCASegAwIBAgIUIoHDDSpWMBcZSwAySVwQKRO239YwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKcHJvYmUudGVzdDAgFw0yNjEyMDQxMDA1NDVaGA8yMTI2MTEx
MDEwMDU0NVowFTETMBEGA1UEAwwKcHJvYmUudGVzdDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABEh/kX07Uw4Alp+VdASIt2LgI0a11+DqQ7E3sGX0aM0mKremu99v
7WcWnPRKyqlQvF5+kenDqW1EpM6kFKBSYcyjUzBRMB0GA1UdDgQWBBTff3lkaHWy
F1oZjMSSfEnB2L7BLDAfBgNVHSMEGDAWgBTff3lkaHWyF1oZjMSSfEnB2L7BLDAP
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQCj/KgxsAVbxlHjbkZd
rW8qnYXU/ATYXPxWFTJ+hkX18AIgBQj2N4OZkQHpafLIX+d/PmHUkelFcClgADUY
cgPHfng=
-----END CERTIFICATE-----
";
const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQghYtGZX2XiDSaV/Un
ORsc+neWyMiUBbef6IfseK1aTXehRANCAARIf5F9O1MOAJaflXQEiLdi4CNGtdfg
6kOxN7Bl9GjNJiq3prvfb+1nFpz0SsqpULxefpHpw6ltRKTOpBSgUmHM
-----END PRIVATE KEY-----
";

/// The [`TEST_CERT_PEM`] server identity.
pub(crate) fn test_identity() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use rustls::pki_types::pem::PemObject;
    let cert =
        rustls::pki_types::CertificateDer::from_pem_slice(TEST_CERT_PEM.as_bytes()).expect("cert");
    let key =
        rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_KEY_PEM.as_bytes()).expect("key");
    (cert, key)
}

/// HTTPS server with a redirect graph: `/start` → `/mid?x=1` →
/// absolute same-host `/ok` (200); `/loop` → itself; `/away` → another
/// host; `/fail` → `/bad` (503). Counts requests.
async fn https_server(hits: Arc<AtomicU32>) -> (u16, tokio::task::JoinHandle<()>) {
    let (cert, key) = test_identity();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server cfg");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let mut n = 0;
                while let Some(slot) = buf.get_mut(n..) {
                    match s.read(slot).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => n += k,
                    }
                    if buf
                        .get(..n)
                        .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
                    {
                        break;
                    }
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("").to_owned();
                let resp = match path.split('?').next().unwrap_or("") {
                    "/start" => "HTTP/1.1 302 Found\r\nLocation: /mid?x=1\r\n".to_owned(),
                    "/mid" => {
                        format!("HTTP/1.1 301 Moved\r\nLocation: https://127.0.0.1:{port}/ok\r\n")
                    }
                    "/ok" => "HTTP/1.1 200 OK\r\n".to_owned(),
                    "/loop" => "HTTP/1.1 302 Found\r\nLocation: /loop\r\n".to_owned(),
                    "/away" => {
                        "HTTP/1.1 302 Found\r\nLocation: http://elsewhere.invalid/\r\n".to_owned()
                    }
                    "/fail" => "HTTP/1.1 302 Found\r\nLocation: bad\r\n".to_owned(),
                    _ => "HTTP/1.1 503 Service Unavailable\r\n".to_owned(),
                };
                let resp = format!("{resp}Content-Length: 0\r\nConnection: close\r\n\r\n");
                s.write_all(resp.as_bytes()).await.ok();
                s.shutdown().await.ok();
            });
        }
    });
    (port, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_probes_skip_verification_and_follow_same_host_redirects() {
    let hits = Arc::new(AtomicU32::new(0));
    let (port, server) = https_server(Arc::clone(&hits)).await;
    let rt = FakeRuntime::default();
    let c = container("app");
    let probe = |path: &str| v1::ProbeHandler {
        http_get: Some(Box::new(v1::HTTPGetAction {
            scheme: "HTTPS".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: IntOrString::from_int(i32::from(port)),
            path: path.to_owned(),
            ..v1::HTTPGetAction::default()
        })),
        ..v1::ProbeHandler::default()
    };
    let run = |path: &'static str| {
        let handler = probe(path);
        let (rt, c) = (&rt, &c);
        async move { run_probe(rt, "cid", &handler, c, "127.0.0.1", Duration::from_secs(5)).await }
    };

    let out = run("/start").await;
    assert!(out.ok, "{}", out.message);
    assert_eq!(
        hits.swap(0, Ordering::SeqCst),
        3,
        "two same-host redirects followed"
    );

    let out = run("/away").await;
    assert!(
        out.ok && out.warning,
        "a cross-host 302 is not followed and counts as success, with a warning"
    );
    assert_eq!(out.message, "Probe terminated redirects, Response body: ");
    assert_eq!(hits.swap(0, Ordering::SeqCst), 1);

    let out = run("/fail").await;
    assert!(!out.ok);
    assert!(out.message.contains("statuscode: 503"), "{}", out.message);
    hits.store(0, Ordering::SeqCst);

    let out = run("/loop").await;
    assert!(!out.ok);
    assert!(
        out.message.contains("stopped after 10 redirects"),
        "{}",
        out.message
    );
    assert_eq!(hits.load(Ordering::SeqCst), 10);
    server.abort();
}

/// Answers every request with a `302` to `http://0.0.0.0/` (another host)
/// carrying agnhost's `/redirect` body; `/chunked` sends it chunked.
async fn redirect_server() -> (u16, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut n = 0;
                while n < buf.len() {
                    match s.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => n += k,
                    }
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = "<a href=\"http://0.0.0.0/\">Found</a>.\n\n";
                let head =
                    "HTTP/1.1 302 Found\r\nLocation: http://0.0.0.0/\r\nConnection: close\r\n";
                let resp = if req.starts_with("GET /chunked ") {
                    let (a, b) = body.split_at(10);
                    format!(
                        "{head}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
                        a.len(),
                        b.len()
                    )
                } else {
                    format!("{head}Content-Length: {}\r\n\r\n{body}", body.len())
                };
                s.write_all(resp.as_bytes()).await.ok();
            });
        }
    });
    (port, task)
}

/// Upstream `DoHTTPProbe` + `prober.runProbe`: an HTTP probe stopped at a
/// redirect to another host succeeds and is reported as a Warning
/// `ProbeWarning` event "<Kind> probe warning: Probe terminated redirects,
/// Response body: <body>" (node e2e "should *not* be restarted with a
/// non-local redirect http liveness probe", containers and restartable
/// init containers).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_local_redirect_is_a_probe_warning_event() {
    let (port, server) = redirect_server().await;
    let rt = FakeRuntime::default();
    let get = |path: &str| v1::ProbeHandler {
        http_get: Some(Box::new(v1::HTTPGetAction {
            host: "127.0.0.1".to_owned(),
            port: IntOrString::from_int(i32::from(port)),
            path: path.to_owned(),
            ..v1::HTTPGetAction::default()
        })),
        ..v1::ProbeHandler::default()
    };
    let want =
        "Probe terminated redirects, Response body: <a href=\"http://0.0.0.0/\">Found</a>.\n\n";
    for path in ["/redirect", "/chunked"] {
        let out = run_probe(
            &rt,
            "cid",
            &get(path),
            &container("app"),
            "127.0.0.1",
            Duration::from_secs(5),
        )
        .await;
        assert!(out.ok && out.warning, "{path}: {out:?}");
        assert_eq!(out.message, want, "{path}");
    }

    let mut cfg = config();
    cfg.internal_ips = vec!["127.0.0.1".to_owned()];
    let h = Harness::start_with(cfg).await;
    let mut c = container("app");
    c.liveness_probe = Some(Box::new(v1::Probe {
        probe_handler: get("/redirect"),
        period_seconds: 1,
        failure_threshold: 1,
        ..v1::Probe::default()
    }));
    let mut p = pod("web", vec![c]);
    p.spec.host_network = true;
    h.create_pod(&p);
    wait_until("ProbeWarning event", Duration::from_secs(15), || {
        h.has_event(
            "ProbeWarning",
            "Liveness probe warning: Probe terminated redirects, Response body: <a href=\"http://0.0.0.0/\">Found</a>.",
        )
    })
    .await;
    assert!(
        !h.has_event("Unhealthy", "Liveness probe"),
        "a warning is not a failure"
    );
    assert_eq!(h.ops_matching("start app#").len(), 1, "never restarted");
    h.kubelet.shutdown().await;
    server.abort();
}

/// Minimal HTTP server answering 200 or 500 depending on `healthy`.
async fn http_server(healthy: Arc<AtomicBool>) -> (u16, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let healthy = Arc::clone(&healthy);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut n = 0;
                while n < buf.len() {
                    match s.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => n += k,
                    }
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req.starts_with("GET /healthz HTTP/1.1\r\n"), "{req}");
                assert!(req.contains("User-Agent: kube-probe/"), "{req}");
                let (code, body) = if healthy.load(Ordering::SeqCst) {
                    ("200 OK", "ok")
                } else {
                    ("500 Internal Server Error", "bad")
                };
                let resp = format!(
                    "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.ok();
            });
        }
    });
    (port, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_and_tcp_probes_against_real_loopback_sockets() {
    let healthy = Arc::new(AtomicBool::new(true));
    let (http_port, http_task) = http_server(Arc::clone(&healthy)).await;
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let tcp_port = tcp.local_addr().expect("addr").port();
    let tcp_task = tokio::spawn(async move {
        while let Ok((s, _)) = tcp.accept().await {
            drop(s);
        }
    });

    let mut cfg = config();
    cfg.internal_ips = vec!["127.0.0.1".to_owned()];
    let h = Harness::start_with(cfg).await;
    let mut c = container("app");
    c.ports = vec![v1::ContainerPort {
        name: "http".to_owned(),
        container_port: i32::from(http_port),
        ..v1::ContainerPort::default()
    }];
    c.readiness_probe = Some(Box::new(v1::Probe {
        probe_handler: v1::ProbeHandler {
            http_get: Some(Box::new(v1::HTTPGetAction {
                path: "/healthz".to_owned(),
                port: IntOrString::from_str("http"),
                ..v1::HTTPGetAction::default()
            })),
            ..v1::ProbeHandler::default()
        },
        period_seconds: 1,
        failure_threshold: 1,
        ..v1::Probe::default()
    }));
    c.liveness_probe = Some(Box::new(v1::Probe {
        probe_handler: v1::ProbeHandler {
            tcp_socket: Some(Box::new(v1::TCPSocketAction {
                port: IntOrString::from_int(i32::from(tcp_port)),
                ..v1::TCPSocketAction::default()
            })),
            ..v1::ProbeHandler::default()
        },
        period_seconds: 1,
        failure_threshold: 1,
        termination_grace_period_seconds: Some(1),
        ..v1::Probe::default()
    }));
    let mut p = pod("web", vec![c]);
    p.spec.host_network = true;
    h.create_pod(&p);

    wait_until("http readiness → Ready", Duration::from_secs(15), || {
        ready(&h, "web").as_deref() == Some("True")
    })
    .await;
    let p = h.pod("web").expect("pod");
    assert_eq!(p.status.pod_ip, "127.0.0.1", "hostNetwork podIP = hostIP");
    healthy.store(false, Ordering::SeqCst);
    wait_until("http 500 → NotReady", Duration::from_secs(15), || {
        ready(&h, "web").as_deref() == Some("False")
    })
    .await;
    assert!(h.has_event(
        "Unhealthy",
        "Readiness probe failed: HTTP probe failed with statuscode: 500"
    ));
    healthy.store(true, Ordering::SeqCst);
    wait_until("Ready again", Duration::from_secs(15), || {
        ready(&h, "web").as_deref() == Some("True")
    })
    .await;
    assert_eq!(h.ops_matching("start app#").len(), 1);

    // Close the TCP port: liveness fails and the container is restarted.
    tcp_task.abort();
    tcp_task.await.ok();
    wait_until("tcp liveness restart", Duration::from_secs(20), || {
        h.ops_matching("start app#1").len() == 1
    })
    .await;
    assert!(h.has_event("Unhealthy", "Liveness probe failed"));
    assert!(h.has_event("Killing", "failed liveness probe, will be restarted"));
    h.kubelet.shutdown().await;
    http_task.abort();
}

#[tokio::test(start_paused = true)]
async fn newly_started_pods_recover_before_the_first_regular_readiness_period() {
    let h = Harness::start().await;
    let names: Vec<_> = (0..24).map(|i| format!("app-{i}")).collect();
    for name in &names {
        let attempts = AtomicU32::new(0);
        h.rt.script(
            name,
            ContainerScript::default().with_exec(move |_| {
                // Simulate a server that is still opening its listener.
                let failed = attempts.fetch_add(1, Ordering::SeqCst) < 2;
                (Duration::ZERO, i32::from(failed), String::new())
            }),
        );
        let mut c = container(name);
        c.readiness_probe = Some(exec_probe(&["ready"], 10, 3));
        h.create_pod(&pod(name, vec![c]));
    }
    wait_until("all pods Ready", Duration::from_secs(2), || {
        names
            .iter()
            .all(|name| ready(&h, name).as_deref() == Some("True"))
    })
    .await;
    assert!(h.has_event("Unhealthy", "Readiness probe failed"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn persistently_unready_pod_resumes_the_original_schedule() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(|_| (Duration::ZERO, 1, String::new())),
    );
    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["ready"], 10, 3));
    h.create_pod(&pod("web", vec![c]));

    let calls = || h.ops_matching("exec app ready").len();
    wait_until("first probe", Duration::from_secs(2), || calls() == 1).await;
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_eq!(calls(), 5, "only four extra probes in the initial period");
    let warnings = || {
        h.events()
            .iter()
            .filter(|e| e.reason == "Unhealthy")
            .map(|e| e.count)
            .sum::<i32>()
    };
    assert_eq!(
        warnings(),
        1,
        "early failures must not flood the event recorder"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(calls(), 6, "regular probe still due at 10s");
    assert_eq!(warnings(), 2, "regular failures still emit warnings");
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(calls(), 12, "steady cadence is once per period");
    assert_eq!(ready(&h, "web").as_deref(), Some("False"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn readiness_retries_preserve_initial_delay_and_thresholds() {
    let h = Harness::start().await;
    let healthy = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&healthy);
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |_| {
            (
                Duration::ZERO,
                i32::from(!flag.load(Ordering::SeqCst)),
                String::new(),
            )
        }),
    );
    let mut probe = exec_probe(&["ready"], 10, 3);
    probe.initial_delay_seconds = 5;
    probe.success_threshold = 2;
    let mut c = container("app");
    c.readiness_probe = Some(probe);
    h.create_pod(&pod("web", vec![c]));
    let calls = || h.ops_matching("exec app ready").len();

    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(calls(), 0, "honor initialDelaySeconds");
    wait_until("initial failure", Duration::from_secs(2), || calls() == 1).await;
    healthy.store(true, Ordering::SeqCst);
    wait_until("first success", Duration::from_secs(1), || calls() == 2).await;
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_eq!(calls(), 2, "successes must be a full period apart");
    assert_ne!(ready(&h, "web").as_deref(), Some("True"));
    wait_until("second success", Duration::from_secs(2), || {
        ready(&h, "web").as_deref() == Some("True")
    })
    .await;

    healthy.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert_eq!(
        calls(),
        5,
        "failures while Ready must be a full period apart"
    );
    assert_eq!(ready(&h, "web").as_deref(), Some("True"));
    wait_until("third failure", Duration::from_secs(2), || {
        ready(&h, "web").as_deref() == Some("False")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_eq!(
        calls(),
        6,
        "losing readiness must not rearm startup retries"
    );
    h.kubelet.shutdown().await;
}
