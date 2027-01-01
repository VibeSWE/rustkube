//! Minimal opt-in loopback-only (`127.0.0.1`) restricted kubelet read-only HTTP
//! listener (`--read-only-port`, default `0` = disabled; upstream `10255`).
//!
//! Upstream node conformance tests (`ContainerMetrics`, `ResourceMetricsAPI`,
//! and `PodResourcesAPI`) query `http://localhost:10255/metrics/cadvisor`,
//! `/metrics/resource`, `/stats/summary`, and `/metrics` directly on the
//! loopback read-only port without proxy/auth.
//!
//! Security boundary: this listener is strictly separate from
//! `rk_kubelet_streaming::KubeletServer`. It is disabled by default (`0`),
//! binds ONLY `127.0.0.1`, speaks HTTP/1.1 only, and exposes ONLY:
//! * `GET`/`HEAD` `/metrics`
//! * `GET`/`HEAD` `/metrics/cadvisor`
//! * `GET`/`HEAD` `/metrics/resource`
//! * `GET`/`HEAD` `/healthz`
//! * `GET`/`HEAD` `/stats/summary`
//!
//! Every other path (`/`, `/configz`, `/pods`, `/runningpods`, `/logs`,
//! `/containerLogs`, `/exec`, `/attach`, `/portForward`, `/metrics/probes`, ...)
//! strictly returns `404 Not Found`. Non-`GET`/`HEAD` methods on matched paths
//! return `405 Method Not Allowed`.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rk_kubelet_streaming::cadvisor::CadvisorStatsSource;
use rk_kubelet_streaming::stats::{self, ResourceStatsSource};
use rk_kubelet_streaming::summary::{
    CollectCtx, Summary, SummaryError, SummaryOptions, SummarySource, encode_summary, unix_now,
};
use rk_kubelet_streaming::volume_metrics::{VolumeMetricsSource, encode_volume_metrics};
use rk_metrics::PROMETHEUS_CONTENT_TYPE;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::error::{ServerError, err_server};

/// Maximum concurrent connections accepted by the loopback read-only listener.
const MAX_CONNS: usize = 64;
/// Maximum concurrent blocking metrics/summary scrapes on the read-only port.
const MAX_CONCURRENT_SCRAPES: usize = 4;
/// Maximum HTTP/1.1 header buffer per connection (8 KiB).
const MAX_BUF_SIZE: usize = 8 * 1024;
/// Header read deadline so an idle local client cannot hold a permit forever.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-request scrape timeout (`503` if exceeded).
const SCRAPE_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded drain budget on graceful shutdown.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(2);

/// Data sources wired into the restricted loopback read-only listener.
pub struct ReadOnlySources {
    /// Node name reported in `/stats/summary`.
    pub node_name: String,
    /// `/metrics/cadvisor` collector.
    pub cadvisor: Arc<dyn CadvisorStatsSource>,
    /// `/metrics/resource` collector.
    pub stats: Arc<dyn ResourceStatsSource>,
    /// Optional `/stats/summary` collector.
    pub summary: Option<Arc<dyn SummarySource>>,
    /// Optional kubelet volume metrics included in `/metrics`.
    pub volume_metrics: Option<Arc<dyn VolumeMetricsSource>>,
}

struct ReadOnlyState {
    node_name: String,
    cadvisor: Arc<dyn CadvisorStatsSource>,
    stats: Arc<dyn ResourceStatsSource>,
    summary: Option<Arc<dyn SummarySource>>,
    volume_metrics: Option<Arc<dyn VolumeMetricsSource>>,
    scrape_permits: Arc<Semaphore>,
}

/// Reserves `127.0.0.1:<port>` when `port != 0`, or returns `Ok(None)` when
/// `port == 0` (disabled).
///
/// # Errors
/// Bind failure (for example `EADDRINUSE` on a pinned `--read-only-port`).
pub async fn reserve(port: u16) -> Result<Option<TcpListener>, ServerError> {
    if port == 0 {
        return Ok(None);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listener = TcpListener::bind(addr).await.map_err(|e| {
        err_server(format!(
            "bind kubelet read-only listener {addr} (--read-only-port): {e}"
        ))
    })?;
    Ok(Some(listener))
}

/// The bound port of a reserved loopback read-only listener (`0` when disabled).
#[must_use]
pub fn reserved_port(listener: Option<&TcpListener>) -> u16 {
    listener
        .and_then(|l| l.local_addr().ok())
        .map_or(0, |a| a.port())
}

/// Handle to the running loopback restricted read-only HTTP server.
#[derive(Debug)]
pub struct KubeletReadOnlyHandle {
    addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl KubeletReadOnlyHandle {
    /// Actual bound loopback address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals shutdown and waits (bounded by [`SHUTDOWN_DRAIN`]) for the
    /// accept loop to exit cleanly.
    pub async fn shutdown(mut self) {
        self.stop_tx.send_replace(true);
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(SHUTDOWN_DRAIN, &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _joined = task.await;
            }
        }
    }
}

impl Drop for KubeletReadOnlyHandle {
    fn drop(&mut self) {
        self.stop_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Starts the minimal loopback HTTP read-only listener on `listener`.
///
/// # Errors
/// Returns an error if `listener.local_addr()` fails or is not loopback.
pub fn serve_on(
    listener: TcpListener,
    sources: ReadOnlySources,
) -> Result<KubeletReadOnlyHandle, ServerError> {
    let addr = listener
        .local_addr()
        .map_err(|e| err_server(format!("kubelet read-only local_addr: {e}")))?;
    if !addr.ip().is_loopback() {
        return Err(err_server(format!(
            "refusing to serve unauthenticated kubelet read-only port on non-loopback address {addr}"
        )));
    }
    let state = Arc::new(ReadOnlyState {
        node_name: sources.node_name,
        cadvisor: sources.cadvisor,
        stats: sources.stats,
        summary: sources.summary,
        volume_metrics: sources.volume_metrics,
        scrape_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES)),
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(accept_loop(listener, state, stop_rx));
    Ok(KubeletReadOnlyHandle {
        addr,
        stop_tx,
        task: Some(task),
    })
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ReadOnlyState>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONNS));
    let mut conns = tokio::task::JoinSet::new();
    loop {
        while conns.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    if *stop_rx.borrow() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_stop = stop_rx.clone();
                let st = Arc::clone(&state);
                conns.spawn(serve_conn(stream, st, conn_stop, permit));
            }
        }
    }
    drop(listener);
    let drain = async { while conns.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_DRAIN, drain).await.is_err() {
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }
}

async fn serve_conn(
    stream: tokio::net::TcpStream,
    state: Arc<ReadOnlyState>,
    mut stop_rx: watch::Receiver<bool>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    drop(stream.set_nodelay(true));
    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        async move { Ok::<Response<Full<Bytes>>, Infallible>(handle_request(&req, st).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .keep_alive(true)
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_buf_size(MAX_BUF_SIZE);
    let conn = builder.serve_connection(io, service);
    tokio::pin!(conn);
    tokio::select! {
        _ = &mut conn => {}
        _ = stop_rx.changed() => {
            conn.as_mut().graceful_shutdown();
            let _drained = tokio::time::timeout(Duration::from_millis(500), conn).await;
        }
    }
}

#[derive(Clone, Copy)]
enum ReadOnlyRoute {
    Healthz,
    Metrics,
    MetricsCadvisor,
    MetricsResource,
    StatsSummary,
}

fn match_route(path: &str) -> Option<ReadOnlyRoute> {
    match path {
        "/healthz" => Some(ReadOnlyRoute::Healthz),
        "/metrics" => Some(ReadOnlyRoute::Metrics),
        "/metrics/cadvisor" => Some(ReadOnlyRoute::MetricsCadvisor),
        "/metrics/resource" => Some(ReadOnlyRoute::MetricsResource),
        "/stats/summary" => Some(ReadOnlyRoute::StatsSummary),
        _ => None,
    }
}

async fn handle_request(
    req: &Request<Incoming>,
    state: Arc<ReadOnlyState>,
) -> Response<Full<Bytes>> {
    let Some(route) = match_route(req.uri().path()) else {
        return text_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"404 page not found\n"),
            None,
        );
    };
    let is_head = match *req.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => {
            let mut resp = text_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "text/plain; charset=utf-8",
                Bytes::from_static(b"method not allowed\n"),
                None,
            );
            resp.headers_mut()
                .insert(header::ALLOW, header::HeaderValue::from_static("GET, HEAD"));
            return resp;
        }
    };

    match route {
        ReadOnlyRoute::Healthz => {
            if is_head {
                text_response(
                    StatusCode::OK,
                    "text/plain; charset=utf-8",
                    Bytes::new(),
                    Some(2),
                )
            } else {
                text_response(
                    StatusCode::OK,
                    "text/plain; charset=utf-8",
                    Bytes::from_static(b"ok"),
                    None,
                )
            }
        }
        ReadOnlyRoute::Metrics => {
            serve_blocking_scrape(state, is_head, PROMETHEUS_CONTENT_TYPE, |st| {
                let mut body = Vec::new();
                let mut encoder = rk_metrics::MetricsEncoder::new();
                let volume_snapshot = st.volume_metrics.as_ref().map(|source| source.snapshot());
                encoder
                    .encode_custom_to_io(&mut body, |w| {
                        rk_metrics::global().encode_kubelet(w)?;
                        if let Some(snapshot) = &volume_snapshot {
                            encode_volume_metrics(w, snapshot)?;
                        }
                        Ok(())
                    })
                    .map_err(|_io_err| SummaryError::TooLarge)?;
                Ok(body)
            })
            .await
        }
        ReadOnlyRoute::MetricsCadvisor => {
            serve_blocking_scrape(state, is_head, PROMETHEUS_CONTENT_TYPE, |st| {
                let text = st.cadvisor.cadvisor_text().map_err(|e| {
                    crate::log::warn("kubelet", "cadvisor_source_unavailable", e.to_string());
                    SummaryError::Unavailable
                })?;
                Ok(text.into_bytes())
            })
            .await
        }
        ReadOnlyRoute::MetricsResource => {
            serve_blocking_scrape(state, is_head, PROMETHEUS_CONTENT_TYPE, |st| {
                let snap = st.stats.snapshot();
                let mut out = String::new();
                stats::encode(&snap, &mut out);
                Ok(out.into_bytes())
            })
            .await
        }
        ReadOnlyRoute::StatsSummary => {
            let deadline = std::time::Instant::now() + SCRAPE_TIMEOUT;
            serve_blocking_scrape(
                state,
                is_head,
                "application/json; charset=utf-8",
                move |st| {
                    let opts = SummaryOptions::default();
                    let ctx = CollectCtx::new(opts, deadline);
                    let summary = if let Some(src) = &st.summary {
                        src.summary(&st.node_name, &ctx)?
                    } else {
                        let snap = st.stats.snapshot();
                        Summary::from_snapshot(&st.node_name, &snap, unix_now())
                    };
                    let mut out = String::new();
                    encode_summary(&summary, opts, &mut out)?;
                    Ok(out.into_bytes())
                },
            )
            .await
        }
    }
}

async fn serve_blocking_scrape(
    state: Arc<ReadOnlyState>,
    is_head: bool,
    content_type: &'static str,
    scrape: impl FnOnce(Arc<ReadOnlyState>) -> Result<Vec<u8>, SummaryError> + Send + 'static,
) -> Response<Full<Bytes>> {
    let Ok(Ok(_permit)) = tokio::time::timeout(
        SCRAPE_TIMEOUT,
        Arc::clone(&state.scrape_permits).acquire_owned(),
    )
    .await
    else {
        return text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"scrape overloaded\n"),
            None,
        );
    };
    let task = tokio::task::spawn_blocking(move || scrape(state));
    match tokio::time::timeout(SCRAPE_TIMEOUT, task).await {
        Ok(Ok(Ok(bytes))) => {
            if is_head {
                text_response(
                    StatusCode::OK,
                    content_type,
                    Bytes::new(),
                    Some(bytes.len()),
                )
            } else {
                text_response(StatusCode::OK, content_type, Bytes::from(bytes), None)
            }
        }
        Ok(Ok(Err(SummaryError::DeadlineExceeded))) | Err(_) => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"scrape timed out\n"),
            None,
        ),
        Ok(Ok(Err(SummaryError::Unavailable))) => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"metrics source unavailable\n"),
            None,
        ),
        Ok(Ok(Err(SummaryError::TooLarge))) => text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"summary response exceeds size limit\n"),
            None,
        ),
        Ok(Err(_)) => text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"scrape task failed\n"),
            None,
        ),
    }
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
    explicit_content_length: Option<usize>,
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(len) = explicit_content_length {
        builder = builder.header(header::CONTENT_LENGTH, len.to_string());
    }
    builder
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use http_body_util::BodyExt as _;
    use rk_kubelet_streaming::cadvisor::{
        CadvisorContainerStats, CadvisorSnapshot, StaticCadvisorSource, unix_now_seconds,
    };
    use rk_kubelet_streaming::stats::{ResourceSnapshot, StaticStatsSource};
    use tokio::net::TcpStream;

    use super::*;

    async fn send_request(
        addr: SocketAddr,
        method: Method,
        uri: &str,
    ) -> (StatusCode, String, Vec<u8>) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _res = conn.await;
        });
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, addr.to_string())
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        drop(sender);
        let _joined = driver.await;
        (status, ct, body)
    }

    fn sample_sources() -> ReadOnlySources {
        let now = unix_now_seconds();
        let cadvisor = Arc::new(StaticCadvisorSource::new(CadvisorSnapshot {
            node_cpu_usage_seconds: Some(1.25),
            node_memory_working_set_bytes: Some(64 << 20),
            node_fs: Vec::new(),
            node_network: Vec::new(),
            pod_network: Vec::new(),
            containers: vec![CadvisorContainerStats {
                id: "/rustkube/pod-1/ctr-1".to_owned(),
                name: "ctr-1".to_owned(),
                image: "busybox:1.36".to_owned(),
                namespace: "default".to_owned(),
                pod: "stats-busybox-0".to_owned(),
                container: "busybox-container".to_owned(),
                start_time_seconds: now - 5.0,
                last_seen_seconds: now,
                cpu_usage_seconds_total: 0.25,
                cpu_user_seconds_total: 0.2,
                cpu_system_seconds_total: 0.05,
                cpu_cfs_periods_total: Some(10),
                cpu_cfs_throttled_periods_total: Some(0),
                cpu_cfs_throttled_seconds_total: Some(0.0),
                spec_cpu_period: 100_000,
                spec_cpu_shares: 2,
                spec_cpu_quota: None,
                memory_usage_bytes: 1_048_576,
                memory_working_set_bytes: 1_000_000,
                memory_rss_bytes: 524_288,
                memory_cache_bytes: 262_144,
                memory_mapped_file_bytes: 32_768,
                memory_max_usage_bytes: 2_097_152,
                memory_swap_bytes: 0,
                memory_failcnt: 0,
                memory_events_high_total: 0,
                memory_events_max_total: 0,
                oom_events_total: 0,
                pgfault: 10,
                pgmajfault: 0,
                spec_memory_limit_bytes: 79_998_976,
                spec_memory_reservation_limit_bytes: 0,
                spec_memory_swap_limit_bytes: 0,
                processes: 1,
                threads: 1,
                threads_max: 0,
                file_descriptors: 4,
                sockets: 1,
                ulimit_max_open_files_soft: 1024,
                blkio: Vec::new(),
                fs_usage_bytes: 4096,
            }],
        }));
        let stats = Arc::new(StaticStatsSource::new(ResourceSnapshot {
            node_cpu_usage_seconds: Some(1.25),
            node_memory_working_set_bytes: Some(64 << 20),
            ..ResourceSnapshot::default()
        }));
        ReadOnlySources {
            node_name: "node-a".to_owned(),
            cadvisor,
            stats,
            summary: None,
            volume_metrics: None,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restricted_readonly_loopback_exposes_only_metrics_and_rejects_sensitive_routes() {
        assert!(reserve(0).await.unwrap().is_none());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let handle = serve_on(listener, sample_sources()).unwrap();
        let addr = handle.local_addr();
        assert!(addr.ip().is_loopback());

        // Allowed routes: /metrics, /metrics/cadvisor, /metrics/resource, /healthz, /stats/summary.
        let km = rk_metrics::global().kubelet();
        km.pod_resources_endpoint_requests_total
            .inc(rk_metrics::PodResourcesApiVersion::V1);
        km.pod_resources_endpoint_requests_list
            .inc(rk_metrics::PodResourcesApiVersion::V1);
        km.pod_resources_endpoint_requests_get_allocatable
            .inc(rk_metrics::PodResourcesApiVersion::V1);
        km.pod_resources_endpoint_requests_get
            .inc(rk_metrics::PodResourcesApiVersion::V1);
        let (code, ct, body) = send_request(addr, Method::GET, "/metrics").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(ct, PROMETHEUS_CONTENT_TYPE);
        let metrics_text = String::from_utf8(body).unwrap();
        for name in [
            "kubelet_pod_resources_endpoint_requests_total",
            "kubelet_pod_resources_endpoint_requests_list",
            "kubelet_pod_resources_endpoint_requests_get_allocatable",
            "kubelet_pod_resources_endpoint_requests_get",
        ] {
            assert!(
                metrics_text.contains(name),
                "GET /metrics on read-only port missing {name}"
            );
        }
        let (code, _, head_body) = send_request(addr, Method::HEAD, "/metrics").await;
        assert_eq!(code, StatusCode::OK);
        assert!(head_body.is_empty());

        let (code, ct, body) = send_request(addr, Method::GET, "/metrics/cadvisor").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(ct, PROMETHEUS_CONTENT_TYPE);
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("cadvisor_version_info"));
        assert!(text.contains("container_spec_cpu_period{"));
        assert!(text.contains("} 100000\n"));
        assert!(text.contains("container_spec_cpu_shares{"));
        assert!(text.contains("} 2\n"));
        assert!(text.contains("container_spec_memory_limit_bytes{"));
        assert!(text.contains("} 79998976\n"));

        let (code, _, head_body) = send_request(addr, Method::HEAD, "/metrics/cadvisor").await;
        assert_eq!(code, StatusCode::OK);
        assert!(head_body.is_empty());

        let (code, _, body) = send_request(addr, Method::GET, "/metrics/resource").await;
        assert_eq!(code, StatusCode::OK);
        assert!(String::from_utf8(body).unwrap().contains("scrape_error 0"));

        let (code, _, body) = send_request(addr, Method::GET, "/healthz").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body, b"ok");

        let (code, _, body) = send_request(addr, Method::GET, "/stats/summary").await;
        assert_eq!(code, StatusCode::OK);
        assert!(
            String::from_utf8(body)
                .unwrap()
                .contains("\"nodeName\":\"node-a\"")
        );

        // Non-GET/HEAD on matched route -> 405.
        let (code, _, _) = send_request(addr, Method::POST, "/metrics/cadvisor").await;
        assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);

        // Negative security boundary: sensitive kubelet endpoints MUST return 404.
        for path in [
            "/",
            "/configz",
            "/pods",
            "/runningpods",
            "/logs",
            "/containerLogs",
            "/containerLogs/default/pod/ctr",
            "/exec",
            "/exec/default/pod/ctr",
            "/attach",
            "/attach/default/pod/ctr",
            "/portForward",
            "/portForward/default/pod",
            "/metrics/probes",
        ] {
            let (code, _, _) = send_request(addr, Method::GET, path).await;
            assert_eq!(code, StatusCode::NOT_FOUND, "GET {path} must return 404");
            let (code, _, _) = send_request(addr, Method::HEAD, path).await;
            assert_eq!(code, StatusCode::NOT_FOUND, "HEAD {path} must return 404");
        }

        handle.shutdown().await;
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "loopback read-only port must close on shutdown"
        );
    }

    #[test]
    fn cli_read_only_port_defaults_disabled_and_parses_explicit_values() {
        use crate::cli::{Command, parse_args};

        let Command::RunSingleNode(cfg) = parse_args(["server"]).unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.read_only_port, 0);

        let Command::RunSingleNode(cfg) =
            parse_args(["server", "--read-only-port", "10255"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.read_only_port, crate::config::DEFAULT_READ_ONLY_PORT);

        let Command::RunSingleNode(cfg) = parse_args(["server", "--read-only-port=0"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(cfg.read_only_port, 0);

        assert!(parse_args(["server", "--read-only-port", "not-a-port"]).is_err());
    }
}
