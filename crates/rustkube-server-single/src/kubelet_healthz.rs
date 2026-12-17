//! Minimal loopback-only (`127.0.0.1`) kubelet HTTP `/healthz` listener.
//!
//! Upstream Kubernetes exposes an unauthenticated loopback `/healthz` listener
//! on `127.0.0.1:10248` (`KubeletConfiguration.healthzPort` /
//! `healthzBindAddress`). Local host probes and device plugins (such as
//! upstream `test/e2e_node/testdeviceplugin`) issue
//! `HEAD http://127.0.0.1:<healthzPort>/healthz` (sometimes carrying an
//! `Authorization` header) and require `200 OK` before opening their plugin
//! socket.
//!
//! Security boundary: this listener is strictly separate from
//! `rk_kubelet_streaming::KubeletServer`. It binds ONLY `127.0.0.1`, speaks
//! HTTP/1.1 only, and answers ONLY `GET /healthz` and `HEAD /healthz` with
//! `200 OK`. Every other path (`/configz`, `/pods`, `/metrics`, `/exec`, …)
//! returns `404 Not Found`; non-GET/HEAD methods on `/healthz` return
//! `405 Method Not Allowed`.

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
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::error::{ServerError, err_server};

/// Maximum concurrent connections accepted by the loopback healthz listener.
const MAX_CONNS: usize = 64;
/// Maximum HTTP/1.1 header buffer per connection (8 KiB).
const MAX_BUF_SIZE: usize = 8 * 1024;
/// Header read deadline so an idle local client cannot hold a permit forever.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded drain budget on graceful shutdown.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(2);

/// Reserves `127.0.0.1:<port>` when `port != 0`, or returns `Ok(None)` when
/// `port == 0` (disabled).
///
/// # Errors
/// Bind failure (for example `EADDRINUSE` on a pinned `--healthz-port`).
pub(crate) async fn reserve(port: u16) -> Result<Option<TcpListener>, ServerError> {
    if port == 0 {
        return Ok(None);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listener = TcpListener::bind(addr).await.map_err(|e| {
        err_server(format!(
            "bind kubelet healthz listener {addr} (--healthz-port): {e}"
        ))
    })?;
    Ok(Some(listener))
}

/// The bound port of a reserved loopback healthz listener (`0` when disabled).
#[must_use]
pub(crate) fn reserved_port(listener: Option<&TcpListener>) -> u16 {
    listener
        .and_then(|l| l.local_addr().ok())
        .map_or(0, |a| a.port())
}

/// Handle to the running loopback `/healthz` HTTP server.
#[derive(Debug)]
pub(crate) struct KubeletHealthzHandle {
    addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl KubeletHealthzHandle {
    /// Actual bound loopback address (`127.0.0.1:<port>`).
    #[must_use]
    pub(crate) const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals shutdown and waits (bounded by [`SHUTDOWN_DRAIN`]) for the
    /// accept loop to exit cleanly.
    pub(crate) async fn shutdown(mut self) {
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

impl Drop for KubeletHealthzHandle {
    fn drop(&mut self) {
        self.stop_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Starts the minimal loopback HTTP `/healthz` listener on `listener`.
///
/// # Errors
/// Returns an error if `listener.local_addr()` fails or is not loopback.
pub(crate) fn serve_on(listener: TcpListener) -> Result<KubeletHealthzHandle, ServerError> {
    let addr = listener
        .local_addr()
        .map_err(|e| err_server(format!("kubelet healthz local_addr: {e}")))?;
    if !addr.ip().is_loopback() {
        return Err(err_server(format!(
            "refusing to serve unauthenticated kubelet /healthz on non-loopback address {addr}"
        )));
    }
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(accept_loop(listener, stop_rx));
    Ok(KubeletHealthzHandle {
        addr,
        stop_tx,
        task: Some(task),
    })
}

async fn accept_loop(listener: TcpListener, mut stop_rx: watch::Receiver<bool>) {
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
                conns.spawn(serve_conn(stream, conn_stop, permit));
            }
        }
    }
    // Listener is dropped before waiting so the port is released immediately
    // and no new connections can arrive.
    drop(listener);
    let drain = async { while conns.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_DRAIN, drain).await.is_err() {
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }
}

async fn serve_conn(
    stream: tokio::net::TcpStream,
    mut stop_rx: watch::Receiver<bool>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    drop(stream.set_nodelay(true));
    let io = TokioIo::new(stream);
    let service = service_fn(|req: Request<Incoming>| async move {
        Ok::<Response<Full<Bytes>>, Infallible>(handle_healthz(&req))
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

fn handle_healthz(req: &Request<Incoming>) -> Response<Full<Bytes>> {
    if req.uri().path() != "/healthz" {
        return plain_response(
            StatusCode::NOT_FOUND,
            Bytes::from_static(b"404 page not found\n"),
            None,
        );
    }
    match *req.method() {
        Method::GET => plain_response(StatusCode::OK, Bytes::from_static(b"ok"), None),
        Method::HEAD => plain_response(StatusCode::OK, Bytes::new(), Some("2")),
        _ => {
            let mut resp = plain_response(
                StatusCode::METHOD_NOT_ALLOWED,
                Bytes::from_static(b"method not allowed\n"),
                None,
            );
            resp.headers_mut()
                .insert(header::ALLOW, header::HeaderValue::from_static("GET, HEAD"));
            resp
        }
    }
}

fn plain_response(
    status: StatusCode,
    body: Bytes,
    explicit_content_length: Option<&'static str>,
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    if let Some(len) = explicit_content_length {
        builder = builder.header(header::CONTENT_LENGTH, len);
    }
    builder
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use http_body_util::BodyExt as _;
    use tokio::net::TcpStream;

    use super::*;

    async fn send_request(
        addr: SocketAddr,
        method: Method,
        uri: &str,
        auth: Option<&str>,
    ) -> (StatusCode, Vec<u8>) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _res = conn.await;
        });
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, addr.to_string());
        if let Some(a) = auth {
            req = req.header(header::AUTHORIZATION, a);
        }
        let resp = sender
            .send_request(req.body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        drop(sender);
        let _joined = driver.await;
        (status, body)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn answers_only_get_and_head_healthz_and_rejects_other_routes_with_404() {
        assert!(reserve(0).await.unwrap().is_none());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let handle = serve_on(listener).unwrap();
        let addr = handle.local_addr();
        assert!(addr.ip().is_loopback());

        // GET /healthz -> 200 "ok" (with or without query / Authorization header).
        let (code, body) = send_request(addr, Method::GET, "/healthz", None).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body, b"ok");

        let (code, body) = send_request(
            addr,
            Method::GET,
            "/healthz?verbose",
            Some("Bearer test-token"),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body, b"ok");

        // HEAD /healthz with Authorization header (exact upstream testdeviceplugin probe).
        let (code, body) = send_request(
            addr,
            Method::HEAD,
            "/healthz",
            Some("Bearer test-device-plugin-token"),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.is_empty(), "HEAD response must have empty body");

        // Non-GET/HEAD on /healthz -> 405.
        let (code, _) = send_request(addr, Method::POST, "/healthz", None).await;
        assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);

        // Negative security checks: kubelet endpoints MUST NOT be exposed here.
        for path in [
            "/",
            "/configz",
            "/pods",
            "/metrics",
            "/metrics/resource",
            "/stats/summary",
            "/exec",
            "/exec/default/pod/ctr",
            "/attach",
            "/portForward",
            "/containerLogs",
            "/healthz/extra",
        ] {
            let (code, _) = send_request(addr, Method::GET, path, None).await;
            assert_eq!(code, StatusCode::NOT_FOUND, "GET {path} must return 404");
            let (code, _) = send_request(addr, Method::HEAD, path, None).await;
            assert_eq!(code, StatusCode::NOT_FOUND, "HEAD {path} must return 404");
        }

        handle.shutdown().await;
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "loopback healthz port must close on shutdown"
        );
    }
}
