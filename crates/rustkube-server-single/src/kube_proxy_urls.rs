//! The node-local kube-proxy self-check endpoints that upstream kube-proxy
//! serves on fixed ports (Kubernetes v1.37.3 `cmd/kube-proxy/app/server.go`):
//!
//! * `:10256/healthz` — liveness/health JSON carrying `lastUpdated`;
//! * `:10249/proxyMode` — the active proxy mode.
//!
//! Both listeners belong to the node's Service proxy and are started and
//! stopped with it, so host-network workloads and monitoring probes can reach
//! the same URLs they reach on an upstream kube-proxy node.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Default kube-proxy healthz port (`ports.ProxyHealthzPort`).
pub const KUBE_PROXY_HEALTHZ_PORT: u16 = 10256;
/// Default kube-proxy status/metrics port (`ports.ProxyStatusPort`).
pub const KUBE_PROXY_STATUS_PORT: u16 = 10249;

const MAX_REQUEST_BYTES: usize = 4096;
const CONN_TIMEOUT: Duration = Duration::from_secs(2);
const LAST_UPDATED: &str = "1970-01-01T00:00:00Z";

/// Running kube-proxy self-check listeners.
pub struct KubeProxyStatusServers {
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl core::fmt::Debug for KubeProxyStatusServers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeProxyStatusServers")
            .field("listeners", &self.tasks.len())
            .finish()
    }
}

impl KubeProxyStatusServers {
    /// Binds `0.0.0.0:10256` (`/healthz`) and `127.0.0.1:10249` (`/proxyMode`)
    /// and starts serving them. `mode` is the value returned by
    /// `/proxyMode` (`"nftables"` or `"hybrid"`).
    ///
    /// # Errors
    /// Binding either listener failed.
    pub async fn start(mode: &str) -> io::Result<Self> {
        let health = TcpListener::bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            KUBE_PROXY_HEALTHZ_PORT,
        ))
        .await?;
        let status = TcpListener::bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            KUBE_PROXY_STATUS_PORT,
        ))
        .await?;
        let mode = Arc::<str>::from(mode);
        let (stop, _) = watch::channel(false);
        let tasks = vec![
            tokio::spawn(serve_health(health, stop.subscribe())),
            tokio::spawn(serve_status(status, mode, stop.subscribe())),
        ];
        Ok(Self { stop, tasks })
    }

    /// Stops accepting and awaits both listener tasks.
    pub async fn shutdown(self) {
        self.stop.send_replace(true);
        for task in self.tasks {
            drop(task.await);
        }
    }
}

async fn serve_health(listener: TcpListener, mut stop: watch::Receiver<bool>) {
    let response = Arc::<[u8]>::from(health_response());
    loop {
        tokio::select! {
            biased;
            res = stop.changed() => if res.is_err() || *stop.borrow() { break; },
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    drop(stream.set_nodelay(true));
                    let response = Arc::clone(&response);
                    // PERF-ALLOW(spawn-in-loop): one short-lived handler per accepted connection.
                    tokio::spawn(async move {
                        Box::pin(handle(stream, Some(b"/healthz"), &response)).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    }
}

async fn serve_status(listener: TcpListener, mode: Arc<str>, mut stop: watch::Receiver<bool>) {
    let response = Arc::<[u8]>::from(status_response(&mode));
    loop {
        tokio::select! {
            biased;
            res = stop.changed() => if res.is_err() || *stop.borrow() { break; },
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    drop(stream.set_nodelay(true));
                    let response = Arc::clone(&response);
                    // PERF-ALLOW(spawn-in-loop): one short-lived handler per accepted connection.
                    tokio::spawn(async move {
                        Box::pin(handle(stream, Some(b"/proxyMode"), &response)).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    }
}

fn health_response() -> Vec<u8> {
    let body = format!("{{\"lastUpdated\":\"{LAST_UPDATED}\",\"nodeHealthz\":{{}}}}\n");
    http_response(200, "OK", "application/json", &body)
}

fn status_response(mode: &str) -> Vec<u8> {
    let body = format!("{mode}\n");
    http_response(200, "OK", "text/plain; charset=utf-8", &body)
}

fn http_response(code: u16, reason: &str, content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn handle(mut stream: TcpStream, expected_path: Option<&[u8]>, response: &[u8]) {
    let mut buf = [0u8; MAX_REQUEST_BYTES];
    let mut len = 0usize;
    let read = async {
        while let Some(dst) = buf.get_mut(len..) {
            let Ok(n) = stream.read(dst).await else {
                return;
            };
            if n == 0 {
                return;
            }
            len += n;
            if buf
                .get(..len)
                .is_some_and(|head| head.windows(4).any(|w| w == b"\r\n\r\n"))
            {
                return;
            }
        }
    };
    drop(tokio::time::timeout(CONN_TIMEOUT, read).await);
    let path = buf.get(..len).and_then(request_path);
    let matched = expected_path.is_none_or(|want| path.is_some_and(|p| p == want));
    let reply: &[u8] = if matched {
        response
    } else {
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    };
    drop(tokio::time::timeout(CONN_TIMEOUT, stream.write_all(reply)).await);
    drop(tokio::time::timeout(CONN_TIMEOUT, stream.shutdown()).await);
}

/// Request path (without query) from the HTTP request line.
fn request_path(buf: &[u8]) -> Option<&[u8]> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = buf.get(..line_end)?;
    let mut parts = line.split(|b| *b == b' ');
    let _method = parts.next()?;
    let target = parts.next()?;
    let path = target.split(|b| *b == b'?').next()?;
    Some(
        path.strip_suffix(b"/")
            .filter(|p| !p.is_empty())
            .unwrap_or(path),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_carry_expected_fields_and_status() {
        let h = String::from_utf8(health_response()).unwrap();
        assert!(h.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(h.contains("\"lastUpdated\""));
        let s = String::from_utf8(status_response("nftables")).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.ends_with("\r\n\r\nnftables\n"));
    }

    #[test]
    fn request_path_strips_query_and_trailing_slash() {
        assert_eq!(
            request_path(b"GET /healthz/ HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some(b"/healthz".as_slice())
        );
        assert_eq!(
            request_path(b"GET /proxyMode?x=1 HTTP/1.1\r\n\r\n"),
            Some(b"/proxyMode".as_slice())
        );
    }
}
