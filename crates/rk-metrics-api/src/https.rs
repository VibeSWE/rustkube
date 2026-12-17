//! Scrapes a remote kubelet's `GET /metrics/resource` over HTTPS (verified
//! server certificate; the caller's `rustls::ClientConfig` carries the
//! client certificate for mTLS), like metrics-server.
//!
//! Each [`KubeletHttpsSource`] maintains a single reusable HTTP/1.1 keep-alive
//! connection over its verified TLS session so consecutive scrapes avoid
//! repeating the TCP + mTLS handshake. Stale/closed keep-alive connections are
//! transparently redialed once on the idempotent `GET`. Requests advertise
//! `Accept-Encoding: zstd, gzip` and responses are decompressed with a strict
//! [`ParseLimits::max_bytes`] cap to prevent zip-bomb memory exhaustion.

use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, HOST};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::error::{ErrorKind, Result, err_cold};
use crate::prom::{ParseLimits, ResourceSample, parse_resource_metrics};
use crate::source::{BoxFuture, MetricsSource};

/// Default kubelet resource metrics path.
pub const RESOURCE_METRICS_PATH: &str = "/metrics/resource";

/// Cap zstd decoder window allocations at 32 MiB (`2^25`) against hostile frames.
const MAX_ZSTD_WINDOW_LOG: u32 = 25;

/// Fixed chunk size used for bounded streaming decompression.
const DECOMPRESS_CHUNK_BYTES: usize = 8192;

/// A live HTTP/1.1 keep-alive client connection and its background I/O driver.
struct PooledConn {
    sender: SendRequest<Empty<Bytes>>,
    driver: JoinHandle<()>,
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Content-coding advertised in a kubelet response's `Content-Encoding` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseEncoding {
    Identity,
    Gzip,
    Zstd,
}

/// Bearer token wrapper that overwrites its heap buffer with zeroes on drop.
struct ZeroizingToken(String);

impl ZeroizingToken {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for ZeroizingToken {
    fn drop(&mut self) {
        let mut bytes = core::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(&bytes);
    }
}

/// A remote kubelet's resource metrics over HTTPS / mTLS.
pub struct KubeletHttpsSource {
    node: String,
    addr: SocketAddr,
    server_name: ServerName<'static>,
    connector: tokio_rustls::TlsConnector,
    bearer: Option<ZeroizingToken>,
    path: String,
    limits: ParseLimits,
    timeout: Duration,
    conn: Mutex<Option<PooledConn>>,
}

impl core::fmt::Debug for KubeletHttpsSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletHttpsSource")
            .field("node", &self.node)
            .field("addr", &self.addr)
            .field("path", &self.path)
            .field("bearer", &self.bearer.is_some())
            .finish_non_exhaustive()
    }
}

impl KubeletHttpsSource {
    /// Scrapes `node`'s kubelet at `addr`, verifying its serving certificate
    /// for `server_name` with `tls` (add a client certificate to `tls` for
    /// mTLS). Bounded by [`ParseLimits::max_bytes`] and a 10 s deadline.
    #[must_use]
    pub fn new(
        node: impl Into<String>,
        addr: SocketAddr,
        server_name: ServerName<'static>,
        tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            node: node.into(),
            addr,
            server_name,
            connector: tokio_rustls::TlsConnector::from(tls),
            bearer: None,
            path: RESOURCE_METRICS_PATH.to_owned(),
            limits: ParseLimits::default(),
            timeout: Duration::from_secs(10),
            conn: Mutex::new(None),
        }
    }

    /// Sends `Authorization: Bearer <token>`.
    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer = Some(ZeroizingToken(token.into()));
        self
    }

    /// Overrides the request path (default [`RESOURCE_METRICS_PATH`]).
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// Overrides the parse / size limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: ParseLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Overrides the whole-scrape deadline.
    #[must_use]
    pub const fn with_timeout(mut self, d: Duration) -> Self {
        self.timeout = d;
        self
    }

    fn build_request(&self) -> Result<http::Request<Empty<Bytes>>> {
        let scrape = |msg: String| err_cold(ErrorKind::Scrape, msg);
        let mut req = http::Request::get(self.path.as_str())
            .header(HOST, self.server_name.to_str().as_ref())
            .header(ACCEPT, "text/plain;version=0.0.4")
            .header(ACCEPT_ENCODING, "zstd, gzip")
            .body(Empty::<Bytes>::new())
            .map_err(|e| scrape(format!("request: {e}")))?;
        if let Some(t) = &self.bearer {
            let v = http::HeaderValue::from_str(&format!("Bearer {}", t.as_str()))
                .map_err(|_e| scrape("invalid bearer token".to_owned()))?;
            req.headers_mut().insert(AUTHORIZATION, v);
        }
        Ok(req)
    }

    async fn dial(&self) -> Result<PooledConn> {
        let scrape = |msg: String| err_cold(ErrorKind::Scrape, msg);
        let tcp = tokio::net::TcpStream::connect(self.addr)
            .await
            .map_err(|e| scrape(format!("dial {}: {e}", self.addr)))?;
        drop(tcp.set_nodelay(true));
        let tls = self
            .connector
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|e| scrape(format!("tls handshake with {}: {e}", self.addr)))?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| scrape(format!("http handshake with {}: {e}", self.addr)))?;
        let driver = tokio::spawn(async move {
            drop(conn.await);
        });
        Ok(PooledConn { sender, driver })
    }

    async fn dial_and_send(&self) -> Result<(PooledConn, http::Response<hyper::body::Incoming>)> {
        let scrape = |msg: String| err_cold(ErrorKind::Scrape, msg);
        let mut conn = Box::pin(self.dial()).await?;
        conn.sender
            .ready()
            .await
            .map_err(|e| scrape(format!("GET {}: {e}", self.path)))?;
        let req = self.build_request()?;
        let resp = conn
            .sender
            .send_request(req)
            .await
            .map_err(|e| scrape(format!("GET {}: {e}", self.path)))?;
        Ok((conn, resp))
    }

    async fn fetch_raw(&self) -> Result<(Bytes, ResponseEncoding)> {
        let scrape = |msg: String| err_cold(ErrorKind::Scrape, msg);
        let (status, encoding, body) = {
            let mut guard = self.conn.lock().await;
            // Take the pooled connection while in flight so a timeout or read
            // failure drops it cleanly (aborting its driver) rather than leaving
            // a desynchronized HTTP/1.1 stream in the pool.
            let existing = guard.take();

            let (conn, resp) = match existing {
                Some(mut reused) if !reused.sender.is_closed() => {
                    let reused_resp = if reused.sender.ready().await.is_ok() {
                        let req = self.build_request()?;
                        reused.sender.send_request(req).await.ok()
                    } else {
                        None
                    };
                    if let Some(resp) = reused_resp {
                        (reused, resp)
                    } else {
                        // Stale/closed keep-alive connection: abort old driver and redial once.
                        drop(reused);
                        Box::pin(self.dial_and_send()).await?
                    }
                }
                old => {
                    drop(old);
                    Box::pin(self.dial_and_send()).await?
                }
            };

            let status = resp.status();
            let encoding = parse_content_encoding(resp.headers())?;
            let body = Limited::new(resp.into_body(), self.limits.max_bytes)
                .collect()
                .await
                .map_err(|e| scrape(format!("reading {}: {e}", self.path)))?
                .to_bytes();

            if !conn.sender.is_closed() {
                *guard = Some(conn);
            }
            (status, encoding, body)
        };

        if !status.is_success() {
            return Err(scrape(format!(
                "GET {} on node {}: HTTP {}",
                self.path,
                self.node,
                status.as_u16()
            )));
        }

        Ok((body, encoding))
    }
}

fn parse_content_encoding(headers: &http::HeaderMap) -> Result<ResponseEncoding> {
    let mut found: Option<ResponseEncoding> = None;
    for val in headers.get_all(CONTENT_ENCODING) {
        let raw = val.to_str().map_err(|_e| {
            err_cold(
                ErrorKind::Scrape,
                "invalid non-ASCII Content-Encoding header",
            )
        })?;
        for part in raw.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            if found.is_some() {
                return Err(err_cold(
                    ErrorKind::Scrape,
                    "unsupported stacked Content-Encoding header",
                ));
            }
            found = Some(if token.eq_ignore_ascii_case("identity") {
                ResponseEncoding::Identity
            } else if token.eq_ignore_ascii_case("zstd") {
                ResponseEncoding::Zstd
            } else if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
                ResponseEncoding::Gzip
            } else {
                return Err(err_cold(
                    ErrorKind::Scrape,
                    format!("unsupported Content-Encoding {token:?}"),
                ));
            });
        }
    }
    Ok(found.unwrap_or(ResponseEncoding::Identity))
}

/// Upper bound on initial decompression buffer pre-allocation (256 KiB) so
/// small compressed responses avoid repeated Vec growth without over-allocating
/// for hostile payloads before streaming bounds kick in.
const MAX_INITIAL_DECOMPRESS_CAP: usize = 256 * 1024;

fn decompress_body(body: Bytes, encoding: ResponseEncoding, max_bytes: usize) -> Result<Bytes> {
    let initial_cap = body
        .len()
        .saturating_mul(4)
        .max(DECOMPRESS_CHUNK_BYTES)
        .min(max_bytes)
        .min(MAX_INITIAL_DECOMPRESS_CAP);
    match encoding {
        ResponseEncoding::Identity => Ok(body),
        ResponseEncoding::Zstd => {
            if body.is_empty() {
                return Err(err_cold(
                    ErrorKind::Scrape,
                    "decompressing zstd response: empty payload",
                ));
            }
            let mut dec = zstd::stream::read::Decoder::with_buffer(io::Cursor::new(body.as_ref()))
                .map_err(|e| {
                    err_cold(ErrorKind::Scrape, format!("initializing zstd decoder: {e}"))
                })?;
            dec.window_log_max(MAX_ZSTD_WINDOW_LOG).map_err(|e| {
                err_cold(
                    ErrorKind::Scrape,
                    format!("configuring zstd window limit: {e}"),
                )
            })?;
            read_bounded(dec, max_bytes, initial_cap, "zstd")
        }
        ResponseEncoding::Gzip => {
            if body.is_empty() {
                return Err(err_cold(
                    ErrorKind::Scrape,
                    "decompressing gzip response: empty payload",
                ));
            }
            let dec = flate2::read::MultiGzDecoder::new(io::Cursor::new(body.as_ref()));
            read_bounded(dec, max_bytes, initial_cap, "gzip")
        }
    }
}

fn read_bounded<R: io::Read>(
    reader: R,
    max_bytes: usize,
    initial_cap: usize,
    encoding: &str,
) -> Result<Bytes> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut limited = reader.take(limit);
    let mut out = Vec::with_capacity(initial_cap);
    let mut chunk = [0u8; DECOMPRESS_CHUNK_BYTES];
    loop {
        let n = limited.read(&mut chunk).map_err(|e| {
            err_cold(
                ErrorKind::Scrape,
                format!("decompressing {encoding} response: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(err_cold(
                ErrorKind::Scrape,
                format!("decompressed {encoding} response exceeds limit of {max_bytes} bytes"),
            ));
        }
        out.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    Ok(Bytes::from(out))
}

impl KubeletHttpsSource {
    fn scrape_inner(
        &self,
        permit: Option<crate::source::ScrapePermit>,
    ) -> BoxFuture<'_, Result<ResourceSample>> {
        Box::pin(async move {
            let limits = self.limits;
            tokio::time::timeout(self.timeout, async move {
                let (raw_body, encoding) = self.fetch_raw().await?;
                // Move the concurrency permit into the blocking decode task so
                // a scrape timeout cannot free the slot while decompression and
                // Prometheus parsing are still running on the blocking pool.
                tokio::task::spawn_blocking(move || {
                    let res = decompress_body(raw_body, encoding, limits.max_bytes)
                        .and_then(|body| parse_resource_metrics(&body, &limits));
                    drop(permit);
                    res
                })
                .await
                .map_err(|e| {
                    err_cold(
                        ErrorKind::Scrape,
                        format!("metrics decode task failed for node {}: {e}", self.node),
                    )
                })?
            })
            .await
            .map_err(|_elapsed| {
                err_cold(
                    ErrorKind::Scrape,
                    format!("scraping node {} timed out", self.node),
                )
            })?
        })
    }
}

impl MetricsSource for KubeletHttpsSource {
    fn node_name(&self) -> &str {
        &self.node
    }

    fn scrape(&self) -> BoxFuture<'_, Result<ResourceSample>> {
        self.scrape_inner(None)
    }

    fn scrape_with_permit(
        &self,
        permit: crate::source::ScrapePermit,
    ) -> BoxFuture<'_, Result<ResourceSample>> {
        self.scrape_inner(Some(permit))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn decompress_roundtrip_and_zip_bomb_cap() {
        let payload = b"node_cpu_usage_seconds_total 42.5\n".repeat(128);
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let zstd_wire = Bytes::from(zstd::bulk::compress(&payload, 3).unwrap());
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&payload).unwrap();
        let gzip_wire = Bytes::from(gz.finish().unwrap());

        assert_eq!(
            decompress_body(zstd_wire.clone(), ResponseEncoding::Zstd, payload.len()).unwrap(),
            payload.as_slice()
        );
        assert_eq!(
            decompress_body(gzip_wire.clone(), ResponseEncoding::Gzip, payload.len()).unwrap(),
            payload.as_slice()
        );

        // One byte smaller than decoded length => rejected cleanly (zip-bomb cap).
        let cap = payload.len() - 1;
        let err_z = decompress_body(zstd_wire, ResponseEncoding::Zstd, cap).unwrap_err();
        assert_eq!(err_z.kind(), ErrorKind::Scrape);
        assert!(err_z.message().contains("exceeds limit"));

        let err_g = decompress_body(gzip_wire, ResponseEncoding::Gzip, cap).unwrap_err();
        assert_eq!(err_g.kind(), ErrorKind::Scrape);
        assert!(err_g.message().contains("exceeds limit"));

        // Corrupt / empty streams fail closed.
        assert!(decompress_body(Bytes::new(), ResponseEncoding::Zstd, 1024).is_err());
        assert!(decompress_body(Bytes::new(), ResponseEncoding::Gzip, 1024).is_err());
        assert!(
            decompress_body(
                Bytes::from_static(b"not-zstd"),
                ResponseEncoding::Zstd,
                1024
            )
            .is_err()
        );
        assert!(
            decompress_body(
                Bytes::from_static(b"not-gzip"),
                ResponseEncoding::Gzip,
                1024
            )
            .is_err()
        );
    }
}
