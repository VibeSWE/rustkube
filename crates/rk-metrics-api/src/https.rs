//! Scrapes a remote kubelet's `GET /metrics/resource` over HTTPS (verified
//! server certificate; the caller's `rustls::ClientConfig` carries the
//! client certificate for mTLS), like metrics-server.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;

use crate::error::{ErrorKind, Result, err_cold};
use crate::prom::{ParseLimits, ResourceSample, parse_resource_metrics};
use crate::source::{BoxFuture, MetricsSource};

/// Default kubelet resource metrics path.
pub const RESOURCE_METRICS_PATH: &str = "/metrics/resource";

/// A remote kubelet's resource metrics over HTTPS / mTLS.
pub struct KubeletHttpsSource {
    node: String,
    addr: SocketAddr,
    server_name: ServerName<'static>,
    connector: tokio_rustls::TlsConnector,
    bearer: Option<String>,
    path: String,
    limits: ParseLimits,
    timeout: Duration,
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
        }
    }

    /// Sends `Authorization: Bearer <token>`.
    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer = Some(token.into());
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

    async fn fetch(&self) -> Result<Bytes> {
        let scrape = |msg: String| err_cold(ErrorKind::Scrape, msg);
        let tcp = tokio::net::TcpStream::connect(self.addr)
            .await
            .map_err(|e| scrape(format!("dial {}: {e}", self.addr)))?;
        let tls = self
            .connector
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|e| scrape(format!("tls handshake with {}: {e}", self.addr)))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| scrape(format!("http handshake with {}: {e}", self.addr)))?;
        let driver = tokio::spawn(conn);
        let mut req = http::Request::get(self.path.as_str())
            .header(http::header::HOST, self.server_name.to_str().as_ref())
            .header(http::header::ACCEPT, "text/plain;version=0.0.4")
            .body(Empty::<Bytes>::new())
            .map_err(|e| scrape(format!("request: {e}")))?;
        if let Some(t) = &self.bearer {
            let v = http::HeaderValue::from_str(&format!("Bearer {t}"))
                .map_err(|_e| scrape("invalid bearer token".to_owned()))?;
            req.headers_mut().insert(http::header::AUTHORIZATION, v);
        }
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| scrape(format!("GET {}: {e}", self.path)))?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), self.limits.max_bytes)
            .collect()
            .await
            .map_err(|e| scrape(format!("reading {}: {e}", self.path)))?
            .to_bytes();
        driver.abort();
        if !status.is_success() {
            return Err(scrape(format!(
                "GET {} on node {}: HTTP {}",
                self.path,
                self.node,
                status.as_u16()
            )));
        }
        Ok(body)
    }
}

impl MetricsSource for KubeletHttpsSource {
    fn node_name(&self) -> &str {
        &self.node
    }

    fn scrape(&self) -> BoxFuture<'_, Result<ResourceSample>> {
        Box::pin(async move {
            let body = tokio::time::timeout(self.timeout, self.fetch())
                .await
                .map_err(|_elapsed| {
                    err_cold(
                        ErrorKind::Scrape,
                        format!("scraping node {} timed out", self.node),
                    )
                })??;
            parse_resource_metrics(&body, &self.limits)
        })
    }
}
