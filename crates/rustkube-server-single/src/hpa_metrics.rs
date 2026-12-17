//! Pooled HTTP/2 + HTTP/1.1 mTLS client for in-process HPA metrics polls
//! against this server's own HTTPS listener.

use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls_pki_types::ServerName;

enum HpaSender {
    H1(http1::SendRequest<Empty<Bytes>>),
    H2(http2::SendRequest<Empty<Bytes>>),
}

impl HpaSender {
    fn is_closed(&self) -> bool {
        match self {
            Self::H1(s) => s.is_closed(),
            Self::H2(s) => s.is_closed(),
        }
    }

    fn is_h2(&self) -> bool {
        matches!(self, Self::H2(_))
    }

    fn is_ready(&self) -> bool {
        match self {
            Self::H1(s) => s.is_ready(),
            Self::H2(s) => s.is_ready(),
        }
    }

    async fn ready(&mut self) -> Result<(), hyper::Error> {
        match self {
            Self::H1(s) => s.ready().await,
            Self::H2(s) => s.ready().await,
        }
    }

    async fn send_request(
        &mut self,
        req: http::Request<Empty<Bytes>>,
    ) -> Result<http::Response<hyper::body::Incoming>, hyper::Error> {
        match self {
            Self::H1(s) => s.send_request(req).await,
            Self::H2(s) => s.send_request(req).await,
        }
    }
}

/// Persistent HTTP/2 + HTTP/1.1 mTLS client for in-process HPA metrics polls
/// against this server's own HTTPS listener (avoids a full TCP+mTLS handshake
/// on every HPA sync tick).
pub(crate) struct HpaMetricsClient {
    connector: tokio_rustls::TlsConnector,
    connect_addr: SocketAddr,
    h2: Mutex<Option<http2::SendRequest<Empty<Bytes>>>>,
    h1: Mutex<Option<http1::SendRequest<Empty<Bytes>>>>,
    dial: tokio::sync::Semaphore,
}

impl HpaMetricsClient {
    pub(crate) fn new(connector: tokio_rustls::TlsConnector, connect_addr: SocketAddr) -> Self {
        Self {
            connector,
            connect_addr,
            h2: Mutex::new(None),
            h1: Mutex::new(None),
            dial: tokio::sync::Semaphore::new(1),
        }
    }

    fn take_h2(&self) -> Option<HpaSender> {
        let mut slot = self.h2.lock().unwrap_or_else(PoisonError::into_inner);
        let s = slot.as_ref()?;
        if !s.is_closed() {
            return Some(HpaSender::H2(s.clone()));
        }
        *slot = None;
        None
    }

    fn evict_h2(&self) {
        *self.h2.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn take_h1(&self) -> Option<HpaSender> {
        let mut slot = self.h1.lock().unwrap_or_else(PoisonError::into_inner);
        slot.take().filter(|s| !s.is_closed()).map(HpaSender::H1)
    }

    fn put_idle(&self, sender: HpaSender) {
        if sender.is_closed() {
            return;
        }
        match sender {
            HpaSender::H2(h2) => {
                *self.h2.lock().unwrap_or_else(PoisonError::into_inner) = Some(h2);
            }
            HpaSender::H1(h1) => {
                *self.h1.lock().unwrap_or_else(PoisonError::into_inner) = Some(h1);
            }
        }
    }

    async fn dial(&self) -> Result<HpaSender, String> {
        let tcp = tokio::net::TcpStream::connect(self.connect_addr)
            .await
            .map_err(|e| format!("connect metrics API: {e}"))?;
        drop(tcp.set_nodelay(true));
        let sni = ServerName::try_from("localhost").map_err(|e| format!("metrics API SNI: {e}"))?;
        let tls = self
            .connector
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("TLS handshake metrics API: {e}"))?;
        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        if negotiated_h2 {
            let (sender, conn) = Box::pin(
                http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .max_send_buf_size(64 * 1024)
                    .initial_stream_window_size(1024 * 1024)
                    .initial_connection_window_size(2 * 1024 * 1024)
                    .keep_alive_interval(Some(Duration::from_secs(30)))
                    .keep_alive_timeout(Duration::from_secs(20))
                    .handshake::<_, Empty<Bytes>>(TokioIo::new(tls)),
            )
            .await
            .map_err(|e| format!("HTTP/2 handshake metrics API: {e}"))?;
            tokio::spawn(async move {
                let _res = conn.await;
            });
            Ok(HpaSender::H2(sender))
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| format!("HTTP handshake metrics API: {e}"))?;
            tokio::spawn(async move {
                let _res = conn.await;
            });
            Ok(HpaSender::H1(sender))
        }
    }

    async fn acquire(&self) -> Result<(HpaSender, bool), String> {
        if let Some(mut s) = self.take_h2() {
            if s.ready().await.is_ok() {
                return Ok((s, true));
            }
            self.evict_h2();
        }
        if let Some(mut s) = self.take_h1() {
            if s.ready().await.is_ok() {
                return Ok((s, true));
            }
        }
        let permit = self
            .dial
            .acquire()
            .await
            .map_err(|_closed| "metrics client closed".to_owned())?;
        if let Some(mut s) = self.take_h2() {
            if s.ready().await.is_ok() {
                drop(permit);
                return Ok((s, true));
            }
            self.evict_h2();
        }
        let dialed = self.dial().await;
        drop(permit);
        let mut sender = dialed?;
        sender
            .ready()
            .await
            .map_err(|e| format!("metrics API connection closed: {e}"))?;
        if let HpaSender::H2(ref h2) = sender {
            self.put_idle(HpaSender::H2(h2.clone()));
        }
        Ok((sender, false))
    }

    fn build_get_request(
        &self,
        uri: &str,
        is_h2: bool,
    ) -> Result<http::Request<Empty<Bytes>>, String> {
        let mut builder = http::Request::builder()
            .method(http::Method::GET)
            .header(http::header::ACCEPT, "application/json");
        if is_h2 {
            builder = builder.version(http::Version::HTTP_2).uri(format!(
                "https://localhost:{}{uri}",
                self.connect_addr.port()
            ));
        } else {
            builder = builder
                .version(http::Version::HTTP_11)
                .uri(uri)
                .header(http::header::HOST, "localhost");
        }
        builder
            .body(Empty::<Bytes>::new())
            .map_err(|e| format!("build metrics request: {e}"))
    }

    pub(crate) async fn get_json(&self, uri: &str) -> Result<Bytes, String> {
        let (mut sender, reused) = self.acquire().await?;
        let req = self.build_get_request(uri, sender.is_h2())?;
        let resp = match sender.send_request(req).await {
            Ok(resp) => resp,
            Err(_) if reused => {
                if sender.is_h2() {
                    self.evict_h2();
                }
                let mut fresh = self.dial().await?;
                fresh
                    .ready()
                    .await
                    .map_err(|e| format!("metrics API redial closed: {e}"))?;
                if let HpaSender::H2(ref h2) = fresh {
                    self.put_idle(HpaSender::H2(h2.clone()));
                }
                let retry_req = self.build_get_request(uri, fresh.is_h2())?;
                sender = fresh;
                sender
                    .send_request(retry_req)
                    .await
                    .map_err(|e| format!("send metrics request: {e}"))?
            }
            Err(e) => return Err(format!("send metrics request: {e}")),
        };
        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), rk_apiserver::server::MAX_BODY_BYTES)
            .collect()
            .await
            .map_err(|e| format!("read metrics response: {e}"))?
            .to_bytes();
        if status.is_success() || sender.is_h2() || sender.is_ready() {
            self.put_idle(sender);
        }
        if !status.is_success() {
            let detail = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| {
                    v.get("message")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned());
            return Err(format!("HTTP {}: {detail}", status.as_u16()));
        }
        Ok(bytes)
    }
}
