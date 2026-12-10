//! Scriptable HTTP/1.1 API-server stand-in for white-box regression tests
//! (R28): every request is answered by a routing closure — a canned JSON
//! reply or a STALL (the connection is held open without a response), so a
//! test can freeze the code under test at an exact network await.
//! [`spawn_proxy`] (R29) fronts a REAL cluster instead: it logs every request
//! and forwards it unless its routing closure answers it (fault injection).
#![allow(clippy::panic)]

use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// What the stub answers to one request.
pub(crate) enum StubReply {
    /// `<status>` with a JSON body.
    Json(u16, String),
    /// Never answers (the connection stays open).
    Stall,
}

/// One received request.
#[derive(Clone, Debug)]
pub(crate) struct StubRequest {
    pub(crate) method: String,
    /// Path and query.
    pub(crate) target: String,
    pub(crate) body: String,
}

impl StubRequest {
    /// The path without the query.
    pub(crate) fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }
}

type Route = dyn Fn(&StubRequest) -> StubReply + Send + Sync;

/// A running stub: its base URL and the log of received requests.
pub(crate) struct StubServer {
    pub(crate) url: String,
    log: Arc<Mutex<Vec<StubRequest>>>,
}

impl StubServer {
    /// Requests received so far.
    pub(crate) fn requests(&self) -> Vec<StubRequest> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Starts a stub on a loopback port; `route` answers every request.
pub(crate) async fn spawn_stub<F>(route: F) -> StubServer
where
    F: Fn(&StubRequest) -> StubReply + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub server");
    let addr = listener.local_addr().expect("stub addr");
    let route: Arc<Route> = Arc::new(route);
    let log = Arc::new(Mutex::new(Vec::new()));
    let task_log = Arc::clone(&log);
    drop(tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (route, log) = (Arc::clone(&route), Arc::clone(&task_log));
            drop(tokio::spawn(async move {
                Box::pin(serve_one(sock, &*route, &log)).await;
            }));
        }
    }));
    StubServer {
        url: format!("http://{addr}"),
        log,
    }
}

type ProxyRoute = dyn Fn(&StubRequest) -> Option<StubReply> + Send + Sync;

/// R29: starts a logging proxy in front of the cluster at `upstream_url`
/// (`http://host:port`): `route` returning `Some` answers a request itself
/// (e.g. an injected `500`); `None` forwards it verbatim, streams included.
/// Every forwarded request carries `connection: close`, so each request of a
/// pooled client reaches the proxy (and its log) on a fresh connection.
pub(crate) async fn spawn_proxy<F>(upstream_url: &str, route: F) -> StubServer
where
    F: Fn(&StubRequest) -> Option<StubReply> + Send + Sync + 'static,
{
    let upstream = upstream_url
        .strip_prefix("http://")
        .expect("plain http upstream")
        .trim_end_matches('/')
        .to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let route: Arc<ProxyRoute> = Arc::new(route);
    let log = Arc::new(Mutex::new(Vec::new()));
    let task_log = Arc::clone(&log);
    drop(tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (route, log, upstream) =
                (Arc::clone(&route), Arc::clone(&task_log), upstream.clone());
            drop(tokio::spawn(async move {
                Box::pin(proxy_one(sock, &upstream, &*route, &log)).await;
            }));
        }
    }));
    StubServer {
        url: format!("http://{addr}"),
        log,
    }
}

async fn proxy_one(
    mut sock: tokio::net::TcpStream,
    upstream: &str,
    route: &ProxyRoute,
    log: &Mutex<Vec<StubRequest>>,
) {
    let Some((req, head)) = Box::pin(read_request(&mut sock)).await else {
        return;
    };
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(req.clone());
    if let Some(reply) = route(&req) {
        Box::pin(answer(sock, reply)).await;
        return;
    }
    let Ok(mut up) = tokio::net::TcpStream::connect(upstream).await else {
        return;
    };
    let mut forwarded = String::with_capacity(head.len() + 24);
    for line in head.split("\r\n").filter(|l| {
        !l.is_empty()
            && !l
                .split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("connection"))
    }) {
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("connection: close\r\n\r\n");
    if up.write_all(forwarded.as_bytes()).await.is_err()
        || up.write_all(req.body.as_bytes()).await.is_err()
    {
        return;
    }
    drop(tokio::io::copy_bidirectional(&mut sock, &mut up).await);
}

async fn serve_one(mut sock: tokio::net::TcpStream, route: &Route, log: &Mutex<Vec<StubRequest>>) {
    let Some((req, _head)) = Box::pin(read_request(&mut sock)).await else {
        return;
    };
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(req.clone());
    Box::pin(answer(sock, route(&req))).await;
}

async fn answer(mut sock: tokio::net::TcpStream, reply: StubReply) {
    match reply {
        StubReply::Stall => {
            // Hold the connection open; the client side gives up (or the
            // test ends) first.
            let mut sink = [0_u8; 64];
            while matches!(sock.read(&mut sink).await, Ok(n) if n > 0) {}
        }
        StubReply::Json(status, body) => {
            let reason = match status {
                200 => "OK",
                201 => "Created",
                404 => "Not Found",
                422 => "Unprocessable Entity",
                500 => "Internal Server Error",
                _ => "Status",
            };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            if sock.write_all(head.as_bytes()).await.is_ok()
                && sock.write_all(body.as_bytes()).await.is_ok()
            {
                drop(sock.shutdown().await);
            }
        }
    }
}

/// Reads one request; also returns its raw head (request line + headers).
async fn read_request(sock: &mut tokio::net::TcpStream) -> Option<(StubRequest, String)> {
    let mut buf = Vec::new();
    let mut chunk = vec![0_u8; 4096];
    let head_end = loop {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(buf.get(..head_end)?).into_owned();
    let body_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < head_end + body_len {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    }
    let mut first = head.lines().next().unwrap_or_default().split_whitespace();
    let method = first.next().unwrap_or_default().to_owned();
    let target = first.next().unwrap_or_default().to_owned();
    let body = String::from_utf8_lossy(buf.get(head_end..).unwrap_or_default()).into_owned();
    Some((
        StubRequest {
            method,
            target,
            body,
        },
        head,
    ))
}
