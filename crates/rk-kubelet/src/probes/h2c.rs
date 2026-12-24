//! `httpGet` probes with `protocol: HTTP2` (Kubernetes 1.38
//! `H2CContainerProbe`): HTTP/2 over cleartext TCP with prior knowledge, one
//! connection per request, with the redirect and result rules of the
//! HTTP/1.1 prober (`pkg/probe/http/http.go`, `ProbeH2C`).

use std::fmt::Write as _;
use std::time::Duration;

use bytes::Bytes;
use rk_api_core::core_v1 as v1;
use tokio::net::TcpStream;

use super::{
    HandlerOutcome, HttpResponse, MAX_BODY, MAX_HTTP_REQUESTS, ProbeUrl, drive, http_outcome,
    user_agent,
};

/// `true` when the probe asks for HTTP/2 cleartext (`protocol: HTTP2`).
pub(super) fn requested(a: &v1::HTTPGetAction) -> bool {
    a.protocol.as_deref() == Some("HTTP2")
}

/// Connection-specific fields have no meaning in HTTP/2 (RFC 9113 §8.2.2).
fn connection_specific(name: &http::HeaderName) -> bool {
    const PROXY_CONNECTION: &str = "proxy-connection";
    const KEEP_ALIVE: &str = "keep-alive";
    *name == http::header::CONNECTION
        || *name == http::header::UPGRADE
        || *name == http::header::TRANSFER_ENCODING
        || name.as_str() == PROXY_CONNECTION
        || name.as_str() == KEEP_ALIVE
}

/// The request target: no fragment, and every byte that cannot appear in
/// `:path` percent-encoded (the HTTP/1.1 request writes the path as given).
fn target(path: &str) -> String {
    let path = path.split('#').next().unwrap_or("/");
    let mut out = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        out.push('/');
    }
    for b in path.bytes() {
        if b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b) {
            out.push(char::from(b));
        } else {
            let _infallible = write!(out, "%{b:02X}").is_ok();
        }
    }
    out
}

fn build_request(
    url: &ProbeUrl,
    headers: &[v1::HTTPHeader],
) -> Result<http::Request<()>, http::Error> {
    let mut authority = None;
    let mut fields = http::HeaderMap::new();
    for h in headers {
        // An unusable header is left out, as in the HTTP/1.1 request.
        let (Ok(name), Ok(value)) = (
            http::HeaderName::try_from(h.name.as_str()),
            http::HeaderValue::try_from(h.value.as_str()),
        ) else {
            continue;
        };
        if name == http::header::HOST {
            // `Host` is the `:authority` pseudo-header; the first one wins.
            if !h.value.is_empty() && authority.is_none() {
                authority = Some(h.value.clone());
            }
        } else if !connection_specific(&name) {
            fields.append(name, value);
        }
    }
    let authority = authority.unwrap_or_else(|| url.authority());
    fields
        .entry(http::header::USER_AGENT)
        .or_insert(http::HeaderValue::from_static(user_agent()));
    fields
        .entry(http::header::ACCEPT)
        .or_insert(http::HeaderValue::from_static("*/*"));
    let uri = http::Uri::builder()
        .scheme("http")
        .authority(authority)
        .path_and_query(target(&url.path))
        .build()?;
    let mut request = http::Request::builder().method("GET").uri(uri).body(())?;
    *request.headers_mut() = fields;
    Ok(request)
}

/// One `GET` over a new cleartext HTTP/2 connection. At most [`MAX_BODY`]
/// bytes of the body are read; a body that breaks off earlier is an error.
async fn get(url: &ProbeUrl, headers: &[v1::HTTPHeader]) -> Result<HttpResponse, String> {
    if url.https {
        // Only reachable through a redirect. The upstream h2c transport
        // verifies certificates there, which a pod address never passes.
        return Err("tls: failed to verify certificate: not trusted for a cleartext probe".into());
    }
    let request = build_request(url, headers).map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect((url.host.as_str(), url.port))
        .await
        .map_err(|e| format!("dial tcp {}: {e}", url.authority()))?;
    drop(tcp.set_nodelay(true));
    let (client, connection) = h2::client::handshake(tcp)
        .await
        .map_err(|e| e.to_string())?;
    // The connection is driven here, so nothing outlives the probe.
    drive(exchange(client, request), connection)
        .await
        .map_err(|e| e.to_string())
}

async fn exchange(
    client: h2::client::SendRequest<Bytes>,
    request: http::Request<()>,
) -> Result<HttpResponse, h2::Error> {
    let mut client = client.ready().await?;
    let (response, _stream) = client.send_request(request, true)?;
    let response = response.await?;
    let code = response.status().as_u16();
    let location = response
        .headers()
        .get(http::header::LOCATION)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let mut stream = response.into_body();
    let mut body = Vec::new();
    while body.len() < MAX_BODY {
        let Some(chunk) = stream.data().await else {
            break;
        };
        let chunk = chunk?;
        stream.flow_control().release_capacity(chunk.len())?;
        body.extend_from_slice(&chunk);
    }
    body.truncate(MAX_BODY);
    Ok(HttpResponse {
        code,
        location,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// [`get`] following same-host redirects, like the HTTP/1.1 prober.
async fn get_following(
    mut url: ProbeUrl,
    headers: &[v1::HTTPHeader],
) -> Result<HttpResponse, String> {
    let origin = url.host.clone();
    for _ in 0..MAX_HTTP_REQUESTS {
        let response = get(&url, headers).await?;
        if !(300..400).contains(&response.code) {
            return Ok(response);
        }
        match response.location.as_deref().and_then(|l| url.join(l)) {
            Some(next) if next.host.eq_ignore_ascii_case(&origin) => url = next,
            _ => return Ok(response),
        }
    }
    Err("stopped after 10 redirects".to_owned())
}

/// Runs an `httpGet` probe over HTTP/2 cleartext.
pub(super) async fn run_h2c(
    url: ProbeUrl,
    headers: &[v1::HTTPHeader],
    timeout: Duration,
) -> HandlerOutcome {
    let shown = url.to_string();
    let result = tokio::time::timeout(timeout, get_following(url, headers)).await;
    http_outcome(&shown, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> v1::HTTPHeader {
        v1::HTTPHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        }
    }

    fn url(path: &str) -> ProbeUrl {
        ProbeUrl {
            https: false,
            host: "10.0.0.7".to_owned(),
            port: 8080,
            path: path.to_owned(),
        }
    }

    #[test]
    fn requests_use_h2_pseudo_headers_and_defaults() {
        let req = build_request(&url("/healthz?full=1"), &[]).expect("request");
        assert_eq!(req.uri().to_string(), "http://10.0.0.7:8080/healthz?full=1");
        assert_eq!(req.headers()["user-agent"], "kube-probe/1.38");
        assert_eq!(req.headers()["accept"], "*/*");

        let headers = [
            header("Host", "probe.example"),
            header("User-Agent", "mine"),
            header("X-A", "1"),
            header("X-A", "2"),
            header("Connection", "close"),
            header("Keep-Alive", "5"),
            header("Bad\r\nName", "x"),
        ];
        let req = build_request(&url("/a b#frag"), &headers).expect("request");
        assert_eq!(req.uri().to_string(), "http://probe.example/a%20b");
        assert_eq!(req.headers()["user-agent"], "mine");
        assert_eq!(req.headers().get_all("x-a").iter().count(), 2);
        assert!(!req.headers().contains_key("connection"));
        assert!(!req.headers().contains_key("keep-alive"));
        assert!(!req.headers().contains_key("host"));
    }

    #[test]
    fn only_protocol_http2_selects_h2c() {
        let mut a = v1::HTTPGetAction::default();
        assert!(!requested(&a));
        a.protocol = Some("HTTP1".to_owned());
        assert!(!requested(&a));
        a.protocol = Some("HTTP2".to_owned());
        assert!(requested(&a));
    }
}
