//! `kctl proxy`: local HTTP reverse proxy forwarding through the Kubernetes client.

use std::convert::Infallible;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http::header::{
    ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, IF_NONE_MATCH, LOCATION, TE,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use kctl_client::KubeClient;
use kctl_cmd_core::{CmdError, CommandContext};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::select::{Select2, select2};
use crate::util::{cmd_error, write_text};
use crate::ws_transport::{RawHttpRequest, collect_body_limited, send_raw_http};

const DEFAULT_PROXY_ADDRESS: &str = "127.0.0.1";
const DEFAULT_PROXY_PORT: u16 = 8001;
const DEFAULT_API_PREFIX: &str = "/";
const DEFAULT_WWW_PREFIX: &str = "/static/";
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Arguments for the `proxy` command.
#[derive(Clone, Debug)]
pub struct ProxyArgs {
    /// Local bind address (`--address`, defaults to `127.0.0.1`).
    pub address: String,
    /// Local port (`--port`, defaults to `8001`; `0` binds an ephemeral port).
    pub port: u16,
    /// Prefix stripped before forwarding requests to the API server (`--api-prefix`).
    pub api_prefix: Option<String>,
    /// Optional directory served as static files (`--www`).
    pub www: Option<PathBuf>,
    /// URL prefix for static files (`--www-prefix`, defaults to `/static/`).
    pub www_prefix: Option<String>,
    /// Disable the basic path filter (`--disable-filter`).
    pub disable_filter: bool,
}

impl Default for ProxyArgs {
    fn default() -> Self {
        Self {
            address: DEFAULT_PROXY_ADDRESS.to_owned(),
            port: DEFAULT_PROXY_PORT,
            api_prefix: Some(DEFAULT_API_PREFIX.to_owned()),
            www: None,
            www_prefix: Some(DEFAULT_WWW_PREFIX.to_owned()),
            disable_filter: false,
        }
    }
}

struct ProxyConfig {
    api_prefix: String,
    www_root: Option<PathBuf>,
    www_prefix: String,
    disable_filter: bool,
}

/// Runs the local Kubernetes API reverse proxy until `shutdown` completes.
///
/// Writes `Starting to serve on <addr>` to `out` once the listener is bound.
///
/// # Errors
/// Returns a command error for bind, listener, static-root, or output flush failures.
pub async fn run_proxy(
    ctx: &CommandContext,
    args: &ProxyArgs,
    out: &mut impl std::io::Write,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<std::net::SocketAddr, CmdError> {
    let client = ctx.require_client()?;
    let bind_host = {
        let trimmed = args.address.trim();
        if trimmed.is_empty() {
            DEFAULT_PROXY_ADDRESS
        } else {
            trimmed
        }
    };
    let config = Arc::new(build_config(args)?);
    let listener = TcpListener::bind((bind_host, args.port))
        .await
        .map_err(|error| cmd_error(format!("failed to bind proxy listener: {error}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|error| cmd_error(format!("failed to inspect proxy listener: {error}")))?;
    let line = format!("Starting to serve on {local_addr}\n");
    write_text(out, &line)?;
    out.flush()
        .map_err(|error| cmd_error(format!("failed to flush output: {error}")))?;
    let mut shutdown = shutdown;
    loop {
        let shutdown_future = wait_shutdown(&mut shutdown);
        match select2(listener.accept(), shutdown_future).await {
            Select2::First(accepted) => {
                let Ok((stream, _peer)) = accepted else {
                    break;
                };
                let task_client = client.clone();
                let task_config = Arc::clone(&config);
                let task = tokio::spawn(async move {
                    serve_connection(stream, task_client, task_config).await;
                });
                drop(task);
            }
            Select2::Second(()) => break,
        }
    }
    Ok(local_addr)
}

fn build_config(args: &ProxyArgs) -> Result<ProxyConfig, CmdError> {
    let api_prefix = normalize_prefix(args.api_prefix.as_deref().unwrap_or(DEFAULT_API_PREFIX));
    let www_prefix = normalize_prefix(args.www_prefix.as_deref().unwrap_or(DEFAULT_WWW_PREFIX));
    let www_root = match args.www.as_deref() {
        Some(path) => {
            let canonical = path.canonicalize().map_err(|error| {
                cmd_error(format!(
                    "failed to resolve --www path {}: {error}",
                    path.display()
                ))
            })?;
            if !canonical.is_dir() {
                return Err(cmd_error(format!(
                    "--www path {} is not a directory",
                    path.display()
                )));
            }
            Some(canonical)
        }
        None => None,
    };
    Ok(ProxyConfig {
        api_prefix,
        www_root,
        www_prefix,
        disable_filter: args.disable_filter,
    })
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/".to_owned();
    }
    let mut output = String::with_capacity(trimmed.len().saturating_add(2));
    if !trimmed.starts_with('/') {
        output.push('/');
    }
    output.push_str(trimmed);
    while output.ends_with("//") {
        output.pop();
    }
    if !output.ends_with('/') {
        output.push('/');
    }
    output
}

async fn wait_shutdown(shutdown: &mut Option<oneshot::Receiver<()>>) {
    match shutdown.as_mut() {
        Some(receiver) => {
            drop(receiver.await);
        }
        None => {
            std::future::pending::<()>().await;
        }
    }
}

async fn serve_connection(stream: TcpStream, client: KubeClient, config: Arc<ProxyConfig>) {
    let io = TokioIo::new(stream);
    let service = service_fn(move |request: Request<Incoming>| {
        let client = client.clone();
        let config = Arc::clone(&config);
        async move { Ok::<_, Infallible>(handle_request(client, request, &config).await) }
    });
    let connection = hyper::server::conn::http1::Builder::new().serve_connection(io, service);
    if let Err(_error) = connection.await {}
}

async fn handle_request(
    client: KubeClient,
    request: Request<Incoming>,
    config: &ProxyConfig,
) -> Response<Full<Bytes>> {
    let method = request.method().clone();
    let raw_path = request_path(request.uri());
    let query = request.uri().query().map(str::to_owned);
    let path = collapse_duplicate_slashes(&raw_path);
    if path != raw_path {
        return redirect_to_path(&path, query.as_deref());
    }
    if let Some(root) = config.www_root.as_deref() {
        if prefix_base(&config.www_prefix) == Some(path.as_str()) {
            return redirect_to_path(&config.www_prefix, query.as_deref());
        }
        if let Some(relative) = static_relative(&path, &config.www_prefix) {
            return serve_static(root, relative, &method);
        }
    }
    if !config.disable_filter && !path_is_safe(&path) {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "path is not allowed by proxy filter",
        );
    }
    if prefix_base(&config.api_prefix) == Some(path.as_str()) {
        return redirect_to_path(&config.api_prefix, query.as_deref());
    }
    let Some(mut path_and_query) = strip_api_prefix(&path, &config.api_prefix) else {
        return plain_error(StatusCode::NOT_FOUND, "not found");
    };
    if let Some(query) = query.as_deref() {
        path_and_query.push('?');
        path_and_query.push_str(query);
    }
    let accept =
        header_text(request.headers(), ACCEPT.as_str()).unwrap_or_else(|| "*/*".to_owned());
    if method == Method::GET {
        let if_none_match = header_text(request.headers(), IF_NONE_MATCH.as_str());
        return match client
            .raw_get(&path_and_query, &accept, if_none_match.as_deref())
            .await
        {
            Ok(raw) => {
                let mut builder = Response::builder().status(raw.status);
                builder = copy_response_headers(builder, &raw.headers, true);
                match builder.body(Full::new(raw.body)) {
                    Ok(response) => response,
                    Err(_error) => {
                        plain_error(StatusCode::INTERNAL_SERVER_ERROR, "invalid response")
                    }
                }
            }
            Err(error) => client_error_response(&error),
        };
    }
    let forwarded_headers = collect_forward_headers(request.headers());
    let method_clone = method.clone();
    let body = match request.into_body().collect().await {
        Ok(collected) => collected.to_bytes().to_vec(),
        Err(error) => {
            return plain_error(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {error}"),
            );
        }
    };
    let response = match send_raw_http(
        &client,
        RawHttpRequest {
            method: method_clone,
            path_and_query: &path_and_query,
            headers: forwarded_headers,
            body: Some(body),
        },
    )
    .await
    {
        Ok(response) => response,
        Err(error) => return plain_error(StatusCode::BAD_GATEWAY, error.detail()),
    };
    let status = response.status();
    let headers = response.headers().clone();
    let max_bytes = client.options().max_response_bytes;
    let payload = match collect_body_limited(response.into_body(), max_bytes).await {
        Ok(bytes) => bytes,
        Err(error) => return plain_error(StatusCode::BAD_GATEWAY, error.detail()),
    };
    let mut builder = Response::builder().status(status);
    builder = copy_response_headers(builder, &headers, true);
    match builder.body(Full::new(Bytes::from(payload))) {
        Ok(response) => response,
        Err(_error) => plain_error(StatusCode::INTERNAL_SERVER_ERROR, "invalid response"),
    }
}

fn request_path(uri: &http::Uri) -> String {
    if uri.scheme().is_none() {
        if let Some(authority) = uri.authority() {
            return format!("//{authority}{}", uri.path());
        }
    }
    uri.path().to_owned()
}

fn collapse_duplicate_slashes(path: &str) -> String {
    let mut cleaned = String::with_capacity(path.len());
    let mut previous_was_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if previous_was_slash {
                continue;
            }
            previous_was_slash = true;
        } else {
            previous_was_slash = false;
        }
        cleaned.push(ch);
    }
    cleaned
}

fn prefix_base(prefix: &str) -> Option<&str> {
    if prefix == "/" {
        return None;
    }
    let base = prefix.strip_suffix('/')?;
    if base.is_empty() { None } else { Some(base) }
}

fn redirect_to_path(path: &str, query: Option<&str>) -> Response<Full<Bytes>> {
    let query_len = query.map_or(0, str::len);
    let mut location =
        String::with_capacity(path.len().saturating_add(query_len).saturating_add(1));
    location.push_str(path);
    if let Some(query) = query {
        if !query.is_empty() {
            location.push('?');
            location.push_str(query);
        }
    }
    let Ok(location_value) = http::HeaderValue::from_str(&location) else {
        return plain_error(StatusCode::BAD_REQUEST, "invalid redirect location");
    };
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::MOVED_PERMANENTLY;
    response.headers_mut().insert(LOCATION, location_value);
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, http::HeaderValue::from_static("0"));
    response
}

fn strip_api_prefix(path: &str, prefix: &str) -> Option<String> {
    if prefix == "/" {
        return path.starts_with('/').then(|| path.to_owned());
    }
    let base = prefix.trim_end_matches('/');
    if path == base {
        return Some("/".to_owned());
    }
    let rest = path.strip_prefix(prefix)?;
    if rest.is_empty() {
        return Some("/".to_owned());
    }
    let mut forwarded = String::with_capacity(rest.len().saturating_add(1));
    if !rest.starts_with('/') {
        forwarded.push('/');
    }
    forwarded.push_str(rest);
    Some(forwarded)
}

fn static_relative<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix == "/" {
        return path.strip_prefix('/');
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        return Some(rest);
    }
    let base = prefix.strip_suffix('/').unwrap_or(prefix);
    if path == base {
        return Some("");
    }
    None
}

fn path_is_safe(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return false;
    }
    if path.split('/').any(is_dot_segment) {
        return false;
    }
    match percent_decode(path) {
        Some(decoded) => !decoded.split('/').any(is_dot_segment),
        None => false,
    }
}

fn is_dot_segment(segment: &str) -> bool {
    segment == "." || segment == ".."
}

fn serve_static(root: &Path, raw_relative: &str, method: &Method) -> Response<Full<Bytes>> {
    if method != Method::GET && method != Method::HEAD {
        return plain_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let relative = match decode_static_relative(raw_relative) {
        Ok(relative) => relative,
        Err(status) => return plain_error(status, "invalid static path"),
    };
    let candidate = root.join(relative);
    let Ok(canonical) = candidate.canonicalize() else {
        return plain_error(StatusCode::NOT_FOUND, "static file not found");
    };
    if !canonical.starts_with(root) {
        return plain_error(StatusCode::FORBIDDEN, "path escapes static root");
    }
    if canonical.is_dir() {
        return serve_static_directory(root, &canonical, method);
    }
    if !canonical.is_file() {
        return plain_error(StatusCode::NOT_FOUND, "static file not found");
    }
    serve_static_file(&canonical, method)
}

fn serve_static_file(path: &Path, method: &Method) -> Response<Full<Bytes>> {
    let Ok(payload) = fs::read(path) else {
        return plain_error(StatusCode::NOT_FOUND, "static file not found");
    };
    let body = if method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(payload)
    };
    let mut response = Response::new(Full::new(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static(content_type_for(path)),
    );
    response
}

fn serve_static_directory(root: &Path, directory: &Path, method: &Method) -> Response<Full<Bytes>> {
    let index_path = directory.join("index.html");
    if let Ok(index_canonical) = index_path.canonicalize() {
        if index_canonical.starts_with(root) && index_canonical.is_file() {
            return serve_static_file(&index_canonical, method);
        }
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return plain_error(StatusCode::NOT_FOUND, "static directory not found");
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let mut html = String::from("<!doctype html>\n<html>\n<body>\n<pre>\n");
    for name in &names {
        html.push_str(&escape_html(name));
        html.push('\n');
    }
    html.push_str("</pre>\n</body>\n</html>\n");
    let body = if method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(html)
    };
    let mut response = Response::new(Full::new(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

fn escape_html(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            other => output.push(other),
        }
    }
    output
}

fn decode_static_relative(raw: &str) -> Result<PathBuf, StatusCode> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(StatusCode::FORBIDDEN);
    }
    let decoded = percent_decode(raw).ok_or(StatusCode::BAD_REQUEST)?;
    if decoded.contains('\0') || decoded.contains('\\') {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut relative = PathBuf::new();
    for segment in decoded.split('/') {
        if segment.is_empty() {
            continue;
        }
        if is_dot_segment(segment) {
            return Err(StatusCode::FORBIDDEN);
        }
        relative.push(segment);
    }
    Ok(relative)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = *bytes.get(index)?;
        if byte == b'%' {
            let high = hex_value(*bytes.get(index.saturating_add(1))?)?;
            let low = hex_value(*bytes.get(index.saturating_add(2))?)?;
            output.push((high << 4) | low);
            index = index.saturating_add(3);
        } else {
            output.push(byte);
            index = index.saturating_add(1);
        }
    }
    String::from_utf8(output).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

fn content_type_for(path: &Path) -> &'static str {
    let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
        return "application/octet-stream";
    };
    match extension.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "txt" | "log" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn collect_forward_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut forwarded = Vec::new();
    for (name, value) in headers {
        let name_str = name.as_str();
        if name_str.eq_ignore_ascii_case(HOST.as_str())
            || name_str.eq_ignore_ascii_case(CONTENT_LENGTH.as_str())
            || name_str.eq_ignore_ascii_case(CONNECTION.as_str())
            || name_str.eq_ignore_ascii_case(UPGRADE.as_str())
            || name_str.eq_ignore_ascii_case(TE.as_str())
            || name_str.eq_ignore_ascii_case(TRANSFER_ENCODING.as_str())
            || HOP_BY_HOP_HEADERS
                .iter()
                .any(|hop| name_str.eq_ignore_ascii_case(hop))
        {
            continue;
        }
        if let Ok(value) = value.to_str() {
            forwarded.push((name_str.to_owned(), value.to_owned()));
        }
    }
    forwarded
}

fn copy_response_headers(
    mut builder: http::response::Builder,
    headers: &HeaderMap,
    strip_encoding: bool,
) -> http::response::Builder {
    for (name, value) in headers {
        let name_str = name.as_str();
        if name_str.eq_ignore_ascii_case(CONTENT_LENGTH.as_str())
            || name_str.eq_ignore_ascii_case(TRANSFER_ENCODING.as_str())
            || name_str.eq_ignore_ascii_case(CONNECTION.as_str())
            || HOP_BY_HOP_HEADERS
                .iter()
                .any(|hop| name_str.eq_ignore_ascii_case(hop))
        {
            continue;
        }
        if strip_encoding && name_str.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        let header_name = HeaderName::from_bytes(name_str.as_bytes())
            .unwrap_or_else(|_| HeaderName::from_static("x-proxy"));
        builder = builder.header(header_name, value.clone());
    }
    builder
}

fn client_error_response(error: &kctl_client::ClientError) -> Response<Full<Bytes>> {
    let status = error
        .status_code()
        .and_then(|code| StatusCode::from_u16(code).ok())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    plain_error(status, error.detail())
}

fn plain_error(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    let body = Full::new(Bytes::from(message.as_bytes().to_vec()));
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}
