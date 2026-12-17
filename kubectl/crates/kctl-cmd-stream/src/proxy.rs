//! `kctl proxy`: local HTTP reverse proxy forwarding through the Kubernetes client.

use std::convert::Infallible;

use bytes::Bytes;
use http::header::{
    ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, IF_NONE_MATCH, TE, TRANSFER_ENCODING,
    UPGRADE,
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
}

impl Default for ProxyArgs {
    fn default() -> Self {
        Self {
            address: DEFAULT_PROXY_ADDRESS.to_owned(),
            port: DEFAULT_PROXY_PORT,
        }
    }
}

/// Runs the local Kubernetes API reverse proxy until `shutdown` completes.
///
/// Writes `Starting to serve on <addr>` to `out` once the listener is bound.
///
/// # Errors
/// Returns a command error for bind, listener, or output flush failures.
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
                let task = tokio::spawn(async move {
                    serve_connection(stream, task_client).await;
                });
                drop(task);
            }
            Select2::Second(()) => break,
        }
    }
    Ok(local_addr)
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

async fn serve_connection(stream: TcpStream, client: KubeClient) {
    let io = TokioIo::new(stream);
    let service = service_fn(move |request: Request<Incoming>| {
        let client = client.clone();
        async move { Ok::<_, Infallible>(handle_request(client, request).await) }
    });
    let connection = hyper::server::conn::http1::Builder::new().serve_connection(io, service);
    if let Err(_error) = connection.await {}
}

async fn handle_request(client: KubeClient, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let method = request.method().clone();
    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |value| value.as_str().to_owned());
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
