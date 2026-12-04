//! Upgrade-aware connect subresources (build-graph node
//! `rk-apiserver-node-proxy`): `pods/log`, `pods/exec`, `pods/attach`,
//! `pods/portforward` and `pods|services|nodes/proxy`.
//!
//! Request flow (every step completes before the next one starts):
//!
//! 1. **Authorize** ([`route`]): the method verb (`requestinfo.go`) on
//!    `<resource>/<subresource>` with the raw `{[scheme:]name[:port]}` name;
//!    `exec` / `attach` / `portforward` additionally require `create`
//!    (`AuthorizePodWebsocketUpgradeCreatePermission`, v1.35+ default), so a
//!    WebSocket `GET` needs both `get` and `create`. Denials are a `403`
//!    `Status` before any storage read or dial (unauthenticated callers were
//!    already rejected with `401` by the server's authenticator).
//! 2. **Validate** the method (`405`), the options query ([`options`]) and,
//!    for streams, the HTTP/1.1 upgrade (`Upgrade: websocket` with
//!    `Sec-WebSocket-Version: 13` + a 16-byte key + a subprotocol offer, or
//!    `Upgrade: SPDY/3.1`): a non-upgrade stream request is a `400`.
//! 3. **Resolve** the target from storage ([`target`]): the Pod (`404`),
//!    its container (sole container by default, `400` when ambiguous), its
//!    node (`400` when unscheduled), the Node's preferred address +
//!    `daemonEndpoints.kubeletEndpoint.port`, or the Service's ready
//!    EndpointSlice endpoint backed by a pod of the namespace.
//! 4. **Dial** ([`transport`]) with bounded connect / TLS / response-head
//!    timeouts: kubelets over mTLS whose serving certificate must chain to
//!    the configured kubelet CA and match the node address (IP or DNS SAN);
//!    any verification failure is a `502` and no request byte is ever sent.
//! 5. **Relay**: logs and proxied responses stream through
//!    ([`ProxyBody`], never buffered); an upstream `101` is validated
//!    (`Sec-WebSocket-Accept`, offered subprotocol / stream protocol), passed
//!    to the client, and both upgraded connections are spliced with bounded
//!    buffers and half-close propagation; the splice task ends with either
//!    side, or at server shutdown ([`NodeProxy::active_tunnels`]).
//!
//! Proxied requests never carry the caller's `Authorization` /
//! `Impersonate-*` headers or any hop-by-hop field ([`headers`]); proxied
//! paths are cleaned and backend `Location` headers are rewritten under the
//! proxy prefix.

pub mod headers;
pub mod options;
pub mod route;
pub mod target;
pub mod tls;
pub mod transport;

use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rk_api_meta::Status;
use rk_client_api::Identity;
use rk_store_api::KvStore;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

pub use route::{ProxyKind, ProxyRoute, SchemeNamePort, split_scheme_name_port, verb_for};
pub use tls::{KubeletClientConfig, NodeProxyConfig};
pub use transport::ProxyBody;

use self::options::{LogOptions, PortForwardOptions, Query, StreamOptions};
use self::route::{is_dns1123_label, is_dns1123_subdomain};
use self::target::{Host, Upstream, Via};
use self::transport::{Dialer, ReqBody, TunnelCount, TunnelGuard, bad_gateway};
use crate::auth::{AuthzAttributes, check};
use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::ApiPipeline;
use crate::server::ResBody;

/// `X-Stream-Protocol-Version` (SPDY stream protocol negotiation).
const STREAM_PROTOCOL: &str = "x-stream-protocol-version";
/// Most bytes of a kubelet error body surfaced in a `Status` message.
const MAX_ERROR_BODY: usize = 4096;

/// The validated upgrade a client asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Upgrade {
    /// RFC 6455 WebSocket (`key` is the client's `Sec-WebSocket-Key`).
    WebSocket { key: String, protocols: Vec<String> },
    /// `SPDY/3.1` (offered `X-Stream-Protocol-Version`s).
    Spdy { protocols: Vec<String> },
}

/// The connect-subresource handler shared by every server connection.
pub struct NodeProxy {
    dialer: Dialer,
    preferred_address_types: Vec<String>,
    default_kubelet_port: u16,
    tunnels: Arc<TunnelCount>,
}

impl core::fmt::Debug for NodeProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeProxy")
            .field("preferred_address_types", &self.preferred_address_types)
            .field("default_kubelet_port", &self.default_kubelet_port)
            .field("active_tunnels", &self.tunnels.get())
            .finish_non_exhaustive()
    }
}

impl NodeProxy {
    /// Builds the verified kubelet / backend TLS clients.
    ///
    /// # Errors
    /// An empty kubelet CA bundle, a client certificate without its key (or
    /// vice versa), or invalid certificates.
    pub fn new(cfg: NodeProxyConfig) -> ApiResult<Self> {
        let preferred_address_types = cfg.kubelet.preferred_address_types.clone();
        let default_kubelet_port = cfg.kubelet.default_port;
        let kubelet = TlsConnector::from(tls::kubelet_client(cfg.kubelet)?);
        let backend = tls::backend_client(cfg.backend_ca)?.map(TlsConnector::from);
        Ok(Self {
            dialer: Dialer {
                kubelet,
                backend,
                dial_timeout: cfg.dial_timeout,
                header_timeout: cfg.response_header_timeout,
                max_headers: cfg.max_response_headers,
                max_head_bytes: cfg.max_response_head_bytes,
                allow_non_global_unicast: cfg.allow_non_global_unicast,
            },
            preferred_address_types,
            default_kubelet_port,
            tunnels: Arc::new(TunnelCount::default()),
        })
    }

    /// Upgraded tunnels currently spliced (each ends with its client,
    /// its upstream, or server shutdown).
    #[must_use]
    pub fn active_tunnels(&self) -> usize {
        self.tunnels.get()
    }

    /// Serves one routed connect-subresource request for `identity`.
    pub(crate) async fn serve<S: KvStore>(
        &self,
        p: &ApiPipeline<S>,
        identity: &Identity,
        route: ProxyRoute,
        mut req: Request<Incoming>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> ApiResult<Response<ResBody>> {
        let method = req.method().clone();
        authorize(p, identity, &route, &method, req.uri().path())?;
        if !route.kind.allows(&method) {
            return Err(ApiError::method_not_supported(
                gr("", route.kind.resource()),
                verb_for(&method),
            ));
        }
        validate_names(&route)?;
        let upgrade = upgrade_of(&req, route.kind)?;
        if route.kind.is_streaming() && upgrade.is_none() {
            return Err(ApiError::bad_request("Upgrade request required"));
        }
        let raw_query = req.uri().query().unwrap_or("").to_owned();
        let (up, path_and_query, prefix) = Box::pin(self.locate(p, &route, &raw_query)).await?;
        let authority = up.authority();
        let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
        let upstream_req =
            build_request(&route, &method, &up, &path_and_query, upgrade.as_ref(), req)?;
        let (mut resp, guard) = Box::pin(self.dialer.send(&up, upstream_req)).await?;
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let (Some(offered), Some(client_upgrade)) = (upgrade, client_upgrade) else {
                return Err(bad_gateway("unsolicited 101 Switching Protocols"));
            };
            verify_switch(&offered, resp.headers())?;
            let head = switching_head(resp.headers());
            let upstream_io = hyper::upgrade::on(&mut resp)
                .await
                .map_err(|e| bad_gateway(format_args!("upgrade: {e}")))?;
            drop(guard);
            let tunnel = TunnelGuard::new(Arc::clone(&self.tunnels));
            tokio::spawn(async move {
                let _tunnel = tunnel;
                let mut stop_wait = stop.clone();
                let client = tokio::select! {
                    r = client_upgrade => r,
                    () = transport::stopped(&mut stop_wait) => return,
                };
                let Ok(client) = client else {
                    return;
                };
                transport::splice(TokioIo::new(client), TokioIo::new(upstream_io), stop).await;
            });
            return Ok(head);
        }
        if route.kind == ProxyKind::PodLog {
            return Box::pin(log_response(resp, guard, &route.id)).await;
        }
        Ok(relay(
            resp,
            guard,
            route
                .kind
                .is_proxy()
                .then_some((authority.as_str(), prefix.as_str())),
        ))
    }

    /// Resolves the upstream, its origin-form target and (proxy kinds) the
    /// `Location` rewrite prefix.
    async fn locate<S: KvStore>(
        &self,
        p: &ApiPipeline<S>,
        route: &ProxyRoute,
        raw_query: &str,
    ) -> ApiResult<(Upstream, String, String)> {
        let ns = route.namespace.as_str();
        let snp = route.target()?;
        let kubelet = |host: Host, port: u16| Upstream {
            via: Via::Kubelet,
            host,
            port,
            proxyable_only: false,
        };
        let with_query = |path: String, q: &str| {
            if q.is_empty() {
                path
            } else {
                format!("{path}?{q}")
            }
        };
        match route.kind {
            ProxyKind::PodLog => {
                let opts = LogOptions::parse(&Query::parse(raw_query)?, snp.name)?;
                let pod = target::get_pod(p, ns, snp.name).await?;
                let c = target::select_container(&pod, opts.container.as_deref())?;
                let node = target::node_of(&pod)?;
                let (h, port) = self.kubelet_of(p, node).await?;
                let path = format!("/containerLogs/{ns}/{}/{c}", snp.name);
                Ok((
                    kubelet(h, port),
                    with_query(path, &opts.kubelet_query()),
                    String::new(),
                ))
            }
            ProxyKind::PodExec | ProxyKind::PodAttach => {
                let exec = route.kind == ProxyKind::PodExec;
                let opts = StreamOptions::parse(&Query::parse(raw_query)?, exec)?;
                let pod = target::get_pod(p, ns, snp.name).await?;
                let c = target::select_container(&pod, opts.container.as_deref())?;
                let node = target::node_of(&pod)?;
                let (h, port) = self.kubelet_of(p, node).await?;
                let verb = if exec { "exec" } else { "attach" };
                let path = format!("/{verb}/{ns}/{}/{c}", snp.name);
                Ok((
                    kubelet(h, port),
                    with_query(path, &opts.kubelet_query()),
                    String::new(),
                ))
            }
            ProxyKind::PodPortForward => {
                let opts = PortForwardOptions::parse(&Query::parse(raw_query)?)?;
                let pod = target::get_pod(p, ns, snp.name).await?;
                let node = target::node_of(&pod)?;
                let (h, port) = self.kubelet_of(p, node).await?;
                let path = format!("/portForward/{ns}/{}", snp.name);
                Ok((
                    kubelet(h, port),
                    with_query(path, &opts.kubelet_query()),
                    String::new(),
                ))
            }
            ProxyKind::PodProxy => {
                let pod = target::get_pod(p, ns, snp.name).await?;
                let (ip, port) = target::pod_proxy_target(&pod, snp.scheme, snp.port)?;
                let up = Upstream {
                    via: Via::Backend {
                        https: snp.scheme == "https",
                    },
                    host: Host::Ip(ip),
                    port,
                    proxyable_only: true,
                };
                let path = headers::clean_path(&route.rest)?;
                let prefix = format!("/api/v1/namespaces/{ns}/pods/{}/proxy", route.id);
                Ok((up, with_query(path, raw_query), prefix))
            }
            ProxyKind::ServiceProxy => {
                let (ip, port) = target::service_target(p, ns, snp.name, snp.port).await?;
                let up = Upstream {
                    via: Via::Backend {
                        https: snp.scheme == "https",
                    },
                    host: Host::Ip(ip),
                    port,
                    proxyable_only: false,
                };
                let path = headers::clean_path(&route.rest)?;
                let prefix = format!("/api/v1/namespaces/{ns}/services/{}/proxy", route.id);
                Ok((up, with_query(path, raw_query), prefix))
            }
            ProxyKind::NodeProxy => {
                let k = self.kubelet_of(p, snp.name).await?;
                let up = target::node_proxy_target(k, snp.scheme, snp.port)?;
                let path = headers::clean_path(&route.rest)?;
                let prefix = format!("/api/v1/nodes/{}/proxy", route.id);
                Ok((up, with_query(path, raw_query), prefix))
            }
        }
    }

    async fn kubelet_of<S: KvStore>(
        &self,
        p: &ApiPipeline<S>,
        node: &str,
    ) -> ApiResult<(Host, u16)> {
        target::kubelet_endpoint(
            p,
            node,
            &self.preferred_address_types,
            self.default_kubelet_port,
        )
        .await
    }
}

/// Step 1: the method verb, plus `create` for streaming subresources.
fn authorize<S: KvStore>(
    p: &ApiPipeline<S>,
    identity: &Identity,
    route: &ProxyRoute,
    method: &Method,
    path: &str,
) -> ApiResult<()> {
    let attrs = |verb| AuthzAttributes {
        identity,
        verb,
        resource_request: true,
        api_group: "",
        resource: route.kind.resource(),
        subresource: route.kind.subresource(),
        namespace: &route.namespace,
        name: &route.id,
        path,
    };
    let verb = verb_for(method);
    check(&*p.authz, &attrs(verb))?;
    if route.kind.is_streaming() && verb != "create" {
        check(&*p.authz, &attrs("create"))?;
    }
    Ok(())
}

/// Names that cannot exist are `404`s (never storage keys).
fn validate_names(route: &ProxyRoute) -> ApiResult<()> {
    if route.kind != ProxyKind::NodeProxy && !is_dns1123_label(&route.namespace) {
        return Err(ApiError::not_found(gr("", "namespaces"), &route.namespace));
    }
    let name = route.target()?.name;
    let ok = match route.kind {
        ProxyKind::ServiceProxy => is_dns1123_label(name),
        _ => is_dns1123_subdomain(name),
    };
    if ok {
        Ok(())
    } else {
        Err(ApiError::not_found(gr("", route.kind.resource()), name))
    }
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::trim)
}

/// Step 2: the HTTP/1.1 upgrade the client asked for (`None` for a plain
/// request), with RFC 6455 / SPDY handshake validation.
fn upgrade_of(req: &Request<Incoming>, kind: ProxyKind) -> ApiResult<Option<Upgrade>> {
    let h = req.headers();
    let wants = headers::tokens(h, &header::CONNECTION)
        .iter()
        .any(|t| t == "upgrade");
    let Some(proto) = h.get(header::UPGRADE) else {
        return Ok(None);
    };
    if !wants {
        return Ok(None);
    }
    if req.version() != Version::HTTP_11 {
        return Err(ApiError::bad_request(
            "connection upgrades require HTTP/1.1",
        ));
    }
    let proto = proto
        .to_str()
        .map_err(|_bad| ApiError::bad_request("invalid Upgrade header"))?
        .trim();
    let offered = |name: &str| -> Vec<String> {
        h.get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect()
    };
    if proto.eq_ignore_ascii_case("websocket") {
        if req.method() != Method::GET {
            return Err(ApiError::bad_request("WebSocket upgrades require GET"));
        }
        if header_str(h, "sec-websocket-version") != Some("13") {
            return Err(ApiError::bad_request(
                "unsupported Sec-WebSocket-Version (want 13)",
            ));
        }
        let key = header_str(h, "sec-websocket-key").unwrap_or("");
        let valid_key = base64::engine::general_purpose::STANDARD
            .decode(key)
            .is_ok_and(|k| k.len() == 16);
        if !valid_key {
            return Err(ApiError::bad_request("invalid Sec-WebSocket-Key"));
        }
        let protocols = offered("sec-websocket-protocol");
        if kind.is_streaming() && protocols.is_empty() {
            return Err(ApiError::bad_request(
                "missing Sec-WebSocket-Protocol (e.g. v5.channel.k8s.io)",
            ));
        }
        return Ok(Some(Upgrade::WebSocket {
            key: key.to_owned(),
            protocols,
        }));
    }
    if proto.eq_ignore_ascii_case(rk_stream::spdy::UPGRADE_PROTOCOL) {
        return Ok(Some(Upgrade::Spdy {
            protocols: offered(STREAM_PROTOCOL),
        }));
    }
    Err(ApiError::bad_request(format!(
        "unsupported upgrade protocol {proto:?} (want websocket or SPDY/3.1)"
    )))
}

fn set(h: &mut HeaderMap, name: &'static str, v: &str) -> ApiResult<()> {
    let v =
        HeaderValue::from_str(v).map_err(|_bad| ApiError::bad_request("invalid header value"))?;
    h.insert(HeaderName::from_static(name), v);
    Ok(())
}

/// The upstream request: fresh, allow-listed headers for kubelet streams and
/// logs; the client's headers minus hop-by-hop fields and credentials for
/// proxies. Upgrades carry exactly `Connection: Upgrade` + the protocol.
fn build_request(
    route: &ProxyRoute,
    method: &Method,
    up: &Upstream,
    path_and_query: &str,
    upgrade: Option<&Upgrade>,
    req: Request<Incoming>,
) -> ApiResult<Request<ReqBody>> {
    let (parts, body) = req.into_parts();
    let mut h = if route.kind.is_proxy() {
        let mut h = parts.headers;
        headers::strip_hop_by_hop(&mut h);
        headers::strip_credentials(&mut h);
        h
    } else {
        let mut h = HeaderMap::new();
        for name in [header::USER_AGENT, header::ACCEPT] {
            if let Some(v) = parts.headers.get(&name) {
                h.insert(name, v.clone());
            }
        }
        if upgrade.is_some() {
            for name in [
                "sec-websocket-key",
                "sec-websocket-version",
                "sec-websocket-protocol",
                STREAM_PROTOCOL,
            ] {
                for v in parts.headers.get_all(name) {
                    h.append(HeaderName::from_static(name), v.clone());
                }
            }
        }
        h
    };
    h.remove(header::HOST);
    set(&mut h, "host", &up.authority())?;
    match upgrade {
        Some(Upgrade::WebSocket { .. }) => {
            set(&mut h, "connection", "Upgrade")?;
            set(&mut h, "upgrade", "websocket")?;
        }
        Some(Upgrade::Spdy { .. }) => {
            set(&mut h, "connection", "Upgrade")?;
            set(&mut h, "upgrade", rk_stream::spdy::UPGRADE_PROTOCOL)?;
        }
        None => {}
    }
    let body: ReqBody = if route.kind.is_proxy() && upgrade.is_none() {
        body.boxed()
    } else {
        drop(body);
        Empty::<Bytes>::new()
            .map_err(|never: core::convert::Infallible| match never {})
            .boxed()
    };
    let upstream_method = if route.kind == ProxyKind::PodLog {
        Method::GET
    } else {
        method.clone()
    };
    let mut out = Request::new(body);
    *out.method_mut() = upstream_method;
    *out.uri_mut() = path_and_query
        .parse()
        .map_err(|_bad| ApiError::bad_request("invalid proxy path"))?;
    *out.headers_mut() = h;
    Ok(out)
}

/// Validates the upstream `101` against what the client offered (RFC 6455
/// accept key and subprotocol; SPDY stream protocol).
fn verify_switch(offered: &Upgrade, h: &HeaderMap) -> ApiResult<()> {
    let proto = header_str(h, "upgrade").unwrap_or("");
    match offered {
        Upgrade::WebSocket { key, protocols } => {
            if !proto.eq_ignore_ascii_case("websocket") {
                return Err(bad_gateway("backend switched to an unexpected protocol"));
            }
            let want = rk_stream::ws::handshake::accept_key(key);
            if header_str(h, "sec-websocket-accept") != Some(want.as_str()) {
                return Err(bad_gateway("backend sent an invalid Sec-WebSocket-Accept"));
            }
            if let Some(chosen) = header_str(h, "sec-websocket-protocol") {
                if !protocols.iter().any(|p| p == chosen) {
                    return Err(bad_gateway(
                        "backend chose a subprotocol the client did not offer",
                    ));
                }
            }
        }
        Upgrade::Spdy { protocols } => {
            if !proto.eq_ignore_ascii_case(rk_stream::spdy::UPGRADE_PROTOCOL) {
                return Err(bad_gateway("backend switched to an unexpected protocol"));
            }
            if let Some(chosen) = header_str(h, STREAM_PROTOCOL) {
                if !protocols.is_empty() && !protocols.iter().any(|p| p == chosen) {
                    return Err(bad_gateway(
                        "backend chose a stream protocol the client did not offer",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The client-facing `101`: the upstream's end-to-end fields plus exactly
/// `Connection: Upgrade` and its `Upgrade` token.
fn switching_head(h: &HeaderMap) -> Response<ResBody> {
    let mut out = h.clone();
    let proto = out.get(header::UPGRADE).cloned();
    headers::strip_hop_by_hop(&mut out);
    out.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Some(p) = proto {
        out.insert(header::UPGRADE, p);
    }
    let mut resp = Response::new(ResBody::Empty);
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *resp.headers_mut() = out;
    resp
}

/// Streams any upstream response back: hop-by-hop fields stripped and, for
/// proxies, `Location` rewritten under the proxy `prefix`.
fn relay(
    resp: Response<Incoming>,
    guard: transport::ConnGuard,
    proxy: Option<(&str, &str)>,
) -> Response<ResBody> {
    let (mut parts, body) = resp.into_parts();
    headers::strip_hop_by_hop(&mut parts.headers);
    if let Some((authority, prefix)) = proxy {
        let rewritten = parts
            .headers
            .get(header::LOCATION)
            .and_then(|l| headers::rewrite_location(l, authority, prefix));
        if let Some(l) = rewritten {
            parts.headers.insert(header::LOCATION, l);
        }
    }
    Response::from_parts(parts, ResBody::Proxied(ProxyBody::new(body, guard)))
}

/// `pods/log`: a `2xx` streams through as `text/plain`; anything else
/// becomes a `Status` with the kubelet's status code and (bounded) message
/// (upstream `GenericHttpResponseChecker`).
async fn log_response(
    resp: Response<Incoming>,
    guard: transport::ConnGuard,
    pod: &str,
) -> ApiResult<Response<ResBody>> {
    let code = resp.status();
    if code.is_success() {
        let mut out = relay(resp, guard, None);
        if !out.headers().contains_key(header::CONTENT_TYPE) {
            out.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        }
        return Ok(out);
    }
    let mut body = resp.into_body();
    let mut msg = Vec::new();
    let read = async {
        while msg.len() < MAX_ERROR_BODY {
            match body.frame().await {
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        let room = MAX_ERROR_BODY - msg.len();
                        msg.extend_from_slice(d.get(..room.min(d.len())).unwrap_or(&d));
                    }
                }
                _ => break,
            }
        }
    };
    drop(tokio::time::timeout(std::time::Duration::from_secs(5), read).await);
    drop(guard);
    let text = String::from_utf8_lossy(&msg).trim().to_owned();
    let reason = match code.as_u16() {
        400 => "BadRequest",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "NotFound",
        409 => "Conflict",
        429 => "TooManyRequests",
        500 => "InternalError",
        503 => "ServiceUnavailable",
        504 => "Timeout",
        _ => "",
    };
    let message = if text.is_empty() {
        format!("the kubelet returned {code} for pods/log {pod:?}")
    } else {
        format!("{text} (kubelet returned {code} for pods/log {pod:?})")
    };
    Err(ApiError::from_status(Status::failure(
        i32::from(code.as_u16()),
        reason,
        message,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_switch_checks_accept_key_and_protocols() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==".to_owned();
        let ws = Upgrade::WebSocket {
            key: key.clone(),
            protocols: vec!["v5.channel.k8s.io".into(), "v4.channel.k8s.io".into()],
        };
        let mut h = HeaderMap::new();
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert(
            "sec-websocket-accept",
            HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v5.channel.k8s.io"),
        );
        assert!(verify_switch(&ws, &h).is_ok());
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v3.channel.k8s.io"),
        );
        assert_eq!(verify_switch(&ws, &h).unwrap_err().code(), 502);
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        h.insert("sec-websocket-accept", HeaderValue::from_static("bm9wZQ=="));
        assert_eq!(verify_switch(&ws, &h).unwrap_err().code(), 502);
        let spdy = Upgrade::Spdy {
            protocols: vec!["v4.channel.k8s.io".into()],
        };
        let mut h = HeaderMap::new();
        h.insert("upgrade", HeaderValue::from_static("SPDY/3.1"));
        h.insert(
            STREAM_PROTOCOL,
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        assert!(verify_switch(&spdy, &h).is_ok());
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        assert_eq!(verify_switch(&spdy, &h).unwrap_err().code(), 502);
    }

    #[test]
    fn switching_head_keeps_only_the_upgrade_hop_fields() {
        let mut h = HeaderMap::new();
        h.insert("upgrade", HeaderValue::from_static("SPDY/3.1"));
        h.insert("connection", HeaderValue::from_static("Upgrade, X-Junk"));
        h.insert("x-junk", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert(
            STREAM_PROTOCOL,
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        let r = switching_head(&h);
        assert_eq!(r.status(), StatusCode::SWITCHING_PROTOCOLS);
        let mut keys: Vec<_> = r.headers().keys().map(HeaderName::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["connection", "upgrade", STREAM_PROTOCOL]);
        assert_eq!(r.headers()["upgrade"], "SPDY/3.1");
    }
}
