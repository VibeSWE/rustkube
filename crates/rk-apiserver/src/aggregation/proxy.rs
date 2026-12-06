//! The aggregation proxy: requests for a group-version an `APIService`
//! delegates to an extension API server.
//!
//! 1. **Authorize** the caller with the server's authorizer — after
//!    [`ApiPipeline::ensure_rbac_fresh`], like every local request, so a
//!    dirty RBAC snapshot can never authorize a revoked grant — on the
//!    upstream request attributes ([`RequestAttrs`]). They come from the
//!    exact [`rk_wire::parse_request`] router `rest.rs` uses
//!    (percent-decoding, `watch` / list / get routing with first-value
//!    query semantics, `metadata.name` field selectors, legacy `/watch/` and
//!    `/proxy/` verbs, namespace / resource / name / subresource,
//!    non-resource paths such as `/apis/<g>/<v>`) — the extension
//!    additionally runs its own delegated authorization.
//! 2. **Refuse** with `503 ServiceUnavailable` while the `APIService` is not
//!    `Available`, when its client TLS / Service DNS name is invalid, or
//!    when its Service cannot be resolved now; with `429 TooManyRequests`
//!    beyond [`super::AggregationConfig::max_in_flight`] proxied requests.
//! 3. **Rewrite headers**: hop-by-hop fields, the caller's credentials
//!    (`Authorization`), impersonation headers and every inbound identity
//!    header — the configured `requestheader-*` names and prefixes
//!    ([`IdentityHeaders`]) plus every `X-Remote-*` header (the whole
//!    prefix), all case-insensitively — are dropped, then the authenticated [`Identity`]
//!    is stamped (`SetAuthProxyHeaders`: one group line per group, one
//!    `<extra prefix><percent-escaped key>` line per extra value, the uid
//!    when set). The connection presents the front-proxy client certificate
//!    ([`super::tls`]).
//! 4. **Relay** over HTTP/2 when the extension negotiates `h2`, HTTP/1.1
//!    (origin-form request target) otherwise; request and response bodies
//!    stream through unbuffered (watches, chunked lists), response status
//!    and end-to-end headers (`Content-Type`, `Warning`, `ETag`,
//!    `Cache-Control`, …) are kept, hop-by-hop ones dropped. Response
//!    headers must arrive within
//!    [`super::AggregationConfig::response_header_timeout`] (`504`
//!    otherwise; long-running requests other than upgrades are exempt —
//!    an upgrade's `101` is bounded too). A redirect (`3xx` with
//!    `Location`) is never forwarded (`502`, upstream
//!    `--aggregator-reject-forwarding-redirect`). Client-facing discovery
//!    (`GET /apis/<g>/<v>`) is buffered under the same timeout and size cap
//!    as the controller's discovery checks. An `Upgrade` request is relayed
//!    over HTTP/1.1; the `101` must name a requested protocol, its
//!    `Connection`-nominated headers are dropped, and both upgraded
//!    connections are spliced.

use core::fmt::Write as _;
use std::sync::Arc;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rk_api_meta::Status;
use rk_client_api::Identity;
use rk_store_api::KvStore;
use rk_wire::{RequestKind, UrlScratch};
use tokio::sync::watch;
use tokio::time::Instant;

use super::Route;
use super::client::{self, Upstream};
use crate::auth::{AuthzAttributes, check};
use crate::error::{ApiError, ApiResult};
use crate::node_proxy::headers::{strip_credentials, strip_hop_by_hop, tokens};
use crate::node_proxy::transport::{BoxError, ProxyBody};
use crate::pipeline::ApiPipeline;
use crate::server::ResBody;

/// `X-Remote-User`.
pub const REMOTE_USER: &str = "X-Remote-User";
/// `X-Remote-Group`.
pub const REMOTE_GROUP: &str = "X-Remote-Group";
/// `X-Remote-Uid`.
pub const REMOTE_UID: &str = "X-Remote-Uid";
/// `X-Remote-Extra-` (prefix of one header per extra attribute value).
pub const REMOTE_EXTRA_PREFIX: &str = "X-Remote-Extra-";
/// Lower-cased prefix of every header stripped from inbound proxied
/// requests whatever the configured names are (`X-Remote-*`).
const RESERVED_PREFIX: &str = "x-remote-";

/// `503 ServiceUnavailable` (upstream `proxyError`).
#[cold]
#[inline(never)]
pub(crate) fn service_unavailable(msg: impl core::fmt::Display) -> ApiError {
    ApiError::from_status(Status::failure(503, "ServiceUnavailable", msg.to_string()))
}

/// `504 Timeout`: the extension did not answer in time.
#[cold]
#[inline(never)]
fn gateway_timeout(msg: impl core::fmt::Display) -> ApiError {
    ApiError::from_status(Status::failure(504, "Timeout", msg.to_string()))
}

/// `429 TooManyRequests`: the proxied-request bound is exhausted.
#[cold]
#[inline(never)]
fn too_many_requests(limit: usize) -> ApiError {
    ApiError::from_status(Status::failure(
        429,
        "TooManyRequests",
        format!(
            "too many requests to extension API servers (limit {limit}), please try again later"
        ),
    ))
}

/// `502 BadGateway`: the extension misbehaved (redirect, bad `101`).
#[cold]
#[inline(never)]
fn bad_gateway(msg: impl core::fmt::Display) -> ApiError {
    ApiError::from_status(Status::failure(502, "BadGateway", msg.to_string()))
}

/// Upstream `isTokenChar` minus `%`: header-name bytes kept verbatim by
/// `headerKeyEscape`.
const fn is_header_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Upstream `headerKeyEscape`: percent-encodes every byte that is not a
/// header token character (and `%` itself), uppercase hex.
#[must_use]
pub fn header_key_escape(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for b in key.bytes() {
        if is_header_key_char(b) {
            out.push(char::from(b));
        } else {
            let _infallible = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The front-proxy identity header names (`requestheader-username-headers`,
/// `-group-headers`, `-uid-headers`, `-extra-headers-prefix`), lower-cased.
///
/// [`Self::strip`] removes every configured name / prefix **and** every
/// `X-Remote-*` header (the whole prefix, not only the default names); [`Self::stamp`] emits the identity under the
/// first configured name of each list (what extension servers read from
/// the published `extension-apiserver-authentication` ConfigMap).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityHeaders {
    user: Vec<HeaderName>,
    group: Vec<HeaderName>,
    uid: Vec<HeaderName>,
    extra_prefix: Vec<String>,
}

impl Default for IdentityHeaders {
    fn default() -> Self {
        Self {
            user: vec![HeaderName::from_static("x-remote-user")],
            group: vec![HeaderName::from_static("x-remote-group")],
            uid: vec![HeaderName::from_static("x-remote-uid")],
            extra_prefix: vec!["x-remote-extra-".to_owned()],
        }
    }
}

fn header_names(names: &[String], default: &'static str) -> Vec<HeaderName> {
    let mut out: Vec<HeaderName> = names
        .iter()
        .filter_map(|n| HeaderName::from_bytes(n.trim().to_ascii_lowercase().as_bytes()).ok())
        .collect();
    if out.is_empty() {
        out.push(HeaderName::from_static(default));
    }
    out.dedup();
    out
}

impl IdentityHeaders {
    /// The configured names (invalid names are skipped; an empty list falls
    /// back to the default `X-Remote-*` name).
    #[must_use]
    pub fn new(user: &[String], group: &[String], uid: &[String], extra_prefix: &[String]) -> Self {
        let mut extra: Vec<String> = extra_prefix
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        if extra.is_empty() {
            extra.push("x-remote-extra-".to_owned());
        }
        extra.dedup();
        Self {
            user: header_names(user, "x-remote-user"),
            group: header_names(group, "x-remote-group"),
            uid: header_names(uid, "x-remote-uid"),
            extra_prefix: extra,
        }
    }

    /// `name` (lower-cased, as [`HeaderName`] stores it) is an identity
    /// header: a configured name or prefix, or ANY `x-remote-*` header — the
    /// whole default namespace is reserved for the front proxy, so a
    /// caller-supplied `X-Remote-Review-Marker` (or a header an extension
    /// configured later) can never cross the trust boundary.
    fn is_identity(&self, name: &str) -> bool {
        name.starts_with(RESERVED_PREFIX)
            || self
                .user
                .iter()
                .chain(&self.group)
                .chain(&self.uid)
                .any(|h| h.as_str() == name)
            || self
                .extra_prefix
                .iter()
                .any(|p| name.starts_with(p.as_str()))
    }

    /// Removes every identity header (configured names and prefixes, and
    /// every `X-Remote-*` header), case-insensitively.
    pub fn strip(&self, h: &mut HeaderMap) {
        let names: Vec<HeaderName> = h
            .keys()
            .filter(|k| self.is_identity(k.as_str()))
            .cloned()
            .collect();
        for n in names {
            h.remove(n);
        }
    }

    /// Upstream `SetAuthProxyHeaders`: strips any inbound identity header and
    /// stamps `identity`. Values that are not valid header values are
    /// skipped.
    pub fn stamp(&self, h: &mut HeaderMap, identity: &Identity) {
        self.strip(h);
        if let (Some(n), Ok(v)) = (self.user.first(), HeaderValue::from_str(&identity.username)) {
            h.insert(n.clone(), v);
        }
        if !identity.uid.is_empty() {
            if let (Some(n), Ok(v)) = (self.uid.first(), HeaderValue::from_str(&identity.uid)) {
                h.insert(n.clone(), v);
            }
        }
        if let Some(n) = self.group.first() {
            for g in &identity.groups {
                if let Ok(v) = HeaderValue::from_str(g) {
                    h.append(n.clone(), v);
                }
            }
        }
        let prefix = self
            .extra_prefix
            .first()
            .map_or("x-remote-extra-", String::as_str);
        for (k, vals) in &identity.extra {
            let name = format!("{prefix}{}", header_key_escape(k)).to_ascii_lowercase();
            let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            for v in vals {
                if let Ok(v) = HeaderValue::from_str(v) {
                    h.append(name.clone(), v);
                }
            }
        }
    }
}

/// Upstream `SetAuthProxyHeaders` with the default `X-Remote-*` names.
pub fn set_auth_proxy_headers(h: &mut HeaderMap, identity: &Identity) {
    IdentityHeaders::default().stamp(h, identity);
}

/// The authorization attributes of one aggregated request (upstream
/// `RequestInfoFactory`, computed by [`rk_wire::parse_request`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestAttrs {
    /// Kubernetes verb.
    pub verb: String,
    /// Resource request (vs. a non-resource path).
    pub resource_request: bool,
    /// API group.
    pub api_group: String,
    /// API version (`""` for non-resource requests).
    pub api_version: String,
    /// Namespace.
    pub namespace: String,
    /// Resource.
    pub resource: String,
    /// Subresource.
    pub subresource: String,
    /// Object name.
    pub name: String,
    /// The decoded, validated request path.
    pub path: String,
    /// Raw `fieldSelector` for selector-bearing verbs (`list`, `watch`,
    /// `deletecollection` without verb-via-path prefix).
    pub field_selector: String,
    /// Raw `labelSelector` for selector-bearing verbs (`list`, `watch`,
    /// `deletecollection` without verb-via-path prefix).
    pub label_selector: String,
    /// A discovery document request (`/apis/<group>/<version>`).
    pub discovery: bool,
    /// Long-running (upstream `BasicLongRunningRequestCheck`: `watch` /
    /// `proxy` verbs, `attach` / `exec` / `proxy` / `log` / `portforward`
    /// subresources): exempt from APF seats and the response-header timeout.
    pub long_running: bool,
}

/// Parses `/apis/<group>/<version>[/…]` (path and query) into
/// authorization attributes; an unroutable path yields the bare method.
#[must_use]
pub fn request_attrs(method: &str, path: &str, query: Option<&str>) -> RequestAttrs {
    let target = query.map_or_else(|| path.to_owned(), |q| format!("{path}?{q}"));
    request_attrs_of(method, &target).unwrap_or_else(|_| RequestAttrs {
        verb: rk_wire::non_resource_verb(method).into_owned(),
        path: path.to_owned(),
        ..RequestAttrs::default()
    })
}

/// Go `url.PathUnescape` for aggregation prefix matching and attribute
/// derivation (`kube-aggregator/pkg/apiserver/apiserver.go:577-578`): decodes
/// `%XX` escapes (including `%2F` -> `/`), rejecting malformed escapes, NUL
/// bytes, or invalid UTF-8.
pub(crate) fn unescape_path_for_prefix<'a>(raw: &'a str, out: &'a mut Vec<u8>) -> Option<&'a str> {
    if !raw.contains('%') {
        return (!raw.as_bytes().contains(&0)).then_some(raw);
    }
    out.clear();
    out.reserve(raw.len());
    let b = raw.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let byte = if c == b'%' {
            let h = char::from(*b.get(i + 1)?).to_digit(16)?;
            let l = char::from(*b.get(i + 2)?).to_digit(16)?;
            i += 3;
            u8::try_from((h << 4) | l).ok()?
        } else {
            i += 1;
            c
        };
        if byte == 0 {
            return None;
        }
        out.push(byte);
    }
    core::str::from_utf8(out).ok()
}

/// [`request_attrs`] of a raw request target (`/path?query`), via the
/// exact [`rk_wire::parse_request_allow_dots`] router +
/// [`crate::auth::request_target_from_http_method`] derivation of local
/// requests (upstream `requestinfo.go:127-274` + `filters/authorization.go:113-149`).
/// Query options the router cannot convert are the extension's to reject; a
/// path that does not route is a `400`.
pub fn request_attrs_of(method: &str, target: &str) -> ApiResult<RequestAttrs> {
    let m = rk_wire::Method::parse(method);
    let no_frag = target.split_once('#').map_or(target, |(t, _)| t);
    let mut scratch = UrlScratch::new();
    let mut unescaped_buf = Vec::new();
    let info = match rk_wire::parse_request_allow_dots(m, no_frag, &mut scratch) {
        Ok(i) => i,
        Err(e) if e.kind() == rk_wire::WireErrorKind::UnroutablePath => {
            // Upstream `RequestInfoFactory.NewRequestInfo` (`requestinfo.go:135`)
            // splits the once-decoded `req.URL.Path` and reads query parameters
            // from the original `req.URL.RawQuery` separately — never re-parsing
            // the decoded path as a raw target (where an escaped `%3F` in an
            // object name would become a `?` query delimiter and truncate the
            // authorized name).
            let (raw_path, raw_q) = no_frag
                .split_once('?')
                .map_or((no_frag, None), |(p, q)| (p, Some(q)));
            let decoded = unescape_path_for_prefix(raw_path, &mut unescaped_buf)
                .ok_or_else(|| ApiError::wire(&e))?;
            return attrs_from_decoded_path(method, m, decoded, raw_q);
        }
        Err(_) => {
            let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
            scratch.reset();
            rk_wire::parse_request_allow_dots(m, raw_path, &mut scratch)
                .map_err(|e| ApiError::wire(&e))?
        }
    };
    let discovery = info.kind == RequestKind::Discovery && !info.api_version.is_empty();
    let t = crate::auth::request_target_from_http_method(method, target);
    let long_running = matches!(t.verb.as_str(), "watch" | "proxy")
        || (t.resource_request
            && matches!(
                t.subresource.as_str(),
                "attach" | "exec" | "proxy" | "log" | "portforward"
            ));
    Ok(RequestAttrs {
        resource_request: t.resource_request,
        api_group: t.api_group,
        api_version: t.api_version,
        namespace: t.namespace,
        resource: t.resource,
        subresource: t.subresource,
        name: t.name,
        path: t.path,
        field_selector: t.field_selector,
        label_selector: t.label_selector,
        discovery,
        long_running,
        verb: t.verb,
    })
}

/// Derives authorization attributes from a once-decoded path and the original
/// raw query string as separate inputs, mirroring upstream
/// `RequestInfoFactory.NewRequestInfo` (`requestinfo.go:127-258`).
///
/// Unlike re-parsing `decoded + "?" + raw_q`, splitting `decoded` strictly on
/// `'/'` preserves escaped delimiters such as `%3F` (`?`) and `%23` (`#`)
/// inside resource names so the authorized name matches the forwarded request.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn attrs_from_decoded_path(
    method: &str,
    m: rk_wire::Method,
    decoded_path: &str,
    raw_q: Option<&str>,
) -> ApiResult<RequestAttrs> {
    let parts: Vec<&str> = decoded_path.split('/').filter(|s| !s.is_empty()).collect();
    let non_resource = |discovery: bool| RequestAttrs {
        resource_request: false,
        path: decoded_path.to_owned(),
        discovery,
        long_running: false,
        verb: rk_wire::non_resource_verb(method).into_owned(),
        ..RequestAttrs::default()
    };
    if parts.len() < 3 {
        let discovery = matches!(parts.as_slice(), ["api", _]);
        return Ok(non_resource(discovery));
    }
    let Some(&api_prefix) = parts.first() else {
        return Ok(non_resource(false));
    };
    if api_prefix != "api" && api_prefix != "apis" {
        return Ok(non_resource(false));
    }
    let mut rest = parts.get(1..).unwrap_or_default();
    let api_group = if api_prefix == "apis" {
        if rest.len() < 3 {
            return Ok(non_resource(rest.len() == 2));
        }
        let g = rest.first().copied().unwrap_or("");
        rest = rest.get(1..).unwrap_or_default();
        g
    } else {
        ""
    };
    let api_version = rest.first().copied().unwrap_or("");
    rest = rest.get(1..).unwrap_or_default();

    let mut verb = if matches!(rest.first().copied(), Some("proxy" | "watch")) {
        if rest.len() < 2 {
            return Err(ApiError::bad_request(format!(
                "unable to determine kind and namespace from url, {decoded_path}"
            )));
        }
        let v = rest.first().copied().unwrap_or("").to_owned();
        rest = rest.get(1..).unwrap_or_default();
        v
    } else {
        match m {
            rk_wire::Method::Post => "create",
            rk_wire::Method::Get | rk_wire::Method::Head => "get",
            rk_wire::Method::Put => "update",
            rk_wire::Method::Patch => "patch",
            rk_wire::Method::Delete => "delete",
            _ => "",
        }
        .to_owned()
    };

    let namespace = if rest.first().copied() == Some("namespaces") {
        let ns = rest.get(1).copied().unwrap_or("");
        if rest.len() > 2 && !matches!(rest.get(2).copied(), Some("status" | "finalize")) {
            rest = rest.get(2..).unwrap_or_default();
        }
        ns
    } else {
        ""
    };

    let resource = rest.first().copied().unwrap_or("");
    let mut name = rest.get(1).copied().unwrap_or("").to_owned();
    let subresource = if rest.len() >= 3 && verb != "proxy" {
        rest.get(2).copied().unwrap_or("")
    } else {
        ""
    };

    if name.is_empty() && verb == "get" {
        let is_watch = raw_q.is_some_and(crate::rest::query_routes_watch);
        verb = if is_watch { "watch" } else { "list" }.to_owned();
        if let Some(q) = raw_q {
            let mut qscratch = UrlScratch::new();
            let qtarget = format!("/api/v1/pods?{q}");
            if let Ok(qi) = rk_wire::parse_request(rk_wire::Method::Get, &qtarget, &mut qscratch) {
                if let Some(fs_name) = qi.query.field_selector_name() {
                    name = fs_name.into_owned();
                }
            }
        }
    } else if name.is_empty() && verb == "delete" {
        verb = "deletecollection".to_owned();
    }

    let (field_selector, label_selector) =
        crate::auth::extract_request_selectors(decoded_path, &verb, raw_q);
    let long_running = matches!(verb.as_str(), "watch" | "proxy")
        || matches!(
            subresource,
            "attach" | "exec" | "proxy" | "log" | "portforward"
        );
    Ok(RequestAttrs {
        resource_request: true,
        api_group: api_group.to_owned(),
        api_version: api_version.to_owned(),
        namespace: namespace.to_owned(),
        resource: resource.to_owned(),
        subresource: subresource.to_owned(),
        name,
        path: decoded_path.to_owned(),
        field_selector,
        label_selector,
        discovery: false,
        long_running,
        verb,
    })
}

/// Authorizes `attrs` for `identity` after refreshing a dirty RBAC
/// snapshot (fails closed `503` when it cannot be refreshed).
pub(crate) async fn authorize<S>(
    pipeline: &ApiPipeline<S>,
    identity: &Identity,
    attrs: &RequestAttrs,
) -> ApiResult<()>
where
    S: KvStore,
    S::Watch: 'static,
{
    pipeline.ensure_rbac_fresh().await?;
    check(
        &*pipeline.authz,
        &AuthzAttributes {
            identity,
            verb: &attrs.verb,
            resource_request: attrs.resource_request,
            api_group: &attrs.api_group,
            api_version: &attrs.api_version,
            resource: &attrs.resource,
            subresource: &attrs.subresource,
            namespace: &attrs.namespace,
            name: &attrs.name,
            path: &attrs.path,
            field_selector: &attrs.field_selector,
            label_selector: &attrs.label_selector,
        },
    )
}

/// Whether the request asks for an HTTP/1.1 upgrade.
pub(crate) fn wants_upgrade(h: &HeaderMap) -> bool {
    h.contains_key(header::UPGRADE)
        && tokens(h, &header::CONNECTION)
            .iter()
            .any(|t| t.eq_ignore_ascii_case("upgrade"))
}

/// The `Upgrade` protocol of a `101` when it is one the client requested.
fn accepted_upgrade(requested: Option<&HeaderValue>, resp: &HeaderMap) -> Option<HeaderValue> {
    let got = resp.get(header::UPGRADE)?;
    let got_s = got.to_str().ok()?.trim();
    let connection_upgrade = tokens(resp, &header::CONNECTION)
        .iter()
        .any(|t| t.eq_ignore_ascii_case("upgrade"));
    let asked = requested?.to_str().ok()?;
    (connection_upgrade
        && !got_s.is_empty()
        && asked
            .split(',')
            .any(|p| p.trim().eq_ignore_ascii_case(got_s)))
    .then(|| got.clone())
}

/// Answers an accepted `101`: drops the upstream's `Connection`-nominated
/// and hop-by-hop fields, states exactly the accepted upgrade, and splices
/// both upgraded connections (until either ends or the server stops).
fn splice_upgrade(
    mut resp: Response<Incoming>,
    client_upgrade: hyper::upgrade::OnUpgrade,
    proto: HeaderValue,
    guard: crate::node_proxy::transport::ConnGuard,
    mut stop: watch::Receiver<Option<Instant>>,
) -> Response<ResBody> {
    let upstream_upgrade = hyper::upgrade::on(&mut resp);
    let mut out = Response::new(ResBody::Empty);
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let mut h = resp.headers().clone();
    strip_hop_by_hop(&mut h);
    h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(header::UPGRADE, proto);
    *out.headers_mut() = h;
    tokio::spawn(async move {
        let _guard = guard;
        let (Ok(a), Ok(b)) = tokio::join!(client_upgrade, upstream_upgrade) else {
            return;
        };
        let mut a = TokioIo::new(a);
        let mut b = TokioIo::new(b);
        tokio::select! {
            _done = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
            _stopped = stop.wait_for(Option::is_some) => {}
        }
    });
    out
}

/// Proxies `req` (already authenticated as `identity`, its attributes
/// parsed as `attrs`) to the extension API server of `route`.
pub(crate) async fn serve<S>(
    pipeline: &ApiPipeline<S>,
    route: Arc<Route>,
    identity: &Identity,
    attrs: &RequestAttrs,
    mut req: Request<Incoming>,
    stop: watch::Receiver<Option<Instant>>,
) -> ApiResult<Response<ResBody>>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    authorize(pipeline, identity, attrs).await?;
    let Some(st) = pipeline.aggregation_state() else {
        return Err(service_unavailable("aggregation is disabled"));
    };
    let cfg = &st.cfg;
    let (tls_cfg, server_name) = match (&route.tls, &route.server_name, &route.broken) {
        (Some(t), Some(n), None) => (t, n),
        (_, _, Some(why)) => {
            return Err(service_unavailable(format_args!(
                "service unavailable: {why}"
            )));
        }
        _ => return Err(service_unavailable("service unavailable")),
    };
    if !route.available {
        return Err(service_unavailable("service unavailable"));
    }
    let Ok(permit) = Arc::clone(&st.inflight).try_acquire_owned() else {
        return Err(too_many_requests(cfg.max_in_flight));
    };
    let targets = pipeline
        .resolve_api_service(&route.service)
        .await
        .map_err(|u| service_unavailable(format_args!("service unavailable: {}", u.message)))?;
    let upgrade = wants_upgrade(req.headers());
    let tls = if upgrade {
        Arc::clone(&tls_cfg.h1)
    } else {
        Arc::clone(&tls_cfg.any)
    };
    let mut up: Upstream = Box::pin(client::connect_any(
        &targets,
        st.next_start(),
        server_name,
        &tls,
        cfg.dial_timeout,
    ))
    .await
    .map_err(|e| service_unavailable(format_args!("error trying to reach service: {e}")))?;
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let upgrade_token = req.headers().get(header::UPGRADE).cloned();
    let (mut parts, body) = req.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    strip_credentials(&mut parts.headers);
    st.headers.stamp(&mut parts.headers, identity);
    if let (true, Some(tok)) = (upgrade && !up.is_h2(), upgrade_token.clone()) {
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        parts.headers.insert(header::UPGRADE, tok);
    }
    parts.version = http::Version::HTTP_11;
    let body = body.map_err(BoxError::from).boxed();
    let sent = up.send(Request::from_parts(parts, body));
    // Response headers are always bounded — an upgrade handshake included:
    // its `101` must arrive in time (only the spliced stream after it is
    // unbounded), and an extension ignoring the `Upgrade` is a plain
    // request. Only long-running requests that are not upgrades (watches,
    // `proxy`, streamed `log`) may wait for their headers. A discovery
    // request is bounded by the discovery timeout — and, as an upgrade, by
    // the response-header timeout too: an upgrade's headers never wait
    // longer than `response_header_timeout`.
    let header_timeout = if attrs.discovery && upgrade {
        Some(cfg.discovery_timeout.min(cfg.response_header_timeout))
    } else if attrs.discovery {
        Some(cfg.discovery_timeout)
    } else if attrs.long_running && !upgrade {
        None
    } else {
        Some(cfg.response_header_timeout)
    };
    let resp = match header_timeout {
        Some(t) => tokio::time::timeout(t, sent).await.map_err(|_elapsed| {
            gateway_timeout(format_args!(
                "the extension API server did not answer within {t:?}"
            ))
        })?,
        None => sent.await,
    }
    .map_err(|e| service_unavailable(format_args!("error trying to reach service: {e}")))?;
    let guard = up.guard.with_permit(permit);
    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let (Some(client_upgrade), Some(proto)) = (
            client_upgrade,
            accepted_upgrade(upgrade_token.as_ref(), resp.headers()),
        ) else {
            return Err(bad_gateway(
                "extension API server switched protocols without an accepted upgrade request",
            ));
        };
        return Ok(splice_upgrade(resp, client_upgrade, proto, guard, stop));
    }
    if cfg.reject_forwarding_redirects
        && resp.status().is_redirection()
        && resp.headers().contains_key(header::LOCATION)
    {
        return Err(bad_gateway(
            "the backend attempted to redirect this request, which is not permitted",
        ));
    }
    let (mut rparts, rbody) = resp.into_parts();
    strip_hop_by_hop(&mut rparts.headers);
    if attrs.discovery {
        // Bounded like the controller's discovery fetches.
        let body = tokio::time::timeout(
            cfg.discovery_timeout,
            client::read_limited(rbody, super::MAX_DOCUMENT_BYTES),
        )
        .await
        .map_err(|_elapsed| gateway_timeout("discovery document read timed out"))?
        .map_err(|e| service_unavailable(format_args!("invalid discovery response: {e}")))?;
        drop(guard);
        rparts.headers.remove(header::CONTENT_LENGTH);
        let mut out = Response::new(ResBody::Full(Some(body)));
        *out.status_mut() = rparts.status;
        *out.headers_mut() = rparts.headers;
        return Ok(out);
    }
    let mut out = Response::new(ResBody::Proxied(ProxyBody::new(rbody, guard)));
    *out.status_mut() = rparts.status;
    *out.headers_mut() = rparts.headers;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P1-1: a dirty RBAC snapshot is refreshed before an aggregated request
    /// is authorized — a grant revoked behind the snapshot's back is never
    /// honoured.
    #[tokio::test]
    async fn proxy_authorization_refreshes_a_dirty_rbac_snapshot() {
        use rk_api_core::Namespace;
        use rk_api_meta::{DeleteOptions, ObjectMeta};
        use rk_api_rbac::{PolicyRule, Role, RoleBinding, RoleRef, Subject};
        use rk_authz::{AuthorizerChain, RbacAuthorizer, RbacObjectCache, SnapshotStore};
        use rk_mvcc_cacher::MvccCacher;

        use crate::auth_review::tests::TestRbac;
        use crate::pipeline::WriteOpts;

        let kv = MvccCacher::new();
        let snaps = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&snaps)));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).unwrap();
        let pipe = ApiPipeline::new(kv.clone())
            .with_authorizer(TestRbac(chain))
            .with_rbac_snapshot_store(snaps);
        // Writes through a second pipeline over the same store never reach
        // `pipe`'s snapshot (a revocation it has not observed yet).
        let side = ApiPipeline::new(kv);
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
        let w = WriteOpts::new(&admin, false);
        let meta = |name: &str, ns: &str| ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        };
        Box::pin(pipe.create::<Namespace>(
            "",
            Namespace {
                metadata: meta("demo", ""),
                ..Namespace::default()
            },
            &w,
        ))
        .await
        .unwrap();
        Box::pin(pipe.create::<Role>(
            "demo",
            Role {
                metadata: meta("flunder-reader", "demo"),
                rules: Some(vec![PolicyRule {
                    verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                    api_groups: vec!["wardle.example.com".to_owned()],
                    resources: vec!["flunders".to_owned()],
                    ..PolicyRule::default()
                }]),
                ..Role::default()
            },
            &w,
        ))
        .await
        .unwrap();
        Box::pin(pipe.create::<RoleBinding>(
            "demo",
            RoleBinding {
                metadata: meta("alice-reads", "demo"),
                subjects: vec![Subject {
                    kind: "User".to_owned(),
                    name: "alice".to_owned(),
                    namespace: String::new(),
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                }],
                role_ref: RoleRef {
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    kind: "Role".to_owned(),
                    name: "flunder-reader".to_owned(),
                },
                ..RoleBinding::default()
            },
            &w,
        ))
        .await
        .unwrap();
        let alice = Identity::new("alice").with_group("system:authenticated");
        let attrs = request_attrs_of(
            "GET",
            "/apis/wardle.example.com/v1alpha1/namespaces/demo/flunders",
        )
        .unwrap();
        authorize(&pipe, &alice, &attrs).await.unwrap();

        // Revoke behind the snapshot's back, then an RBAC write whose
        // outcome is unknown marks the snapshot dirty.
        Box::pin(side.delete::<RoleBinding>(
            "demo",
            "alice-reads",
            &DeleteOptions::default(),
            &WriteOpts::new(&admin, false),
        ))
        .await
        .unwrap();
        drop(pipe.begin_rbac_write::<RoleBinding>());
        assert!(pipe.rbac_is_dirty());
        // The stale snapshot alone would still allow the request ...
        let stale = check(
            &*pipe.authz,
            &AuthzAttributes {
                identity: &alice,
                verb: &attrs.verb,
                resource_request: attrs.resource_request,
                api_group: &attrs.api_group,
                api_version: &attrs.api_version,
                resource: &attrs.resource,
                subresource: &attrs.subresource,
                namespace: &attrs.namespace,
                name: &attrs.name,
                path: &attrs.path,
                field_selector: &attrs.field_selector,
                label_selector: &attrs.label_selector,
            },
        );
        assert!(stale.is_ok(), "the snapshot must be stale for this test");
        // ... but the proxy refreshes it first: the revocation is enforced.
        let e = authorize(&pipe, &alice, &attrs).await.unwrap_err();
        assert_eq!(e.code(), 403, "{e:?}");
        assert!(!pipe.rbac_is_dirty());
    }

    #[test]
    fn escapes_extra_keys_like_upstream() {
        assert_eq!(header_key_escape("scopes"), "scopes");
        assert_eq!(
            header_key_escape("example.org/foo bar%"),
            "example.org%2Ffoo%20bar%25"
        );
        assert_eq!(header_key_escape("é"), "%C3%A9");
    }

    #[test]
    fn stamps_identity_and_strips_spoofed_headers() {
        let mut h = HeaderMap::new();
        h.insert("x-remote-user", HeaderValue::from_static("root"));
        h.append("X-Remote-Group", HeaderValue::from_static("system:masters"));
        h.insert("x-remote-extra-evil", HeaderValue::from_static("1"));
        h.insert("x-remote-uid", HeaderValue::from_static("0"));
        let mut id = Identity::new("alice");
        id.groups = vec!["dev".into(), "system:authenticated".into()];
        id.extra
            .insert("example.org/scopes".into(), vec!["a b".into(), "c".into()]);
        set_auth_proxy_headers(&mut h, &id);
        assert_eq!(h.get("x-remote-user").unwrap(), "alice");
        let groups: Vec<_> = h.get_all("x-remote-group").iter().collect();
        assert_eq!(groups, ["dev", "system:authenticated"]);
        assert!(h.get("x-remote-uid").is_none());
        assert!(h.get("x-remote-extra-evil").is_none());
        let extra: Vec<_> = h
            .get_all("x-remote-extra-example.org%2fscopes")
            .iter()
            .collect();
        assert_eq!(extra, ["a b", "c"]);
    }

    /// Astra R1 P1-4: every caller-supplied `X-Remote-*` header is
    /// stripped (any case, any suffix), not only the default names and the
    /// extra prefix; unrelated headers pass.
    #[test]
    fn every_x_remote_header_is_stripped() {
        for ih in [
            IdentityHeaders::default(),
            IdentityHeaders::new(
                &["X-Custom-User".into()],
                &["X-Custom-Group".into()],
                &[],
                &["X-Custom-Extra-".into()],
            ),
        ] {
            let mut h = HeaderMap::new();
            h.insert("X-Remote-Review-Marker", HeaderValue::from_static("1"));
            h.insert("x-REMOTE-anything", HeaderValue::from_static("1"));
            h.insert("x-remote-", HeaderValue::from_static("1"));
            h.insert("x-remote-user-alt", HeaderValue::from_static("root"));
            h.insert("x-remotely", HeaderValue::from_static("kept"));
            h.insert("x-review-marker", HeaderValue::from_static("kept"));
            ih.stamp(&mut h, &Identity::new("alice"));
            let left: Vec<&str> = h
                .keys()
                .map(HeaderName::as_str)
                .filter(|k| k.starts_with("x-remote"))
                .collect();
            // Only what was stamped (default naming: `x-remote-user`).
            assert!(
                left.iter()
                    .all(|k| *k == "x-remote-user" || *k == "x-remotely"),
                "{left:?}"
            );
            assert!(h.get("x-remote-review-marker").is_none());
            assert!(h.get("x-remote-anything").is_none());
            assert!(h.get("x-remote-").is_none());
            assert!(h.get("x-remote-user-alt").is_none());
            assert_eq!(h.get("x-remotely").unwrap(), "kept");
            assert_eq!(h.get("x-review-marker").unwrap(), "kept");
        }
    }

    #[test]
    fn configured_identity_headers_are_stripped_and_stamped() {
        let ih = IdentityHeaders::new(
            &["X-Custom-User".into()],
            &["X-Custom-Group".into()],
            &["X-Custom-Uid".into()],
            &["X-Custom-Extra-".into()],
        );
        let mut h = HeaderMap::new();
        h.insert("x-custom-user", HeaderValue::from_static("root"));
        h.insert("X-CUSTOM-GROUP", HeaderValue::from_static("system:masters"));
        h.insert("x-custom-uid", HeaderValue::from_static("0"));
        h.insert("x-custom-extra-scopes", HeaderValue::from_static("admin"));
        // The defaults are stripped too, whatever is configured.
        h.insert("x-remote-user", HeaderValue::from_static("root"));
        h.insert("x-remote-extra-evil", HeaderValue::from_static("1"));
        let mut id = Identity::new("alice");
        id.groups = vec!["dev".into()];
        ih.stamp(&mut h, &id);
        assert_eq!(h.get("x-custom-user").unwrap(), "alice");
        let groups: Vec<_> = h.get_all("x-custom-group").iter().collect();
        assert_eq!(groups, ["dev"]);
        assert!(h.get("x-custom-uid").is_none());
        assert!(h.get("x-custom-extra-scopes").is_none());
        assert!(h.get("x-remote-user").is_none());
        assert!(h.get("x-remote-extra-evil").is_none());
    }

    #[test]
    fn attributes_follow_the_wire_router() {
        // A named GET with `watch=true` stays a `get` (upstream
        // `NewRequestInfo` only re-routes nameless GETs).
        let a = request_attrs(
            "GET",
            "/apis/w.io/v1/namespaces/ns/flunders/f1",
            Some("watch=true"),
        );
        assert_eq!((a.verb.as_str(), a.name.as_str()), ("get", "f1"));
        // First value wins (`url.Values.Get`), never "any value".
        let a = request_attrs("GET", "/apis/w.io/v1/flunders", Some("watch=0&watch=true"));
        assert_eq!(a.verb, "list");
        let a = request_attrs("GET", "/apis/w.io/v1/flunders", Some("watch=TRUE&watch=0"));
        assert_eq!(a.verb, "watch");
        assert!(a.long_running);
        // `metadata.name` field selectors name the object.
        let a = request_attrs(
            "GET",
            "/apis/w.io/v1/namespaces/ns/flunders",
            Some("fieldSelector=metadata.name%3Df2"),
        );
        assert_eq!((a.verb.as_str(), a.name.as_str()), ("list", "f2"));
        // Percent-decoded like local requests.
        let a = request_attrs("GET", "/apis/w.io/v%31/namespaces/n%73/flunders", None);
        assert_eq!(
            (a.namespace.as_str(), a.resource.as_str()),
            ("ns", "flunders")
        );
        assert_eq!(a.path, "/apis/w.io/v1/namespaces/ns/flunders");
        // Legacy proxy verb.
        let a = request_attrs(
            "GET",
            "/apis/w.io/v1/proxy/namespaces/ns/flunders/f1/x",
            None,
        );
        assert_eq!(a.verb, "proxy");
        assert!(a.long_running);
        // An invalid list option still routes (the extension rejects it).
        let a = request_attrs("GET", "/apis/w.io/v1/flunders", Some("limit=bad&watch=1"));
        assert_eq!(a.verb, "watch");
        let a = request_attrs("GET", "/apis/w.io/v1", None);
        assert!(a.discovery && !a.resource_request && a.api_group.is_empty());
        assert!(request_attrs_of("GET", "/apis/w.io/v1/watch").is_err());
    }

    #[test]
    fn upgrade_responses_must_name_a_requested_protocol() {
        let asked = HeaderValue::from_static("SPDY/3.1, v5.channel.k8s.io");
        let mut h = HeaderMap::new();
        h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(
            header::UPGRADE,
            HeaderValue::from_static("v5.channel.k8s.io"),
        );
        assert!(accepted_upgrade(Some(&asked), &h).is_some());
        h.insert(header::UPGRADE, HeaderValue::from_static("h2c"));
        assert!(accepted_upgrade(Some(&asked), &h).is_none());
        h.insert(header::UPGRADE, HeaderValue::from_static("SPDY/3.1"));
        h.remove(header::CONNECTION);
        assert!(accepted_upgrade(Some(&asked), &h).is_none());
        assert!(accepted_upgrade(None, &h).is_none());
    }

    #[test]
    fn request_info_attributes() {
        let a = request_attrs("GET", "/apis/wardle.example.com/v1alpha1", None);
        assert!(!a.resource_request);
        assert_eq!(a.verb, "get");
        let a = request_attrs(
            "GET",
            "/apis/wardle.example.com/v1alpha1/namespaces/ns/flunders",
            Some("watch=true"),
        );
        assert_eq!(
            (a.verb.as_str(), a.namespace.as_str(), a.resource.as_str()),
            ("watch", "ns", "flunders")
        );
        let a = request_attrs(
            "PUT",
            "/apis/wardle.example.com/v1alpha1/namespaces/ns/flunders/f1/status",
            None,
        );
        assert_eq!(
            (a.verb.as_str(), a.name.as_str(), a.subresource.as_str()),
            ("update", "f1", "status")
        );
        let a = request_attrs("DELETE", "/apis/g.io/v1/fischers", None);
        assert_eq!(a.verb, "deletecollection");
        // Upstream `NewRequestInfo`: `/namespaces/<ns>` is the namespace
        // object itself, within its own namespace.
        let a = request_attrs("GET", "/apis/g.io/v1/namespaces/ns", None);
        assert_eq!(
            (a.resource.as_str(), a.name.as_str(), a.namespace.as_str()),
            ("namespaces", "ns", "ns")
        );
        let a = request_attrs("GET", "/apis/g.io/v1/watch/namespaces/ns/x", None);
        assert_eq!(a.verb, "watch");
    }

    #[tokio::test]
    async fn proxy_authorizer_receives_api_version_and_selectors() {
        use std::sync::{Arc, Mutex};
        type CapturedAttrs = (String, String, String, String);
        struct Capture(Arc<Mutex<Vec<CapturedAttrs>>>);
        impl crate::auth::Authorizer for Capture {
            fn authorize(&self, a: &AuthzAttributes<'_>) -> crate::auth::Decision {
                self.0.lock().unwrap().push((
                    a.verb.to_owned(),
                    a.api_version.to_owned(),
                    a.label_selector.to_owned(),
                    a.field_selector.to_owned(),
                ));
                if a.api_version == "v1alpha1" && a.label_selector == "app=web" {
                    crate::auth::Decision::Allow
                } else {
                    crate::auth::Decision::Deny("missing version or selector".to_owned())
                }
            }
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        let pipe = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new())
            .with_authorizer(Capture(Arc::clone(&seen)));
        let attrs = request_attrs_of(
            "GET",
            "/apis/wardle.example.com/v1alpha1/flunders?labelSelector=app%3Dweb&fieldSelector=metadata.name%3Df1",
        )
        .unwrap();
        assert_eq!(attrs.api_version, "v1alpha1");
        assert_eq!(attrs.label_selector, "app=web");
        assert_eq!(attrs.field_selector, "metadata.name=f1");
        authorize(&pipe, &Identity::new("alice"), &attrs)
            .await
            .expect("proxy authorizer must receive apiVersion and selectors");
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.as_slice(),
            &[(
                "list".to_owned(),
                "v1alpha1".to_owned(),
                "app=web".to_owned(),
                "metadata.name=f1".to_owned(),
            )]
        );
    }
}
