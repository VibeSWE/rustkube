//! Upgrade-aware connect subresources (build-graph node
//! `rk-apiserver-node-proxy`): `pods/log`, `pods/exec`, `pods/attach`,
//! `pods/portforward` and `pods|services|nodes/proxy`.
//!
//! Request flow (every step completes before the next one starts; nothing
//! is read from storage, admitted or dialed for a request an earlier step
//! refused):
//!
//! 1. **Authorize** ([`route`]): the method verb (`requestinfo.go`) on
//!    `<resource>/<subresource>` with the raw `{[scheme:]name[:port]}` name;
//!    `exec` / `attach` / `portforward` additionally require `create`
//!    (`AuthorizePodWebsocketUpgradeCreatePermission`, v1.35+ default), so a
//!    WebSocket `GET` needs both `get` and `create`. Denials are a `403`
//!    `Status` (unauthenticated callers were already rejected with `401` by
//!    the server's authenticator).
//! 2. **Validate** the method (`405`), `dryRun` (refused with `400` on every
//!    connect route, upstream `ConnectResource`, before even the target name
//!    is validated), the HTTP/1.1 upgrade
//!    (`Upgrade: websocket` with `Sec-WebSocket-Version: 13`, a 16-byte key
//!    and a subprotocol offer, or `Upgrade: SPDY/3.1`; a non-upgrade stream
//!    request is a `400`) and decode the options query ([`options`]).
//! 3. **Admit** (every connect route, not `pods/log`): mutating then
//!    validating `CONNECT` admission through the pipeline's configured chain
//!    and plugins, with the decoded options object (`PodExecOptions` with
//!    its `command` / `container` / stream flags, `PodPortForwardOptions`,
//!    `*ProxyOptions` with the `path`, …); whatever a mutating plugin left in
//!    it is what every later step uses.
//! 4. **Resolve** the target from storage ([`target`]): the Pod (`404`),
//!    its container (sole container by default, `400` when ambiguous), its
//!    node (`400` when unscheduled; `pods/log` answers `204`), the Node's
//!    preferred address + `daemonEndpoints.kubeletEndpoint.port` + declared
//!    WebSocket support, or the Service's ready EndpointSlice endpoint backed
//!    by a pod of the namespace. Proxies refuse non-global-unicast
//!    destinations and `spec.hostNetwork` pods unless explicitly allowed.
//! 5. **Dial** ([`transport`]) with bounded connect / TLS / upload-idle /
//!    response-head timeouts: kubelets over mTLS whose serving certificate
//!    must chain to the configured kubelet CA and match the node address (IP
//!    or DNS SAN); any verification failure is a `502` and no request byte is
//!    ever sent. `https:` non-kubelet node ports are verified against the
//!    backend CA bundle; `https:` pods / service endpoints follow upstream
//!    `CreateProxyTransport` ([`EndpointTls`]).
//! 6. **Relay**: logs and proxied responses stream through ([`ProxyBody`],
//!    never buffered — except a proxied `text/html` body, see [`rewrite`];
//!    proxies drop the backend's CORS policy headers). An
//!    upstream `101` is validated strictly (`Connection: Upgrade`, the
//!    `Upgrade` token, `Sec-WebSocket-Accept`, the negotiated subprotocol /
//!    stream protocol) — a stream request the kubelet answers without
//!    switching is a `502` (or the kubelet's error `Status`) — and both
//!    upgraded connections are spliced with bounded buffers, half-close in
//!    both directions and an inactivity deadline; tunnels end with either
//!    side, when idle, or at server shutdown ([`NodeProxy::active_tunnels`]).
//!
//! **Stream translation** ([`translate`], upstream
//! `TranslateStreamCloseWebsocketRequests` / `PortForwardWebsockets`): a
//! kubelet whose Node does not declare `ExtendWebSocketsToKubelet` is only
//! ever spoken to over SPDY/3.1. WebSocket exec / attach (`v5`–`v1`
//! `.channel.k8s.io`) and port-forward (`v4` / `v5.channel.k8s.io` framing
//! or the `SPDY/3.1+portforward.k8s.io` tunnel) clients are then terminated
//! at the API server and bridged onto one SPDY session. The transport is
//! chosen from the Node object **before** the single upstream request is
//! sent, so an exec is never started twice. WebSocket `pods/log`
//! (`binary.k8s.io` / `base64.binary.k8s.io`) is framed at the API server
//! from the kubelet's plain `/containerLogs` stream.
//!
//! **Admitted port allowlists**: a SPDY port-forward client (raw SPDY/3.1
//! or `SPDY/3.1+portforward.k8s.io` over WebSocket) names each port in its
//! stream headers, so with admitted `PodPortForwardOptions.ports` its
//! session is terminated at the API server and only stream pairs for
//! admitted ports reach the kubelet ([`translate::spdy_port_forward`]); the
//! kubelet additionally enforces the forwarded `?port=` list. Channel
//! framings index the admitted list itself.
//!
//! Proxied requests never carry the caller's `Authorization` /
//! `Impersonate-*` / `X-Remote-*` headers or any hop-by-hop field
//! ([`headers`]); proxied paths are cleaned, a bare `…/proxy` `GET` / `HEAD`
//! is redirected to `…/proxy/`, and backend `Location` headers and the URL
//! attributes of `text/html` bodies are rewritten under the proxy prefix
//! ([`rewrite`], upstream proxy `Transport`).

pub mod headers;
pub mod options;
pub mod rewrite;
pub mod route;
pub mod target;
pub mod tls;
pub mod translate;
pub mod transport;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Body as _;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use rk_admission::ConnectOptions;
use rk_api_core::{NodeProxyOptions, PodProxyOptions, ServiceProxyOptions};
use rk_api_meta::Status;
use rk_client_api::Identity;
use rk_store_api::KvStore;
use rk_stream::StreamProtocol;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

pub use route::{ProxyKind, ProxyRoute, SchemeNamePort, split_scheme_name_port, verb_for};
pub use target::KUBELET_WEBSOCKETS_FEATURE;
pub use tls::{EndpointTls, KubeletClientConfig, NodeProxyConfig};
pub use transport::ProxyBody;

use self::headers::UrlRewriter;
use self::options::{LogOptions, PortForwardOptions, Query, StreamOptions};
use self::rewrite::HtmlEncoding;

/// `/containerLogs` query parameter carrying the resolved Pod's UID (see
/// [`target::kubelet_pod_uid`]); same name as the kubelet side's
/// `rk_kubelet_streaming::route::LOG_POD_UID_PARAM`.
pub const LOG_POD_UID_PARAM: &str = "podUID";
use self::route::{is_dns1123_label, is_dns1123_subdomain};
use self::target::{Host, KubeletEndpoint, TargetPort, Upstream, Via};
use self::translate::{LogFraming, PortForwardFraming};
use self::transport::{
    BoxError, ConnGuard, Dialer, ReqBody, TunnelCount, TunnelGuard, bad_gateway,
};
use crate::aggregation::IdentityHeaders;
use crate::auth::{AuthzAttributes, check};
use crate::error::{ApiError, ApiResult, gr};
use crate::kind::types::CertificateSigningRequest;
use crate::pipeline::ApiPipeline;
use crate::registry;
use crate::server::ResBody;

/// `X-Stream-Protocol-Version` (SPDY stream protocol negotiation).
const STREAM_PROTOCOL: &str = "x-stream-protocol-version";
/// Most bytes of a kubelet error body surfaced in a `Status` message.
const MAX_ERROR_BODY: usize = 4096;
/// Largest WebSocket message accepted from (and sent to) a client whose
/// stream is translated at the API server.
pub const MAX_WS_MESSAGE: usize = 1 << 20;

/// The validated upgrade a client asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Upgrade {
    /// RFC 6455 WebSocket (`key` is the client's `Sec-WebSocket-Key`).
    WebSocket { key: String, protocols: Vec<String> },
    /// `SPDY/3.1` (offered `X-Stream-Protocol-Version`s).
    Spdy { protocols: Vec<String> },
}

/// Result of dialing the kubelet over SPDY/3.1: either a validated `101`
/// upgrade or a `4xx`/`5xx` error response from the kubelet to relay verbatim
/// (upstream `apimachinery/pkg/util/proxy/upgradeaware.go:388`).
enum SpdyDial {
    Upgraded(Upgraded, String),
    ErrorResponse(Response<ResBody>),
}

/// The decoded options query of one request (upstream `NewConnectOptions`
/// / `PodLogOptions`).
#[derive(Debug)]
enum Decoded {
    Log(LogOptions),
    Stream(StreamOptions),
    PortForward(PortForwardOptions),
    /// `*ProxyOptions`: the backend path (the URL rest after `…/proxy/`,
    /// canonical Go `URL.Path` seen by `CONNECT` admission and re-encoded via
    /// [`headers::encode_wire_path`] for the outbound backend URL).
    Proxy {
        path: String,
    },
}

impl Decoded {
    fn parse(kind: ProxyKind, q: &Query, route: &ProxyRoute) -> ApiResult<Self> {
        Ok(match kind {
            ProxyKind::PodLog => Self::Log(LogOptions::parse(q, route.target()?.name)?),
            ProxyKind::PodExec => Self::Stream(StreamOptions::parse(q, true)?),
            ProxyKind::PodAttach => Self::Stream(StreamOptions::parse(q, false)?),
            ProxyKind::PodPortForward => Self::PortForward(PortForwardOptions::parse(q)?),
            // Canonical Go `URL.Path` before admission: a validator approving
            // `allowed/../secret` or denying `/reports/v1:summary` sees the
            // exact fully percent-decoded path a Go backend routes on.
            ProxyKind::PodProxy | ProxyKind::ServiceProxy | ProxyKind::NodeProxy => Self::Proxy {
                path: proxy_path(&route.rest)?,
            },
        })
    }

    /// The `CONNECT` admission object of a connect route (`None` for
    /// `pods/log`, which is not admitted).
    fn to_connect(&self, kind: ProxyKind) -> Option<ConnectOptions> {
        Some(match (kind, self) {
            (ProxyKind::PodExec, Self::Stream(o)) => o.to_connect(true),
            (ProxyKind::PodAttach, Self::Stream(o)) => o.to_connect(false),
            (ProxyKind::PodPortForward, Self::PortForward(o)) => o.to_connect(),
            (ProxyKind::PodProxy, Self::Proxy { path: p }) => {
                ConnectOptions::PodProxy(PodProxyOptions {
                    type_meta: options::type_meta("PodProxyOptions"),
                    path: p.clone(),
                })
            }
            (ProxyKind::ServiceProxy, Self::Proxy { path: p }) => {
                ConnectOptions::ServiceProxy(ServiceProxyOptions {
                    type_meta: options::type_meta("ServiceProxyOptions"),
                    path: p.clone(),
                })
            }
            (ProxyKind::NodeProxy, Self::Proxy { path: p }) => {
                ConnectOptions::NodeProxy(NodeProxyOptions {
                    type_meta: options::type_meta("NodeProxyOptions"),
                    path: p.clone(),
                })
            }
            _ => return None,
        })
    }

    /// The admitted (possibly mutated) options, re-validated.
    fn from_connect(o: ConnectOptions) -> ApiResult<Self> {
        Ok(match o {
            o @ (ConnectOptions::PodExec(_) | ConnectOptions::PodAttach(_)) => {
                Self::Stream(StreamOptions::from_connect(o)?)
            }
            o @ ConnectOptions::PodPortForward(_) => {
                Self::PortForward(PortForwardOptions::from_connect(o)?)
            }
            ConnectOptions::PodProxy(PodProxyOptions { path, .. })
            | ConnectOptions::ServiceProxy(ServiceProxyOptions { path, .. })
            | ConnectOptions::NodeProxy(NodeProxyOptions { path, .. }) => Self::Proxy {
                path: proxy_decoded_path(&path)?,
            },
        })
    }
}

/// The canonical decoded `*ProxyOptions.path` of a raw proxied suffix (`""` or
/// `/…`), matching upstream Go `URL.Path` + `handlers/get.go:150-163`:
///
/// * Empty bare root (`…/proxy`) stays `""` so bare-root `301` redirection and
///   admission agree.
/// * Non-empty subpaths preserve their leading `/` (`/reports/v1:summary`,
///   `/reports/today/`, `/`), fully percent-decoded in a single pass and dot-
///   cleaned via [`headers::decode_admission_path`].
fn proxy_path(raw: &str) -> ApiResult<String> {
    if raw
        .bytes()
        .any(|b| b == b'?' || b == b'#' || b.is_ascii_control())
    {
        return Err(ApiError::bad_request(
            "invalid characters in proxy path (literal '?', '#' or a control character)",
        ));
    }
    if raw.is_empty() {
        return Ok(String::new());
    }
    headers::decode_admission_path(&format!("/{raw}"))
}

/// Re-canonicalizes an already-decoded `*ProxyOptions.path` (without double-
/// decoding `%XX`), rejecting literal `?` / `#` / control characters that a
/// mutating plugin could otherwise smuggle into the backend request.
fn proxy_decoded_path(decoded: &str) -> ApiResult<String> {
    if decoded
        .bytes()
        .any(|b| b == b'?' || b == b'#' || b.is_ascii_control())
    {
        return Err(ApiError::bad_request(
            "invalid characters in proxy path (literal '?', '#' or a control character)",
        ));
    }
    if decoded.is_empty() {
        return Ok(String::new());
    }
    Ok(headers::clean_decoded_path(&format!("/{decoded}")))
}

/// Re-canonicalizes admitted `*ProxyOptions` between mutating and
/// validating `CONNECT` admission ([`ApiPipeline::admit_connect`]): a
/// mutator can never hand validators (or the backend) an uncleaned path.
fn canonical_connect(o: &mut ConnectOptions) -> ApiResult<()> {
    if let ConnectOptions::PodProxy(PodProxyOptions { path, .. })
    | ConnectOptions::ServiceProxy(ServiceProxyOptions { path, .. })
    | ConnectOptions::NodeProxy(NodeProxyOptions { path, .. }) = o
    {
        *path = proxy_decoded_path(path)?;
    }
    Ok(())
}

/// Internal header carrying the API-resolved Pod UID on upstream kubelet `/containerLogs`
/// requests so a kubelet whose informer still caches a deleted predecessor Pod rejects the
/// mismatch instead of serving the predecessor's logs.
pub const POD_UID_HEADER: &str = "x-rustkube-pod-uid";

/// A resolved request target.
#[derive(Debug)]
struct Located {
    up: Upstream,
    /// Origin-form upstream path (without query).
    path: String,
    /// Origin-form upstream target (with query when applicable).
    path_and_query: String,
    /// Proxy kinds: the `Location` / HTML / `X-Forwarded-Uri` rewrite prefix.
    prefix: String,
    /// Kubelet targets: the node terminates WebSockets itself.
    kubelet_websockets: bool,
    /// API-resolved Pod UID for `/containerLogs` requests (forwarded as [`POD_UID_HEADER`]).
    pod_uid: Option<String>,
}

/// F-257 / F-260 (RC9-02): the whole CSR lookup behind the dial-failure
/// hint (paged list, per-object decode and candidate selection) never
/// delays the `502` by more than this; a slower lookup answers the generic
/// error.
const CSR_HINT_BUDGET: Duration = Duration::from_secs(1);

/// F-230: a kubelet dial that failed (`502 error dialing backend`, e.g. the
/// node's kubelet endpoint still waits for its serving certificate and
/// refuses the TLS handshake at once, like upstream's) names the node's
/// kubelet-serving CSR that is not issued yet, and how to approve it.
///
/// F-257 (RC8-01): the hint names a cluster-scoped object, so it is added
/// only when `identity` may `get` that named
/// `certificates.k8s.io/certificatesigningrequests` object (the caller
/// could read the name and approval state directly). A pod-log / exec
/// reader without that grant gets `e` unchanged, exactly upstream's
/// generic backend error (upstream's log route has no CSR lookup); the
/// worker's own log still names the pending CSR for its operator.
/// Anything else, a lookup failure or one slower than [`CSR_HINT_BUDGET`],
/// or no such CSR leaves `e` unchanged; the status code and reason are
/// always kept. Error path only (one CSR list).
async fn with_serving_csr_hint<S: KvStore>(
    p: &ApiPipeline<S>,
    identity: &Identity,
    node: &str,
    e: ApiError,
) -> ApiError {
    if e.code() != 502 || !e.message().starts_with("error dialing backend") {
        return e;
    }
    let deadline = Instant::now() + CSR_HINT_BUDGET;
    let Some((name, approved)) = Box::pin(unissued_serving_csr_within(p, node, deadline)).await
    else {
        return e;
    };
    if !may_get_csr(p, identity, &name) {
        return e;
    }
    let state = if approved {
        "approved but not issued yet"
    } else {
        "pending; approve it with `kubectl certificate approve` once its SANs are checked"
    };
    ApiError::from_status(Status::failure(
        i32::from(e.code()),
        e.reason(),
        format!(
            "{}: kubelet serving certificate for node {node:?} not approved (CSR {name} {state})",
            e.message()
        ),
    ))
}

/// F-257: whether `identity` may `get` the named CSR (a non-HTTP check:
/// a deny is never surfaced, it only withholds the hint).
fn may_get_csr<S: KvStore>(p: &ApiPipeline<S>, identity: &Identity, name: &str) -> bool {
    let path = format!("/apis/certificates.k8s.io/v1/certificatesigningrequests/{name}");
    let attrs = AuthzAttributes {
        identity,
        verb: "get",
        resource_request: true,
        api_group: "certificates.k8s.io",
        api_version: "v1",
        resource: "certificatesigningrequests",
        subresource: "",
        namespace: "",
        name,
        path: &path,
        field_selector: "",
        label_selector: "",
    };
    check(&*p.authz, &attrs).is_ok()
}

/// F-260 (RC9-02): [`newest_unissued_serving_csr`] over the stored CSRs,
/// all of it before `deadline`. The paged store list is awaited under the
/// deadline; each object is then decoded lazily, one at a time, with the
/// deadline checked before every decode. Expiry, a list or decode error
/// all answer `None` (the generic error).
async fn unissued_serving_csr_within<S: KvStore>(
    p: &ApiPipeline<S>,
    node: &str,
    deadline: Instant,
) -> Option<(String, bool)> {
    let def = &registry::CERTIFICATESIGNINGREQUESTS;
    // CSRs never had a pre-unification storage prefix; if one appears,
    // answer the generic error rather than miss its objects.
    if def.legacy_prefix().is_some() {
        return None;
    }
    let prefix = def.collection_prefix("");
    let list = Box::pin(p.list_entries(&prefix, None));
    let (entries, _) = tokio::time::timeout_at(deadline, list).await.ok()?.ok()?;
    let csrs = entries
        .iter()
        .map(|entry| p.decode_stored_for_read::<CertificateSigningRequest>(entry));
    newest_unissued_serving_csr(csrs, node, deadline, Instant::now)
}

/// The newest `kubernetes.io/kubelet-serving` request for `node` (subject
/// `system:node:<node>`) with no certificate that is neither denied nor
/// failed: `(name, approved)`.
///
/// F-260: `csrs` is pulled lazily and `now()` is checked against
/// `deadline` before each item, so at most one decode and one PEM parse
/// run between checks; expiry or a decode error answers `None`.
fn newest_unissued_serving_csr(
    csrs: impl IntoIterator<Item = ApiResult<CertificateSigningRequest>>,
    node: &str,
    deadline: Instant,
    mut now: impl FnMut() -> Instant,
) -> Option<(String, bool)> {
    let cn = format!("system:node:{node}");
    let has =
        |c: &CertificateSigningRequest, t: &str| c.status.conditions.iter().any(|k| k.type_ == t);
    let newer = |a: &CertificateSigningRequest, b: &CertificateSigningRequest| {
        (&a.metadata.creation_timestamp, &a.metadata.name)
            > (&b.metadata.creation_timestamp, &b.metadata.name)
    };
    let mut best: Option<CertificateSigningRequest> = None;
    let mut csrs = csrs.into_iter();
    loop {
        // Before `next()`: pulling an item is what decodes it.
        if now() >= deadline {
            return None;
        }
        let Some(c) = csrs.next() else { break };
        let c = c.ok()?;
        let candidate = c.spec.signer_name == rk_authn::SIGNER_KUBELET_SERVING
            && c.status.certificate.as_ref().is_none_or(Vec::is_empty)
            && !has(&c, "Denied")
            && !has(&c, "Failed")
            && c.spec
                .request
                .as_deref()
                .and_then(|pem| rk_authn::parse_csr_pem_first(pem).ok())
                .is_some_and(|r| r.subject_cn.as_deref() == Some(cn.as_str()));
        if candidate && best.as_ref().is_none_or(|b| newer(&c, b)) {
            best = Some(c);
        }
    }
    best.map(|c| {
        let approved = has(&c, "Approved");
        (c.metadata.name, approved)
    })
}

fn join_query(path: &str, query: &str) -> String {
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    }
}

fn located_kubelet(
    k: KubeletEndpoint,
    path: String,
    query: &str,
    pod_uid: Option<String>,
) -> Located {
    let path_and_query = join_query(&path, query);
    Located {
        up: Upstream {
            via: Via::Kubelet { node: k.node },
            host: k.host,
            port: TargetPort::Numeric(k.port),
            proxyable_only: false,
        },
        path,
        path_and_query,
        prefix: String::new(),
        kubelet_websockets: k.websockets,
        pod_uid,
    }
}

fn located_backend(
    up: Upstream,
    path: String,
    query: &str,
    prefix: String,
    is_upgrade: bool,
) -> Located {
    // Upstream `upgradeaware.go:223,322`: ordinary proxy requests copy
    // `req.URL.RawQuery`, whereas upgraded proxy requests use the resolved
    // `h.Location` directly (no raw client query).
    let path_and_query = if is_upgrade {
        path.clone()
    } else {
        join_query(&path, query)
    };
    Located {
        up,
        path,
        path_and_query,
        prefix,
        kubelet_websockets: false,
        pod_uid: None,
    }
}

/// The connect-subresource handler shared by every server connection.
pub struct NodeProxy {
    dialer: Dialer,
    preferred_address_types: Vec<String>,
    default_kubelet_port: u16,
    tunnel_idle: Duration,
    close_grace: Duration,
    request_header_identity: Option<IdentityHeaders>,
    tunnels: Arc<TunnelCount>,
}

impl core::fmt::Debug for NodeProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeProxy")
            .field("preferred_address_types", &self.preferred_address_types)
            .field("default_kubelet_port", &self.default_kubelet_port)
            .field("tunnel_idle", &self.tunnel_idle)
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
        let kubelet = tls::kubelet_client(cfg.kubelet)?;
        let backend = tls::backend_client(cfg.backend_ca)?.map(TlsConnector::from);
        let endpoint = match cfg.endpoint_tls {
            EndpointTls::Unverified => Some(TlsConnector::from(tls::endpoint_client()?)),
            EndpointTls::Verified => backend.clone(),
        };
        Ok(Self {
            dialer: Dialer {
                kubelet,
                backend,
                endpoint,
                dial_timeout: cfg.dial_timeout,
                header_timeout: cfg.response_header_timeout,
                upload_idle_timeout: cfg.upload_idle_timeout,
                max_headers: cfg.max_response_headers,
                max_head_bytes: cfg.max_response_head_bytes,
                allow_non_global_unicast: cfg.allow_non_global_unicast,
                allow_host_network_pods: cfg.allow_host_network_pods,
            },
            preferred_address_types,
            default_kubelet_port,
            tunnel_idle: cfg.tunnel_idle_timeout,
            close_grace: cfg.stream_close_grace,
            request_header_identity: cfg.request_header_identity,
            tunnels: Arc::new(TunnelCount::default()),
        })
    }

    /// Upgraded tunnels currently spliced or translated (each ends with its
    /// client, its upstream, its inactivity deadline, or server shutdown).
    #[must_use]
    pub fn active_tunnels(&self) -> usize {
        self.tunnels.get()
    }

    /// Serves one routed connect-subresource request for `identity`:
    /// authorizes it against `p` (`get pods/log`, `create pods/exec`, …),
    /// admits its options, locates the kubelet (or backend) and relays.
    ///
    /// Public for a server with its own HTTP front end that routes
    /// ([`ProxyRoute::parse`]) some or all connect subresources here instead
    /// of using [`ApiServer::with_node_proxy`](crate::ApiServer::with_node_proxy);
    /// such a server advertises exactly what it routes
    /// ([`ApiCatalog::set_connect_subresource`](crate::catalog::ApiCatalog::set_connect_subresource)
    /// / [`ApiCatalog::set_connect_subresources`](crate::catalog::ApiCatalog::set_connect_subresources))
    /// and must serve HTTP/1.1 connections with upgrades enabled.
    ///
    /// # Errors
    /// The `Status` to answer with (`403`, `404`, `400`, `502`, …).
    pub async fn serve<S: KvStore>(
        &self,
        p: &ApiPipeline<S>,
        identity: &Identity,
        route: ProxyRoute,
        req: Request<Incoming>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> ApiResult<Response<ResBody>> {
        let method = req.method().clone();
        p.ensure_rbac_fresh().await?;
        authorize(p, identity, &route, &method, req.uri().path())?;
        if !route.kind.allows(&method) {
            return Err(ApiError::method_not_supported(
                gr("", route.kind.resource()),
                verb_for(&method),
            ));
        }
        let raw_query = req.uri().query().unwrap_or("").to_owned();
        let query = Query::parse(&raw_query)?;
        // Before any name validation: `…/BadName/exec?dryRun=All` is a `400`.
        if route.kind.is_connect() && query.has("dryRun") {
            return Err(ApiError::bad_request("dryRun is not supported"));
        }
        validate_names(&route)?;
        let upgrade = upgrade_of(&req, route.kind)?;
        let mut opts = Decoded::parse(route.kind, &query, &route)?;
        if let Some(connect) = opts.to_connect(route.kind) {
            let def = match route.kind {
                ProxyKind::ServiceProxy => &registry::SERVICES,
                ProxyKind::NodeProxy => &registry::NODES,
                _ => &registry::PODS,
            };
            let target = (
                route.namespace.as_str(),
                route.id.as_str(),
                route.kind.subresource(),
            );
            // The admitted (possibly mutated) options drive everything that
            // follows: container selection, the kubelet path / query, the
            // channel set, the forwarded ports and the proxied path.
            let admitted =
                Box::pin(p.admit_connect(def, target, connect, identity, canonical_connect))
                    .await?;
            opts = Decoded::from_connect(admitted)?;
        }
        let Some(loc) =
            Box::pin(self.locate(p, &route, &opts, &raw_query, upgrade.is_some())).await?
        else {
            // `pods/log` of a pod without `spec.nodeName`: no content.
            let mut r = Response::new(ResBody::Empty);
            *r.status_mut() = StatusCode::NO_CONTENT;
            return Ok(r);
        };
        // Upstream resolves the location (`pod … does not have a host
        // assigned`) before its upgrade-aware handler insists on an upgrade.
        if route.kind.is_streaming() && upgrade.is_none() {
            return Err(ApiError::bad_request("Upgrade request required"));
        }
        let bare_root = matches!(&opts, Decoded::Proxy { path } if path.is_empty());
        if bare_root && upgrade.is_none() && (method == Method::GET || method == Method::HEAD) {
            let mut r = Response::new(ResBody::Empty);
            *r.status_mut() = StatusCode::MOVED_PERMANENTLY;
            let to = headers::root_redirect(req.uri().path(), req.uri().query());
            r.headers_mut().insert(
                header::LOCATION,
                HeaderValue::from_str(&to)
                    .map_err(|_bad| ApiError::bad_request("invalid proxy path"))?,
            );
            return Ok(r);
        }
        let (two, one);
        let extra_identities: &[&IdentityHeaders] = match (
            p.aggregation.as_ref().map(|a| &a.headers),
            self.request_header_identity.as_ref(),
        ) {
            (Some(a), Some(b)) => {
                two = [a, b];
                &two
            }
            (Some(a), None) | (None, Some(a)) => {
                one = [a];
                &one
            }
            (None, None) => &[],
        };
        let res = match (upgrade, opts) {
            (Some(Upgrade::WebSocket { key, protocols }), Decoded::Log(_)) => {
                let framing = LogFraming::negotiate(&protocols)?;
                Box::pin(self.ws_logs(&route, &loc, &key, framing, extra_identities, req, stop))
                    .await
            }
            (Some(Upgrade::WebSocket { key, protocols }), Decoded::Stream(o))
                if !loc.kubelet_websockets =>
            {
                Box::pin(self.translate_exec(&route, &loc, &key, &protocols, &o, req, stop)).await
            }
            // Upstream `pkg/registry/core/pod/rest/subresources.go:296-306`:
            // SPDY (`POST`) passes straight to the kubelet (ports come from
            // each SPDY stream, never restricted to `?ports=`). WebSocket
            // port-forward against a SPDY-only kubelet is translated here
            // (`SPDY/3.1+*.k8s.io` tunnel, `""`, `v4.channel.k8s.io`,
            // `v4.base64.channel.k8s.io`).
            (Some(Upgrade::WebSocket { key, protocols }), Decoded::PortForward(o))
                if !loc.kubelet_websockets =>
            {
                let framing = PortForwardFraming::negotiate(&protocols, &o.ports)?;
                Box::pin(self.translate_port_forward(&route, &loc, &key, framing, o, req, stop))
                    .await
            }
            // `pods/log` ignores a SPDY upgrade (a plain `GET`).
            (_, Decoded::Log(_)) => {
                Box::pin(self.forward(&route, &method, &loc, None, extra_identities, req, stop))
                    .await
            }
            (upgrade, _) => {
                Box::pin(self.forward(&route, &method, &loc, upgrade, extra_identities, req, stop))
                    .await
            }
        };
        match (&loc.up.via, res) {
            (Via::Kubelet { node }, Err(e)) => {
                Err(Box::pin(with_serving_csr_hint(p, identity, node, e)).await)
            }
            (_, res) => res,
        }
    }

    /// Spawns a counted tunnel task: waits (stop-aware) for the client's
    /// upgrade, then runs `run`.
    fn spawn_tunnel<F, Fut>(
        &self,
        client: OnUpgrade,
        stop: watch::Receiver<Option<Instant>>,
        run: F,
    ) where
        F: FnOnce(TokioIo<Upgraded>, watch::Receiver<Option<Instant>>, Duration) -> Fut
            + Send
            + 'static,
        Fut: core::future::Future<Output = ()> + Send + 'static,
    {
        let tunnel = TunnelGuard::new(Arc::clone(&self.tunnels));
        let idle = self.tunnel_idle;
        tokio::spawn(async move {
            let _tunnel = tunnel;
            let mut stop_wait = stop.clone();
            let client = tokio::select! {
                r = client => r,
                () = transport::stopped(&mut stop_wait) => return,
            };
            let Ok(client) = client else {
                return;
            };
            run(TokioIo::new(client), stop, idle).await;
        });
    }

    /// The plain (non-translated) exchange: one upstream request, a
    /// validated `101` spliced, or the response relayed.
    #[allow(clippy::too_many_arguments)]
    async fn forward(
        &self,
        route: &ProxyRoute,
        method: &Method,
        loc: &Located,
        upgrade: Option<Upgrade>,
        extra_identities: &[&IdentityHeaders],
        mut req: Request<Incoming>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> ApiResult<Response<ResBody>> {
        let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
        let source_request_host = incoming_host(&req);
        let (transport_scheme, transport_host) = incoming_transport_origin(&req);
        let is_ordinary_proxy = route.kind.is_proxy() && upgrade.is_none();
        let upstream_req = build_request(
            route,
            method,
            loc,
            upgrade.as_ref(),
            extra_identities,
            &source_request_host,
            &transport_scheme,
            &transport_host,
            req,
        )?;
        let (mut resp, guard) = Box::pin(self.dialer.send_proxy(
            &loc.up,
            upstream_req,
            is_ordinary_proxy,
        ))
        .await?;
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let (Some(offered), Some(client_upgrade)) = (upgrade, client_upgrade) else {
                return Err(bad_gateway("unsolicited 101 Switching Protocols"));
            };
            verify_switch(&offered, resp.headers(), route.kind)?;
            // Upstream `upgradeaware.go:404`: upgraded responses (including
            // proxy upgrades) forward the backend's headers without stripping
            // CORS headers.
            let head = switching_head(resp.headers());
            let upstream_io = hyper::upgrade::on(&mut resp)
                .await
                .map_err(|e| bad_gateway(format_args!("upgrade: {e}")))?;
            drop(guard);
            self.spawn_tunnel(client_upgrade, stop, move |client, stop, idle| {
                transport::splice(client, TokioIo::new(upstream_io), stop, idle)
            });
            return Ok(head);
        }
        if route.kind.is_streaming() {
            // Upstream `apimachinery/pkg/util/proxy/upgradeaware.go:365,388`:
            // if the backend did not switch protocols, `4xx`/`5xx` responses
            // are relayed verbatim (preserving kubelet status, headers such as
            // `X-Accepted-Stream-Protocol-Versions`, and body); `< 400` is a
            // `502` invalid upgrade response.
            if resp.status().is_client_error() || resp.status().is_server_error() {
                return Ok(relay(resp, guard));
            }
            return Err(Box::pin(upstream_failure(resp, guard, route)).await);
        }
        if route.kind == ProxyKind::PodLog {
            return Box::pin(log_response(resp, guard, route)).await;
        }
        if !route.kind.is_proxy() {
            return Ok(relay(resp, guard));
        }
        let authority = loc.up.authority();
        let rw = UrlRewriter {
            scheme: &transport_scheme,
            host: &transport_host,
            path_prepend: &loc.prefix,
            source_url_host: &authority,
            source_request_host: &source_request_host,
        };
        match html_rewrite_of(method, &resp) {
            Some(enc) => Box::pin(html_response(resp, guard, &rw, enc)).await,
            None => Ok(relay_proxy_non_html(resp, guard, &rw)),
        }
    }

    /// Dials the kubelet over SPDY/3.1 offering `protocols` and validates its
    /// `101`; returns either the upgraded connection + chosen protocol, or a
    /// `4xx`/`5xx` kubelet error response to relay verbatim (`upgradeaware.go:388`).
    async fn dial_spdy(
        &self,
        route: &ProxyRoute,
        loc: &Located,
        protocols: &[&str],
    ) -> ApiResult<SpdyDial> {
        let req = spdy_request(&loc.up, &loc.path_and_query, protocols)?;
        let (mut resp, guard) = Box::pin(self.dialer.send(&loc.up, req)).await?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            if resp.status().is_client_error() || resp.status().is_server_error() {
                return Ok(SpdyDial::ErrorResponse(relay(resp, guard)));
            }
            return Err(Box::pin(upstream_failure(resp, guard, route)).await);
        }
        let offered = Upgrade::Spdy {
            protocols: protocols.iter().map(|p| (*p).to_owned()).collect(),
        };
        verify_switch(&offered, resp.headers(), route.kind)?;
        let chosen = header_str(resp.headers(), STREAM_PROTOCOL)
            .unwrap_or_default()
            .to_owned();
        let io = hyper::upgrade::on(&mut resp)
            .await
            .map_err(|e| bad_gateway(format_args!("upgrade: {e}")))?;
        drop(guard);
        Ok(SpdyDial::Upgraded(io, chosen))
    }

    /// WebSocket exec / attach against a SPDY-only kubelet: the SPDY session
    /// is established (one request: the exec starts exactly once) before the
    /// client's `101` is sent; the channels are then bridged.
    #[allow(clippy::too_many_arguments)]
    async fn translate_exec(
        &self,
        route: &ProxyRoute,
        loc: &Located,
        key: &str,
        offered: &[String],
        opts: &StreamOptions,
        mut req: Request<Incoming>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> ApiResult<Response<ResBody>> {
        let ws = rk_stream::channel::negotiate(
            offered.iter().map(String::as_str),
            &StreamProtocol::WEBSOCKET_PREFERENCE,
        )
        .ok_or_else(|| {
            ApiError::bad_request(
                "none of the offered Sec-WebSocket-Protocol values is supported (want v5.channel.k8s.io … channel.k8s.io)",
            )
        })?;
        let client_upgrade = hyper::upgrade::on(&mut req);
        drop(req);
        let spdy_offer: Vec<&str> = StreamProtocol::SPDY_PREFERENCE
            .iter()
            .map(|p| p.name())
            .collect();
        let (upstream, chosen) = match Box::pin(self.dial_spdy(route, loc, &spdy_offer)).await? {
            SpdyDial::Upgraded(io, chosen) => (io, chosen),
            SpdyDial::ErrorResponse(err_resp) => return Ok(err_resp),
        };
        let spdy = StreamProtocol::from_name(&chosen)
            .filter(|p| p.supports_spdy())
            .ok_or_else(|| bad_gateway("backend chose an unknown stream protocol"))?;
        let channels = opts.channels();
        let close_grace = self.close_grace;
        self.spawn_tunnel(client_upgrade, stop, move |client, stop, idle| {
            translate::exec(
                client,
                TokioIo::new(upstream),
                (ws, spdy),
                channels,
                stop,
                idle,
                close_grace,
            )
        });
        Ok(ws_accept(key, Some(ws.name())))
    }

    /// WebSocket port-forward against a SPDY-only kubelet: channel framing
    /// (`""`, `v4.channel.k8s.io`, `v4.base64.channel.k8s.io`) is bridged onto
    /// per-port SPDY stream pairs; the `SPDY/3.1+*.k8s.io` tunnel is spliced
    /// as bytes (`pkg/registry/core/pod/rest/subresources.go:303`).
    #[allow(clippy::too_many_arguments)]
    async fn translate_port_forward(
        &self,
        route: &ProxyRoute,
        loc: &Located,
        key: &str,
        framing: PortForwardFraming,
        opts: PortForwardOptions,
        mut req: Request<Incoming>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> ApiResult<Response<ResBody>> {
        let client_upgrade = hyper::upgrade::on(&mut req);
        drop(req);
        match framing {
            PortForwardFraming::SpdyTunnel { spdy_protocols } => {
                let offer: Vec<&str> = spdy_protocols.iter().map(String::as_str).collect();
                let (upstream, chosen) = match Box::pin(self.dial_spdy(route, loc, &offer)).await? {
                    SpdyDial::Upgraded(io, chosen) => (io, chosen),
                    SpdyDial::ErrorResponse(err_resp) => return Ok(err_resp),
                };
                let echoed = format!("SPDY/3.1+{chosen}");
                let head = ws_accept(key, Some(&echoed));
                self.spawn_tunnel(client_upgrade, stop, move |client, stop, idle| async move {
                    let tunnel = rk_stream::ws::tunnel::WsTunnel::new(
                        client,
                        rk_stream::Role::Server,
                        MAX_WS_MESSAGE,
                    );
                    transport::splice(tunnel, TokioIo::new(upstream), stop, idle).await;
                });
                Ok(head)
            }
            PortForwardFraming::Channel { base64, .. } => {
                let (upstream, _chosen) = match Box::pin(self.dial_spdy(
                    route,
                    loc,
                    &[rk_stream::spdy::portforward::PROTOCOL_V1],
                ))
                .await?
                {
                    SpdyDial::Upgraded(io, chosen) => (io, chosen),
                    SpdyDial::ErrorResponse(err_resp) => return Ok(err_resp),
                };
                let head = ws_accept(key, framing.name());
                self.spawn_tunnel(client_upgrade, stop, move |client, stop, idle| async move {
                    let upstream = TokioIo::new(upstream);
                    translate::port_forward(client, upstream, opts.ports, base64, stop, idle).await;
                });
                Ok(head)
            }
        }
    }

    /// WebSocket `pods/log`: the kubelet's plain stream is framed at the API
    /// server (`binary.k8s.io` binary messages, `base64.binary.k8s.io`
    /// base64 text messages).
    #[allow(clippy::too_many_arguments)]
    async fn ws_logs(
        &self,
        route: &ProxyRoute,
        loc: &Located,
        key: &str,
        framing: LogFraming,
        extra_identities: &[&IdentityHeaders],
        mut req: Request<Incoming>,
        stop: watch::Receiver<Option<Instant>>,
    ) -> ApiResult<Response<ResBody>> {
        let client_upgrade = hyper::upgrade::on(&mut req);
        let upstream_req = build_request(
            route,
            &Method::GET,
            loc,
            None,
            extra_identities,
            "",
            "",
            "",
            req,
        )?;
        let (resp, guard) = Box::pin(self.dialer.send(&loc.up, upstream_req)).await?;
        if !resp.status().is_success() {
            return Box::pin(log_response(resp, guard, route)).await;
        }
        let body = ProxyBody::new(resp.into_body(), guard);
        self.spawn_tunnel(client_upgrade, stop, move |client, stop, idle| {
            translate::logs(client, body, framing, stop, idle)
        });
        Ok(ws_accept(key, framing.name()))
    }

    /// Resolves the upstream, its origin-form target, the `Location` rewrite
    /// prefix (proxy kinds) and the kubelet's WebSocket support; `None` for
    /// `pods/log` of an unscheduled pod.
    async fn locate<S: KvStore>(
        &self,
        p: &ApiPipeline<S>,
        route: &ProxyRoute,
        opts: &Decoded,
        raw_query: &str,
        is_upgrade: bool,
    ) -> ApiResult<Option<Located>> {
        let ns = route.namespace.as_str();
        let snp = route.target()?;
        let allow = self.dialer.allow_non_global_unicast;
        let allow_host_network = allow || self.dialer.allow_host_network_pods;
        let located = match (route.kind, opts) {
            (ProxyKind::PodLog, Decoded::Log(o)) => {
                let pod = target::get_pod(p, ns, snp.name).await?;
                let c = target::select_container(&pod, o.container.as_deref())?;
                if pod.spec.node_name.is_empty() {
                    return Ok(None);
                }
                let k = self.kubelet_of(p, &pod.spec.node_name).await?;
                let path = format!("/containerLogs/{ns}/{}/{c}", snp.name);
                let mut q = o.kubelet_query();
                // The log path has no UID segment upstream: the resolved Pod's
                // UID travels as `podUID` (ignored by upstream kubelets) and
                // `x-rustkube-pod-uid`.
                if let Some(uid) = target::kubelet_pod_uid(&pod) {
                    options::push_param(&mut q, LOG_POD_UID_PARAM, uid);
                }
                let pod_uid = (!pod.metadata.uid.is_empty()).then(|| pod.metadata.uid.clone());
                located_kubelet(k, path, &q, pod_uid)
            }
            (ProxyKind::PodExec | ProxyKind::PodAttach, Decoded::Stream(o)) => {
                let pod = target::get_pod(p, ns, snp.name).await?;
                let c = target::select_container(&pod, o.container.as_deref())?;
                let k = self.kubelet_of(p, target::node_of(&pod)?).await?;
                let verb = if route.kind == ProxyKind::PodExec {
                    "exec"
                } else {
                    "attach"
                };
                // Upstream's `/{verb}/{ns}/{pod}/{uid}/{container}`: the kubelet
                // serves exactly the resolved Pod, never a same-name previous one.
                let path = match target::kubelet_pod_uid(&pod) {
                    Some(uid) => format!("/{verb}/{ns}/{}/{uid}/{c}", snp.name),
                    None => format!("/{verb}/{ns}/{}/{c}", snp.name),
                };
                located_kubelet(k, path, &o.kubelet_query(), None)
            }
            (ProxyKind::PodPortForward, Decoded::PortForward(o)) => {
                let pod = target::get_pod(p, ns, snp.name).await?;
                let node = target::node_of(&pod)?;
                let k = self.kubelet_of(p, node).await?;
                let path = match target::kubelet_pod_uid(&pod) {
                    Some(uid) => format!("/portForward/{ns}/{}/{uid}", snp.name),
                    None => format!("/portForward/{ns}/{}", snp.name),
                };
                located_kubelet(k, path, &o.kubelet_query(), None)
            }
            (ProxyKind::PodProxy, Decoded::Proxy { path }) => {
                let pod = target::get_pod(p, ns, snp.name).await?;
                target::guard_host_network(&pod, allow_host_network)?;
                let (ip, port) = target::pod_proxy_target(&pod, snp.scheme, snp.port)?;
                let up = Upstream {
                    via: Via::Endpoint {
                        https: snp.scheme == "https",
                    },
                    host: Host::Ip(ip),
                    port,
                    proxyable_only: true,
                };
                self.dialer.validate_proxyable(&up).await?;
                located_backend(
                    up,
                    headers::encode_wire_path(path),
                    raw_query,
                    format!("/api/v1/namespaces/{ns}/pods/{}/proxy", route.id),
                    is_upgrade,
                )
            }
            (ProxyKind::ServiceProxy, Decoded::Proxy { path }) => {
                let (ip, port) =
                    target::service_target(p, ns, snp.name, snp.port, allow_host_network).await?;
                let up = Upstream {
                    via: Via::Endpoint {
                        https: snp.scheme == "https",
                    },
                    host: Host::Ip(ip),
                    port: TargetPort::Numeric(port),
                    proxyable_only: true,
                };
                self.dialer.validate_proxyable(&up).await?;
                located_backend(
                    up,
                    headers::encode_wire_path(path),
                    raw_query,
                    format!("/api/v1/namespaces/{ns}/services/{}/proxy", route.id),
                    is_upgrade,
                )
            }
            (ProxyKind::NodeProxy, Decoded::Proxy { path }) => {
                let k = self.kubelet_of(p, snp.name).await?;
                let up = target::node_proxy_target(&k.node, (k.host, k.port), snp.scheme, snp.port);
                // Upstream `node/strategy.go:274`: validate before bare-root `301`.
                self.dialer.validate_proxyable(&up).await?;
                located_backend(
                    up,
                    headers::encode_wire_path(path),
                    raw_query,
                    format!("/api/v1/nodes/{}/proxy", route.id),
                    is_upgrade,
                )
            }
            _ => {
                return Err(ApiError::internal(
                    "node proxy: options do not match the route",
                ));
            }
        };
        Ok(Some(located))
    }

    async fn kubelet_of<S: KvStore>(
        &self,
        p: &ApiPipeline<S>,
        node: &str,
    ) -> ApiResult<KubeletEndpoint> {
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
        api_version: "v1",
        resource: route.kind.resource(),
        subresource: route.kind.subresource(),
        namespace: &route.namespace,
        name: &route.id,
        path,
        field_selector: "",
        label_selector: "",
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

/// A response field that must appear at most once (`Sec-WebSocket-Accept`,
/// `Sec-WebSocket-Protocol`, `X-Stream-Protocol-Version` in a `101`):
/// repeated lines are a `502`, never "first one wins".
fn single_header<'a>(h: &'a HeaderMap, name: &str) -> ApiResult<Option<&'a str>> {
    let mut all = h.get_all(name).iter();
    let first = all.next();
    if all.next().is_some() {
        return Err(bad_gateway(format_args!(
            "backend 101 Switching Protocols repeats {name}"
        )));
    }
    Ok(first.and_then(|v| v.to_str().ok()).map(str::trim))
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
        // Upstream CRI `portforward/websocket.go:100` accepts an empty
        // `Sec-WebSocket-Protocol` offer on `pods/portforward` (binary v4).
        if kind.is_streaming() && kind != ProxyKind::PodPortForward && protocols.is_empty() {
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

fn empty_body() -> ReqBody {
    Empty::<Bytes>::new()
        .map_err(|never: core::convert::Infallible| match never {})
        .boxed()
}

/// Extracts the incoming request's `Host` (header on HTTP/1.1, or `:authority`
/// on HTTP/2), matching Go `req.Host`.
fn incoming_host(req: &Request<Incoming>) -> String {
    if let Some(h) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return h.to_owned();
    }
    req.uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .unwrap_or_default()
}

/// Extracts `(req.URL.Scheme, req.URL.Host)` for upstream `defaultProxyTransport`
/// (`upgradeaware.go:511-524`): non-empty only for HTTP/1.1 absolute-form URIs
/// (Go `net/http` leaves `req.URL.Scheme` and `req.URL.Host` empty for origin-form
/// HTTP/1.1 and HTTP/2 requests).
fn incoming_transport_origin(req: &Request<Incoming>) -> (String, String) {
    if req.version() == Version::HTTP_2 {
        return (String::new(), String::new());
    }
    let scheme = req.uri().scheme_str().unwrap_or("").to_owned();
    let host = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .unwrap_or_default();
    (scheme, host)
}

/// The upstream request: fresh, allow-listed headers for kubelet streams and
/// logs; the client's headers minus hop-by-hop fields and credentials for
/// proxies (preserving incoming `Host` and adding `X-Forwarded-For` /
/// `X-Forwarded-Uri` per `upgradeaware.go:246,335` and `transport.go:85-96`).
/// Upgrades carry exactly `Connection: Upgrade` + the protocol.
#[allow(clippy::too_many_arguments)]
fn build_request(
    route: &ProxyRoute,
    method: &Method,
    loc: &Located,
    upgrade: Option<&Upgrade>,
    extra_identities: &[&IdentityHeaders],
    source_request_host: &str,
    transport_scheme: &str,
    transport_host: &str,
    req: Request<Incoming>,
) -> ApiResult<Request<ReqBody>> {
    let client_ip = req
        .extensions()
        .get::<std::net::SocketAddr>()
        .map(std::net::SocketAddr::ip);
    let (parts, body) = req.into_parts();
    let mut h = if route.kind.is_proxy() {
        let mut h = parts.headers;
        headers::strip_hop_by_hop(&mut h);
        headers::strip_credentials_with(&mut h, extra_identities);
        if let Some(ip) = client_ip {
            headers::append_forwarded_for(&mut h, ip);
        }
        if upgrade.is_none() {
            // Upstream `apimachinery/pkg/util/proxy/transport.go:85-96`.
            let furi = headers::forwarded_uri(&loc.prefix, &loc.path);
            set(&mut h, "x-forwarded-uri", &furi)?;
            if !transport_host.is_empty() {
                set(&mut h, "x-forwarded-host", transport_host)?;
            }
            if !transport_scheme.is_empty() {
                set(&mut h, "x-forwarded-proto", transport_scheme)?;
            }
        }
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
    if route.kind.is_proxy() && !source_request_host.is_empty() {
        // Upstream `upgradeaware.go:246,337`: `UseLocationHost` is false for
        // pods/services/nodes proxy, so incoming `Host` is preserved.
        set(&mut h, "host", source_request_host)?;
    } else {
        set(&mut h, "host", &loc.up.authority())?;
    }
    if route.kind == ProxyKind::PodLog {
        if let Some(uid) = loc.pod_uid.as_deref().filter(|u| !u.is_empty()) {
            set(&mut h, POD_UID_HEADER, uid)?;
        }
    }
    match upgrade {
        Some(Upgrade::WebSocket { protocols, .. }) => {
            set(&mut h, "connection", "Upgrade")?;
            set(&mut h, "upgrade", "websocket")?;
            // Exactly the offer `verify_switch` checks the answer against
            // (possibly pinned to one locally selected protocol), never the
            // client's raw header lines.
            h.remove("sec-websocket-protocol");
            if !protocols.is_empty() {
                set(&mut h, "sec-websocket-protocol", &protocols.join(", "))?;
            }
        }
        Some(Upgrade::Spdy { .. }) => {
            set(&mut h, "connection", "Upgrade")?;
            set(&mut h, "upgrade", rk_stream::spdy::UPGRADE_PROTOCOL)?;
        }
        None => {}
    }
    let body: ReqBody = if route.kind.is_proxy() && upgrade.is_none() {
        body.map_err(BoxError::from).boxed()
    } else {
        drop(body);
        empty_body()
    };
    let upstream_method = if route.kind == ProxyKind::PodLog {
        Method::GET
    } else {
        method.clone()
    };
    let mut out = Request::new(body);
    *out.method_mut() = upstream_method;
    *out.uri_mut() = loc
        .path_and_query
        .parse()
        .map_err(|_bad| ApiError::bad_request("invalid proxy path"))?;
    *out.headers_mut() = h;
    Ok(out)
}

/// A kubelet SPDY/3.1 upgrade request (`POST`, like client-go's SPDY
/// executor) offering `protocols` (one `X-Stream-Protocol-Version` line
/// each).
fn spdy_request(
    up: &Upstream,
    path_and_query: &str,
    protocols: &[&str],
) -> ApiResult<Request<ReqBody>> {
    let mut h = HeaderMap::new();
    set(&mut h, "host", &up.authority())?;
    set(&mut h, "connection", "Upgrade")?;
    set(&mut h, "upgrade", rk_stream::spdy::UPGRADE_PROTOCOL)?;
    for p in protocols {
        let v = HeaderValue::from_str(p)
            .map_err(|_bad| ApiError::bad_request("invalid stream protocol header"))?;
        h.append(HeaderName::from_static(STREAM_PROTOCOL), v);
    }
    let mut out = Request::new(empty_body());
    *out.method_mut() = Method::POST;
    *out.uri_mut() = path_and_query
        .parse()
        .map_err(|_bad| ApiError::bad_request("invalid proxy path"))?;
    *out.headers_mut() = h;
    Ok(out)
}

/// Validates the upstream `101` against what was offered: `Connection:
/// Upgrade`, the `Upgrade` token, the RFC 6455 accept key, and the
/// negotiated subprotocol / stream protocol — which a `streaming`
/// subresource requires (except `pods/portforward` when the client offered
/// the empty subprotocol, CRI `portforward/websocket.go:100`).
fn verify_switch(offered: &Upgrade, h: &HeaderMap, kind: ProxyKind) -> ApiResult<()> {
    let streaming = kind.is_streaming();
    if !headers::tokens(h, &header::CONNECTION)
        .iter()
        .any(|t| t == "upgrade")
    {
        return Err(bad_gateway(
            "backend 101 Switching Protocols lacks Connection: Upgrade",
        ));
    }
    let proto = header_str(h, "upgrade").unwrap_or("");
    match offered {
        Upgrade::WebSocket { key, protocols } => {
            if !proto.eq_ignore_ascii_case("websocket") {
                return Err(bad_gateway("backend switched to an unexpected protocol"));
            }
            let want = rk_stream::ws::handshake::accept_key(key);
            if single_header(h, "sec-websocket-accept")? != Some(want.as_str()) {
                return Err(bad_gateway("backend sent an invalid Sec-WebSocket-Accept"));
            }
            match single_header(h, "sec-websocket-protocol")? {
                Some(chosen) if protocols.iter().any(|p| p == chosen) => {}
                Some(_) => {
                    return Err(bad_gateway(
                        "backend chose a subprotocol the client did not offer",
                    ));
                }
                None if streaming
                    && !(kind == ProxyKind::PodPortForward && protocols.is_empty()) =>
                {
                    return Err(bad_gateway("backend did not select a subprotocol"));
                }
                None => {}
            }
        }
        Upgrade::Spdy { protocols } => {
            if !proto.eq_ignore_ascii_case(rk_stream::spdy::UPGRADE_PROTOCOL) {
                return Err(bad_gateway("backend switched to an unexpected protocol"));
            }
            match single_header(h, STREAM_PROTOCOL)? {
                Some(chosen) if protocols.is_empty() || protocols.iter().any(|p| p == chosen) => {}
                Some(_) => {
                    return Err(bad_gateway(
                        "backend chose a stream protocol the client did not offer",
                    ));
                }
                None if streaming && !protocols.is_empty() => {
                    return Err(bad_gateway("backend did not select a stream protocol"));
                }
                None => {}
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

/// The API server's own WebSocket `101` (translated streams).
fn ws_accept(key: &str, protocol: Option<&str>) -> Response<ResBody> {
    let mut resp = Response::new(ResBody::Empty);
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = resp.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(v) = HeaderValue::from_str(&rk_stream::ws::handshake::accept_key(key)) {
        h.insert(HeaderName::from_static("sec-websocket-accept"), v);
    }
    if let Some(v) = protocol.and_then(|p| HeaderValue::from_str(p).ok()) {
        h.insert(HeaderName::from_static("sec-websocket-protocol"), v);
    }
    resp
}

/// Streams any upstream response back with hop-by-hop fields stripped.
fn relay(resp: Response<Incoming>, guard: ConnGuard) -> Response<ResBody> {
    let (mut parts, body) = resp.into_parts();
    headers::strip_hop_by_hop(&mut parts.headers);
    Response::from_parts(parts, ResBody::Proxied(ProxyBody::new(body, guard)))
}

/// Streams any non-HTML proxy response back with hop-by-hop and CORS headers
/// stripped and backend `Location` redirects rewritten under the proxy prefix.
fn relay_proxy_non_html(
    resp: Response<Incoming>,
    guard: ConnGuard,
    rw: &UrlRewriter<'_>,
) -> Response<ResBody> {
    let (mut parts, body) = resp.into_parts();
    headers::strip_hop_by_hop(&mut parts.headers);
    headers::strip_cors(&mut parts.headers);
    if let Some(loc) = parts.headers.get(header::LOCATION) {
        if let Some(rewritten) = headers::rewrite_location_with_host(
            loc,
            rw.source_url_host,
            rw.source_request_host,
            rw.scheme,
            rw.host,
            rw.path_prepend,
        ) {
            parts.headers.insert(header::LOCATION, rewritten);
        }
    }
    Response::from_parts(parts, ResBody::Proxied(ProxyBody::new(body, guard)))
}

/// Upstream proxy `Transport.RoundTrip`: a proxied response without a
/// `Location` whose body is `text/html` (identity / `gzip` / `deflate`) gets
/// its URL attributes rewritten under the proxy prefix. `HEAD`, bodiless
/// statuses, `206 Partial Content` (a byte range of the document) and
/// `Cache-Control: no-transform` responses are relayed as they are.
fn html_rewrite_of(method: &Method, resp: &Response<Incoming>) -> Option<HtmlEncoding> {
    let s = resp.status();
    if *method == Method::HEAD
        || s.is_informational()
        || s == StatusCode::NO_CONTENT
        || s == StatusCode::PARTIAL_CONTENT
        || s == StatusCode::NOT_MODIFIED
        || resp.headers().contains_key(header::LOCATION)
        || headers::tokens(resp.headers(), &header::CACHE_CONTROL)
            .iter()
            .any(|t| t == "no-transform")
    {
        return None;
    }
    rewrite::html_encoding(
        header_str(resp.headers(), "content-type"),
        header_str(resp.headers(), "content-encoding"),
    )
}

/// Buffers a proxied `text/html` body (up to
/// [`rewrite::MAX_HTML_REWRITE_BYTES`] on the wire) and answers it with its
/// URL attributes rewritten under `prefix` (upstream `rewriteResponse`); a
/// larger body streams through unmodified, a body that cannot be decoded is
/// sent as received. A rewritten body loses the backend's `ETag`.
async fn html_response(
    resp: Response<Incoming>,
    guard: ConnGuard,
    rw: &UrlRewriter<'_>,
    enc: HtmlEncoding,
) -> ApiResult<Response<ResBody>> {
    let (mut parts, mut body) = resp.into_parts();
    headers::strip_hop_by_hop(&mut parts.headers);
    headers::strip_cors(&mut parts.headers);
    let max = rewrite::MAX_HTML_REWRITE_BYTES;
    if body.size_hint().lower() > u64::try_from(max).unwrap_or(u64::MAX) {
        return Ok(Response::from_parts(
            parts,
            ResBody::Proxied(ProxyBody::new(body, guard)),
        ));
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| bad_gateway(format_args!("reading the response: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        buf.extend_from_slice(&data);
        if buf.len() > max {
            return Ok(Response::from_parts(
                parts,
                ResBody::Proxied(ProxyBody::with_head(Bytes::from(buf), body, guard)),
            ));
        }
    }
    drop(guard);
    let rewritten = rewrite::rewrite_body(&buf, enc, &mut |u| rw.rewrite_str(u));
    let out = match rewritten {
        Some(body) => {
            // The backend's validator names other bytes than the ones sent.
            parts.headers.remove(header::ETAG);
            Bytes::from(body)
        }
        None => Bytes::from(buf),
    };
    // The new length is the body's exact size hint.
    parts.headers.remove(header::CONTENT_LENGTH);
    Ok(Response::from_parts(parts, ResBody::Full(Some(out))))
}

/// `pods/log`: a `2xx` streams through as `text/plain`; anything else
/// becomes a `Status` (upstream `GenericHttpResponseChecker`).
async fn log_response(
    resp: Response<Incoming>,
    guard: ConnGuard,
    route: &ProxyRoute,
) -> ApiResult<Response<ResBody>> {
    if resp.status().is_success() {
        let mut out = relay(resp, guard);
        if !out.headers().contains_key(header::CONTENT_TYPE) {
            out.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        }
        return Ok(out);
    }
    Err(Box::pin(upstream_failure(resp, guard, route)).await)
}

/// A kubelet answer that is not what the request needs: `4xx` / `5xx`
/// become a `Status` with the kubelet's code and (bounded) message; any
/// other code (a `2xx` / `3xx` where a `101` was required) is a `502`.
async fn upstream_failure(
    resp: Response<Incoming>,
    guard: ConnGuard,
    route: &ProxyRoute,
) -> ApiError {
    let code = resp.status();
    let what = format!(
        "{}/{} {:?}",
        route.kind.resource(),
        route.kind.subresource(),
        route.id
    );
    if !(code.is_client_error() || code.is_server_error()) {
        drop(guard);
        return bad_gateway(format_args!(
            "the backend answered {code} instead of switching protocols for {what}"
        ));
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
    drop(tokio::time::timeout(Duration::from_secs(5), read).await);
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
        format!("the kubelet returned {code} for {what}")
    } else {
        format!("{text} (kubelet returned {code} for {what})")
    };
    ApiError::from_status(Status::failure(i32::from(code.as_u16()), reason, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn verify_switch_checks_accept_key_and_protocols() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==".to_owned();
        let ws = Upgrade::WebSocket {
            key: key.clone(),
            protocols: vec!["v5.channel.k8s.io".into(), "v4.channel.k8s.io".into()],
        };
        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("Upgrade"));
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert(
            "sec-websocket-accept",
            HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v5.channel.k8s.io"),
        );
        assert!(verify_switch(&ws, &h, ProxyKind::PodExec).is_ok());
        // `Connection: Upgrade` is mandatory (any case, in a token list).
        h.insert("connection", HeaderValue::from_static("keep-alive"));
        assert_eq!(
            verify_switch(&ws, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        h.insert(
            "connection",
            HeaderValue::from_static("keep-alive, UPGRADE"),
        );
        assert!(verify_switch(&ws, &h, ProxyKind::PodExec).is_ok());
        // A streaming subresource needs a negotiated subprotocol (except
        // empty-offer portforward); a proxy upgrade does not.
        h.remove("sec-websocket-protocol");
        assert_eq!(
            verify_switch(&ws, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        assert!(verify_switch(&ws, &h, ProxyKind::PodProxy).is_ok());
        let empty_pf = Upgrade::WebSocket {
            key: key.clone(),
            protocols: Vec::new(),
        };
        assert!(verify_switch(&empty_pf, &h, ProxyKind::PodPortForward).is_ok());
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v3.channel.k8s.io"),
        );
        assert_eq!(
            verify_switch(&ws, &h, ProxyKind::PodProxy)
                .unwrap_err()
                .code(),
            502
        );
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        // Repeated accept / subprotocol lines are refused, even when the
        // first one is valid.
        h.insert(
            "sec-websocket-accept",
            HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        assert!(verify_switch(&ws, &h, ProxyKind::PodExec).is_ok());
        h.append(
            "sec-websocket-protocol",
            HeaderValue::from_static("v5.channel.k8s.io"),
        );
        assert_eq!(
            verify_switch(&ws, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        h.append(
            "sec-websocket-accept",
            HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        assert_eq!(
            verify_switch(&ws, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        h.insert("sec-websocket-accept", HeaderValue::from_static("bm9wZQ=="));
        assert_eq!(
            verify_switch(&ws, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        let spdy = Upgrade::Spdy {
            protocols: vec!["v4.channel.k8s.io".into()],
        };
        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("Upgrade"));
        h.insert("upgrade", HeaderValue::from_static("SPDY/3.1"));
        h.insert(
            STREAM_PROTOCOL,
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        assert!(verify_switch(&spdy, &h, ProxyKind::PodExec).is_ok());
        h.append(
            STREAM_PROTOCOL,
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        assert_eq!(
            verify_switch(&spdy, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        h.remove(STREAM_PROTOCOL);
        assert_eq!(
            verify_switch(&spdy, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        assert!(verify_switch(&spdy, &h, ProxyKind::PodProxy).is_ok());
        h.insert(
            STREAM_PROTOCOL,
            HeaderValue::from_static("v3.channel.k8s.io"),
        );
        assert_eq!(
            verify_switch(&spdy, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
        h.insert(
            STREAM_PROTOCOL,
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        assert_eq!(
            verify_switch(&spdy, &h, ProxyKind::PodExec)
                .unwrap_err()
                .code(),
            502
        );
    }

    #[test]
    fn proxy_path_preserves_upstream_leading_slash_representation() {
        // Upstream `k8s.io/apiserver/pkg/endpoints/handlers/get.go:150-161`
        assert_eq!(proxy_path("").unwrap(), "");
        assert_eq!(proxy_path("/").unwrap(), "/");
        assert_eq!(proxy_path("/reports/today").unwrap(), "/reports/today");
        assert_eq!(proxy_path("/reports/today/").unwrap(), "/reports/today/");
        assert_eq!(proxy_path("reports/today").unwrap(), "/reports/today");
        assert_eq!(proxy_path("/allowed/../secret").unwrap(), "/secret");
        assert_eq!(
            proxy_path("/reports/v1%3Asummary").unwrap(),
            "/reports/v1:summary"
        );
        assert_eq!(proxy_path("/a%2f..%2fb").unwrap(), "/b");
    }

    #[test]
    fn ws_accept_answers_the_client_handshake() {
        let r = ws_accept("dGhlIHNhbXBsZSBub25jZQ==", Some("v5.channel.k8s.io"));
        assert_eq!(r.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            r.headers()["sec-websocket-accept"],
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(r.headers()["sec-websocket-protocol"], "v5.channel.k8s.io");
        assert_eq!(r.headers()["upgrade"], "websocket");
        assert!(
            ws_accept("dGhlIHNhbXBsZSBub25jZQ==", None)
                .headers()
                .get("sec-websocket-protocol")
                .is_none()
        );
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

/// F-260 (RC9-02): the dial-failure CSR hint selection is bounded by one
/// deadline.
#[cfg(test)]
mod csr_hint_tests {
    use super::*;
    use core::cell::Cell;
    use rk_api_meta::{ObjectMeta, Time};

    fn csr(name: &str, node: &str, secs: i64, conditions: &[&str]) -> CertificateSigningRequest {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let generated =
            rk_authn::generate_node_serving_csr(node, &[node.to_owned()], &[ip]).unwrap();
        let mut c = CertificateSigningRequest {
            metadata: ObjectMeta {
                name: name.to_owned(),
                creation_timestamp: Time::from_unix(secs, 0),
                ..ObjectMeta::default()
            },
            ..CertificateSigningRequest::default()
        };
        c.spec.signer_name = rk_authn::SIGNER_KUBELET_SERVING.to_owned();
        c.spec.request = Some(generated.csr_pem.into_bytes());
        for t in conditions {
            c.status
                .conditions
                .push(rk_api_certificates::CertificateSigningRequestCondition {
                    type_: (*t).to_owned(),
                    status: "True".to_owned(),
                    ..Default::default()
                });
        }
        c
    }

    #[test]
    fn csr_hint_selection_stops_at_the_deadline() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(1);
        // The clock passes the deadline after three checks.
        let checks = Cell::new(0_u32);
        let now = || {
            checks.set(checks.get() + 1);
            if checks.get() <= 3 {
                start
            } else {
                deadline + Duration::from_secs(1)
            }
        };
        let pulled = Cell::new(0_u32);
        let template = csr("node-serving-n-1", "n", 100, &[]);
        let csrs = (0..50).map(|i| {
            pulled.set(pulled.get() + 1);
            let mut c = template.clone();
            c.metadata.name = format!("node-serving-n-{i}");
            Ok(c)
        });
        let got = newest_unissued_serving_csr(csrs, "n", deadline, now);
        assert_eq!(
            pulled.get(),
            3,
            "selection must stop pulling (decoding) CSRs once the deadline passes"
        );
        assert_eq!(got, None, "an expired lookup must answer the generic error");
    }

    #[test]
    fn csr_hint_selection_picks_the_newest_unissued_match_before_the_deadline() {
        let far = Instant::now() + Duration::from_secs(3600);
        let mut issued = csr("issued", "n", 900, &["Approved"]);
        issued.status.certificate = Some(b"cert".to_vec());
        let mut other_signer = csr("other-signer", "n", 900, &[]);
        other_signer.spec.signer_name = "example.com/other".to_owned();
        let all = vec![
            csr("older", "n", 100, &[]),
            csr("newest", "n", 500, &["Approved"]),
            csr("other-node", "m", 800, &[]),
            csr("denied", "n", 800, &["Denied"]),
            csr("failed", "n", 800, &["Failed"]),
            issued,
            other_signer,
        ];
        let got = newest_unissued_serving_csr(all.into_iter().map(Ok), "n", far, Instant::now);
        assert_eq!(got, Some(("newest".to_owned(), true)));
        let decode_error = vec![
            Ok(csr("older", "n", 100, &[])),
            Err(ApiError::bad_request("undecodable")),
        ];
        assert_eq!(
            newest_unissued_serving_csr(decode_error, "n", far, Instant::now),
            None,
            "a decode error answers the generic error, as before"
        );
    }
}
