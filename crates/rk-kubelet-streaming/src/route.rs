//! Strict request routing: path grammar, Kubernetes name validation (no traversal, no
//! percent-encoding in path segments), HTTP method constraints and bounded query
//! parsing.

use core::fmt;

use crate::backend::{ContainerRef, PodRef, StreamRequest};

/// Longest accepted request path.
pub const MAX_PATH_LEN: usize = 1024;
/// Longest accepted raw query string (1 MiB, matching upstream Go
/// `http.DefaultMaxHeaderBytes` so long `kubectl exec` commands succeed).
pub const MAX_QUERY_LEN: usize = 1024 * 1024;
/// Most `key=value` pairs accepted in one query.
pub const MAX_QUERY_PAIRS: usize = 256;
/// Most `command` arguments accepted for `/exec`.
pub const MAX_COMMAND_ARGS: usize = 128;
/// Most ports accepted in one `/portForward` request (two channels per port must fit
/// the one-byte WebSocket channel id).
pub const MAX_PORTS: usize = rk_stream::ws::channel::MAX_PORT_FORWARD_PORTS;

/// A routed kubelet API endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// `/containerLogs/{namespace}/{pod}/{container}`.
    ContainerLogs(ContainerRef),
    /// `/exec/{namespace}/{pod}[/{uid}]/{container}`.
    Exec(ContainerRef),
    /// `/attach/{namespace}/{pod}[/{uid}]/{container}`.
    Attach(ContainerRef),
    /// `/portForward/{namespace}/{pod}[/{uid}]`.
    PortForward(PodRef),
    /// `/metrics` (kubelet Prometheus metrics).
    Metrics,
    /// `/metrics/cadvisor` (cAdvisor container Prometheus metrics).
    MetricsCadvisor,
    /// `/metrics/probes` (kubelet prober Prometheus metrics).
    MetricsProbes,
    /// `/metrics/resource`.
    MetricsResource,
    /// `/pods` (PodList of pods bound to this kubelet).
    Pods,
    /// `/runningpods/` (running pods on this kubelet).
    RunningPods,
    /// `/logs/…` (host logs, [`crate::node_logs`]).
    Logs,
    /// `/stats/summary` (upstream `stats/v1alpha1` `Summary`; `GET` or `POST`).
    StatsSummary,
    /// `/healthz`.
    Healthz,
    /// `/configz`: the kubelet's effective configuration as upstream's
    /// `component-base/configz` document, `{"kubeletconfig": {…}}` (a
    /// `kubelet.config.k8s.io/v1beta1` `KubeletConfiguration`).
    Configz,
}

/// HTTP methods a kubelet route may be called with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedMethods {
    /// `GET` only (plain responses).
    Get,
    /// `GET` or `POST` (streaming upgrades: WebSocket clients use `GET`, SPDY `POST`).
    GetOrPost,
}

impl AllowedMethods {
    /// Whether `method` is allowed.
    #[must_use]
    pub fn allows(self, method: &http::Method) -> bool {
        match self {
            Self::Get => method == http::Method::GET,
            Self::GetOrPost => method == http::Method::GET || method == http::Method::POST,
        }
    }

    /// `Allow` response header value.
    #[must_use]
    pub const fn header(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::GetOrPost => "GET, POST",
        }
    }
}

impl Route {
    /// Methods this route accepts (anything else is `405`).
    #[must_use]
    pub const fn methods(&self) -> AllowedMethods {
        match self {
            // Upstream registers `/stats/summary` for both `GET` and `POST`.
            Self::Exec(_) | Self::Attach(_) | Self::PortForward(_) | Self::StatsSummary => {
                AllowedMethods::GetOrPost
            }
            Self::ContainerLogs(_)
            | Self::Metrics
            | Self::MetricsCadvisor
            | Self::MetricsProbes
            | Self::MetricsResource
            | Self::Pods
            | Self::RunningPods
            | Self::Logs
            | Self::Healthz
            | Self::Configz => AllowedMethods::Get,
        }
    }

    /// Whether the route is a long-lived stream (counted against the stream limit).
    #[must_use]
    pub const fn is_streaming(&self) -> bool {
        matches!(
            self,
            Self::Exec(_) | Self::Attach(_) | Self::PortForward(_) | Self::ContainerLogs(_)
        )
    }
}

/// Why a path or query was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// No such endpoint (`404`).
    NotFound,
    /// Malformed path or query (`400`).
    Invalid(String),
}

impl RouteError {
    #[cold]
    fn invalid(msg: impl Into<String>) -> Self {
        Self::Invalid(msg.into())
    }

    /// HTTP status for the error.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::Invalid(_) => 400,
        }
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("404 page not found"),
            Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for RouteError {}

fn is_dns1123_label_chars(s: &str) -> bool {
    let b = s.as_bytes();
    let (Some(&first), Some(&last)) = (b.first(), b.last()) else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && (last.is_ascii_lowercase() || last.is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// DNS-1123 label: `[a-z0-9]([-a-z0-9]*[a-z0-9])?`, at most 63 bytes.
#[must_use]
pub fn is_dns1123_label(s: &str) -> bool {
    s.len() <= 63 && is_dns1123_label_chars(s)
}

/// DNS-1123 subdomain (`apimachinery/pkg/util/validation.IsDNS1123Subdomain`):
/// dot-separated `[a-z0-9]([-a-z0-9]*[a-z0-9])?` segments, total at most 253 bytes
/// (individual dot-separated segments are not capped at 63 bytes).
#[must_use]
pub fn is_dns1123_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns1123_label_chars)
}

/// Pod UID path segment: hex digits and dashes, at most 64 bytes.
#[must_use]
pub fn is_uid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
}

fn pod_ref(namespace: &str, name: &str, uid: Option<&str>) -> Result<PodRef, RouteError> {
    if !is_dns1123_label(namespace) {
        return Err(RouteError::invalid(format!(
            "invalid namespace {namespace:?}"
        )));
    }
    if !is_dns1123_subdomain(name) {
        return Err(RouteError::invalid(format!("invalid pod name {name:?}")));
    }
    if let Some(uid) = uid {
        if !is_uid(uid) {
            return Err(RouteError::invalid(format!("invalid pod uid {uid:?}")));
        }
    }
    Ok(PodRef {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        uid: uid.map(str::to_owned),
    })
}

fn container_ref(
    namespace: &str,
    pod: &str,
    uid: Option<&str>,
    container: &str,
) -> Result<ContainerRef, RouteError> {
    let pod = pod_ref(namespace, pod, uid)?;
    if !is_dns1123_label(container) {
        return Err(RouteError::invalid(format!(
            "invalid container name {container:?}"
        )));
    }
    Ok(ContainerRef {
        pod,
        container: container.to_owned(),
    })
}

/// Route a request path. Paths are matched segment by segment; empty segments, `.` /
/// `..`, percent-encoding and anything that is not a valid Kubernetes name are
/// rejected before any backend is consulted.
///
/// # Errors
/// [`RouteError::NotFound`] for unknown endpoints, [`RouteError::Invalid`] for
/// malformed names.
pub fn parse_route(path: &str) -> Result<Route, RouteError> {
    if path.len() > MAX_PATH_LEN {
        return Err(RouteError::invalid("request path too long"));
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(RouteError::NotFound);
    };
    if rest.contains('%') || rest.contains('\\') {
        return Err(RouteError::invalid(
            "encoded or escaped path segments are not allowed",
        ));
    }
    let mut segs = [""; 6];
    let mut n = 0usize;
    for seg in rest.split('/') {
        let Some(slot) = segs.get_mut(n) else {
            return Err(RouteError::NotFound);
        };
        *slot = seg;
        n += 1;
    }
    let segs = segs.get(..n).unwrap_or_default();
    if let ["healthz", ""] = segs {
        return Ok(Route::Healthz);
    }
    if segs == ["logs", ""] {
        return Ok(Route::Logs);
    }
    if segs == ["runningpods", ""] {
        return Ok(Route::RunningPods);
    }
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return Err(RouteError::invalid("empty or relative path segment"));
    }
    match *segs {
        ["healthz"] => Ok(Route::Healthz),
        ["configz"] => Ok(Route::Configz),
        ["metrics"] => Ok(Route::Metrics),
        ["metrics", "cadvisor"] => Ok(Route::MetricsCadvisor),
        ["metrics", "probes"] => Ok(Route::MetricsProbes),
        ["metrics", "resource"] => Ok(Route::MetricsResource),
        ["pods"] => Ok(Route::Pods),
        ["runningpods"] => Ok(Route::RunningPods),
        ["logs", ..] => Ok(Route::Logs),
        ["stats", "summary"] => Ok(Route::StatsSummary),
        ["containerLogs", ns, pod, c] => container_ref(ns, pod, None, c).map(Route::ContainerLogs),
        ["exec", ns, pod, c] => container_ref(ns, pod, None, c).map(Route::Exec),
        ["exec", ns, pod, uid, c] => container_ref(ns, pod, Some(uid), c).map(Route::Exec),
        ["attach", ns, pod, c] => container_ref(ns, pod, None, c).map(Route::Attach),
        ["attach", ns, pod, uid, c] => container_ref(ns, pod, Some(uid), c).map(Route::Attach),
        ["portForward", ns, pod] => pod_ref(ns, pod, None).map(Route::PortForward),
        ["portForward", ns, pod, uid] => pod_ref(ns, pod, Some(uid)).map(Route::PortForward),
        _ => Err(RouteError::NotFound),
    }
}

/// `/containerLogs` query parameter naming the exact pod UID the caller resolved.
///
/// Upstream's `/containerLogs/{namespace}/{pod}/{container}` path has no UID
/// segment (unlike `/exec`, `/attach` and `/portForward`): its kubelet binds the
/// name to the pod it currently runs. An API server that already resolved the
/// Pod object sends that UID here so a same-name replacement can never be served
/// the previous pod's log; an upstream kubelet ignores the unknown parameter.
pub const LOG_POD_UID_PARAM: &str = "podUID";

/// The optional [`LOG_POD_UID_PARAM`] of a `/containerLogs` query.
///
/// # Errors
/// A value that is not a pod UID.
pub fn log_pod_uid(query: &Query) -> Result<Option<String>, RouteError> {
    match query.get(LOG_POD_UID_PARAM) {
        None | Some("") => Ok(None),
        Some(uid) if is_uid(uid) => Ok(Some(uid.to_owned())),
        Some(uid) => Err(RouteError::invalid(format!("invalid pod uid {uid:?}"))),
    }
}

/// Decoded query string (`application/x-www-form-urlencoded`), bounded by
/// [`MAX_QUERY_LEN`] and [`MAX_QUERY_PAIRS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    pairs: Vec<(String, String)>,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> Result<String, RouteError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut it = raw.bytes();
    while let Some(b) = it.next() {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let hi = it.next().and_then(hex_val);
                let lo = it.next().and_then(hex_val);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => out.push(hi << 4 | lo),
                    _ => return Err(RouteError::invalid("malformed percent-encoding in query")),
                }
            }
            b => out.push(b),
        }
    }
    String::from_utf8(out).map_err(|_e| RouteError::invalid("query is not valid UTF-8"))
}

impl Query {
    /// Parse a raw query string (without the leading `?`).
    ///
    /// # Errors
    /// Oversized or malformed queries.
    pub fn parse(raw: &str) -> Result<Self, RouteError> {
        if raw.len() > MAX_QUERY_LEN {
            return Err(RouteError::invalid("query string too long"));
        }
        let mut pairs = Vec::new();
        for part in raw.split('&').filter(|p| !p.is_empty()) {
            if pairs.len() == MAX_QUERY_PAIRS {
                return Err(RouteError::invalid("too many query parameters"));
            }
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            pairs.push((percent_decode(k)?, percent_decode(v)?));
        }
        Ok(Self { pairs })
    }

    /// First value of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of `key`, in order.
    pub fn get_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.pairs
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Boolean parameter (`1`/`true`/`True`/`TRUE` vs `0`/`false`/…; absent → `false`).
    ///
    /// # Errors
    /// A value that is not a boolean.
    pub fn bool(&self, key: &str) -> Result<bool, RouteError> {
        match self.get(key) {
            Some("1" | "t" | "T" | "true" | "True" | "TRUE") => Ok(true),
            None | Some("" | "0" | "f" | "F" | "false" | "False" | "FALSE") => Ok(false),
            Some(v) => Err(RouteError::invalid(format!(
                "invalid boolean {v:?} for parameter {key}"
            ))),
        }
    }
}

/// Exec/attach options from the upstream kubelet query (`command`, `input`, `output`,
/// `error`, `tty`), with upstream kubelet's rules: at least one stream, `error` (stderr)
/// is dropped with a TTY, and `/exec` needs a non-empty `command`.
///
/// # Errors
/// Invalid booleans, no streams, missing or oversized `command`.
pub fn stream_request(query: &Query, exec: bool) -> Result<StreamRequest, RouteError> {
    let tty = query.bool("tty")?;
    let stdin = query.bool("input")?;
    let stdout = query.bool("output")?;
    let stderr = query.bool("error")? && !tty;
    if !stdin && !stdout && !stderr {
        return Err(RouteError::invalid(
            "you must specify at least 1 of input, output, error",
        ));
    }
    let mut command = Vec::new();
    if exec {
        for arg in query.get_all("command") {
            if command.len() == MAX_COMMAND_ARGS {
                return Err(RouteError::invalid("too many command arguments"));
            }
            command.push(arg.to_owned());
        }
        if command.is_empty() {
            return Err(RouteError::invalid("missing command"));
        }
    }
    Ok(StreamRequest {
        command,
        stdin,
        stdout,
        stderr,
        tty,
    })
}

/// `port` for WebSocket port-forward: repeated (`port=80&port=8080`) and/or
/// comma-separated (`port=80,8080`), each `1..=65535`.
///
/// # Errors
/// Missing, malformed, zero or too many ports.
pub fn ports(query: &Query) -> Result<Vec<u16>, RouteError> {
    let mut out = Vec::new();
    for value in query.get_all("port") {
        for p in value.split(',') {
            let port = p
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| RouteError::invalid(format!("invalid port {p:?}")))?;
            if out.len() == MAX_PORTS {
                return Err(RouteError::invalid("too many ports"));
            }
            out.push(port);
        }
    }
    if out.is_empty() {
        return Err(RouteError::invalid("query parameter \"port\" is required"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R1 P1-3: `/containerLogs` carries the resolved pod UID as `podUID`.
    #[test]
    fn log_pod_uid_parameter() {
        let q = |raw: &str| Query::parse(raw).unwrap();
        assert_eq!(log_pod_uid(&q("follow=true")).unwrap(), None);
        assert_eq!(log_pod_uid(&q("podUID=")).unwrap(), None);
        assert_eq!(
            log_pod_uid(&q("podUID=0a1b-2c3d&tailLines=1")).unwrap(),
            Some("0a1b-2c3d".to_owned())
        );
        assert!(log_pod_uid(&q("podUID=..%2Fetc")).is_err());
        assert!(log_pod_uid(&q("podUID=not_a_uid")).is_err());
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn routes_and_validation() {
        let r = parse_route("/containerLogs/default/web-0/nginx").unwrap();
        assert!(matches!(&r, Route::ContainerLogs(c) if c.container == "nginx"));
        assert_eq!(r.methods(), AllowedMethods::Get);
        // Mirror pod names exceed 63 bytes without dots (e.g. static-pod-envfiles-<uuid>-<node>).
        let long_mirror = "static-pod-envfiles-135500b2-0c05-42ba-80b1-5ba9310b6d4b-ip-10-0-139-48";
        let r = parse_route(&format!(
            "/containerLogs/mirror-pod-envfiles-8058/{long_mirror}/use-envfile"
        ))
        .unwrap();
        assert!(matches!(
            &r,
            Route::ContainerLogs(c) if c.pod.name == long_mirror && c.container == "use-envfile"
        ));
        assert!(parse_route(&format!("/containerLogs/ns/{}/c", "a".repeat(254))).is_err());
        let r = parse_route("/exec/kube-system/coredns-1.a/0f-ab/c1").unwrap();
        assert!(matches!(&r, Route::Exec(c) if c.pod.uid.as_deref() == Some("0f-ab")));
        assert!(matches!(
            parse_route("/portForward/ns/p").unwrap(),
            Route::PortForward(_)
        ));
        assert_eq!(
            parse_route("/metrics/resource").unwrap(),
            Route::MetricsResource
        );
        assert_eq!(parse_route("/metrics").unwrap(), Route::Metrics);
        assert_eq!(parse_route("/pods").unwrap(), Route::Pods);
        assert_eq!(parse_route("/runningpods/").unwrap(), Route::RunningPods);
        assert_eq!(parse_route("/logs/").unwrap(), Route::Logs);
        assert_eq!(parse_route("/healthz").unwrap(), Route::Healthz);
        assert_eq!(parse_route("/healthz/").unwrap(), Route::Healthz);
        for bad in [
            "/containerLogs/../etc/passwd",
            "/containerLogs/ns/pod/..",
            "/containerLogs/ns//c",
            "/containerLogs/NS/pod/c",
            "/containerLogs/ns/pod/c%2F..",
            "/exec/ns/pod/not_a_uid!/c",
            "/containerLogs/ns/-pod/c",
        ] {
            assert!(
                matches!(parse_route(bad), Err(RouteError::Invalid(_))),
                "{bad}"
            );
        }
        let r = parse_route("/configz").unwrap();
        assert_eq!(r, Route::Configz);
        assert_eq!(r.methods(), AllowedMethods::Get);
        assert!(!r.is_streaming());
        assert_eq!(parse_route("/configz/x"), Err(RouteError::NotFound));
        let r = parse_route("/stats/summary").unwrap();
        assert_eq!(r, Route::StatsSummary);
        assert_eq!(r.methods(), AllowedMethods::GetOrPost);
        assert!(!r.is_streaming());
        assert_eq!(parse_route("/stats"), Err(RouteError::NotFound));
        assert_eq!(parse_route("/stats/container"), Err(RouteError::NotFound));
        assert_eq!(parse_route("/metrics").unwrap(), Route::Metrics);
        assert_eq!(
            parse_route("/metrics/cadvisor").unwrap(),
            Route::MetricsCadvisor
        );
        assert_eq!(
            parse_route("/metrics/probes").unwrap(),
            Route::MetricsProbes
        );
        assert_eq!(parse_route("/pods").unwrap(), Route::Pods);
        assert_eq!(parse_route("/runningpods").unwrap(), Route::RunningPods);
        assert_eq!(parse_route("/runningpods/").unwrap(), Route::RunningPods);
        assert!(matches!(
            parse_route("/stats/../summary"),
            Err(RouteError::Invalid(_))
        ));
        assert_eq!(parse_route("/a/b/c/d/e/f/g"), Err(RouteError::NotFound));
        assert!(parse_route(&"/x".repeat(600)).is_err());
    }

    #[test]
    fn query_parsing() {
        let q = Query::parse("command=sh&command=-c&command=echo+a%20b&input=1&tty=true").unwrap();
        let req = stream_request(&q, true).unwrap();
        assert_eq!(req.command, ["sh", "-c", "echo a b"]);
        assert!(req.stdin && req.tty && !req.stdout && !req.stderr);
        let q = Query::parse("output=1&error=1&tty=1").unwrap();
        let req = stream_request(&q, false).unwrap();
        assert!(req.stdout && !req.stderr, "error is dropped with a tty");
        let q = Query::parse("output=1&error=1").unwrap();
        let req = stream_request(&q, false).unwrap();
        assert!(req.stdout && req.stderr && !req.tty);
        // Non-upstream apiserver parameter names (`stdin`/`stdout`/`stderr`, `ports`) are not accepted.
        assert!(
            stream_request(&Query::parse("command=sh&stdin=1&stdout=1").unwrap(), true).is_err()
        );
        assert!(stream_request(&Query::parse("command=x").unwrap(), true).is_err());
        assert!(stream_request(&Query::parse("output=1").unwrap(), true).is_err());
        assert!(Query::parse("a=%zz").is_err());
        assert!(Query::parse("input=maybe").unwrap().bool("input").is_err());
        assert_eq!(
            ports(&Query::parse("port=80,443&port=8080").unwrap()).unwrap(),
            [80, 443, 8080]
        );
        assert_eq!(
            ports(&Query::parse("port=80&port=8080").unwrap()).unwrap(),
            [80, 8080]
        );
        assert!(ports(&Query::parse("ports=80").unwrap()).is_err());
        assert!(ports(&Query::parse("port=0").unwrap()).is_err());
        assert!(ports(&Query::parse("").unwrap()).is_err());
    }
}
