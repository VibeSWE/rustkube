//! Path grammar of the connect subresources and their upstream
//! (`k8s.io/apiserver` `requestinfo.go`) authorization attributes.
//!
//! ```text
//! /api/v1/namespaces/{ns}/pods/{name}/log                      get              pods/log
//! /api/v1/namespaces/{ns}/pods/{name}/exec                     get|create (+create) pods/exec
//! /api/v1/namespaces/{ns}/pods/{name}/attach                   get|create (+create) pods/attach
//! /api/v1/namespaces/{ns}/pods/{name}/portforward              get|create (+create) pods/portforward
//! /api/v1/namespaces/{ns}/pods/{[scheme:]name[:port]}/proxy[/…]      method verb  pods/proxy
//! /api/v1/namespaces/{ns}/services/{[scheme:]name[:port]}/proxy[/…]  method verb  services/proxy
//! /api/v1/nodes/{[scheme:]name[:port]}/proxy[/…]                     method verb  nodes/proxy
//! ```
//!
//! The authorized `name` is the raw `{[scheme:]name[:port]}` path segment,
//! exactly like upstream's `RequestInfo.Name`.

use http::Method;

use crate::error::{ApiError, ApiResult};

/// Which connect subresource a request addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    /// `pods/log` (kubelet `/containerLogs`).
    PodLog,
    /// `pods/exec` (kubelet `/exec`).
    PodExec,
    /// `pods/attach` (kubelet `/attach`).
    PodAttach,
    /// `pods/portforward` (kubelet `/portForward`).
    PodPortForward,
    /// `pods/proxy` (HTTP to the pod IP).
    PodProxy,
    /// `services/proxy` (HTTP to a ready endpoint of the Service).
    ServiceProxy,
    /// `nodes/proxy` (the kubelet, or another port on the node address).
    NodeProxy,
}

/// Upstream `ConnectMethods()` of `ProxyREST`.
const PROXY_METHODS: [Method; 7] = [
    Method::GET,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::HEAD,
    Method::OPTIONS,
];

impl ProxyKind {
    /// Plural resource.
    #[must_use]
    pub const fn resource(self) -> &'static str {
        match self {
            Self::PodLog
            | Self::PodExec
            | Self::PodAttach
            | Self::PodPortForward
            | Self::PodProxy => "pods",
            Self::ServiceProxy => "services",
            Self::NodeProxy => "nodes",
        }
    }

    /// Subresource.
    #[must_use]
    pub const fn subresource(self) -> &'static str {
        match self {
            Self::PodLog => "log",
            Self::PodExec => "exec",
            Self::PodAttach => "attach",
            Self::PodPortForward => "portforward",
            Self::PodProxy | Self::ServiceProxy | Self::NodeProxy => "proxy",
        }
    }

    /// `exec` / `attach` / `portforward`: an HTTP/1.1 upgrade is mandatory and
    /// `create` is always authorized in addition to the method verb
    /// (`AuthorizePodWebsocketUpgradeCreatePermission`, beta and on by
    /// default since v1.35).
    #[must_use]
    pub const fn is_streaming(self) -> bool {
        matches!(self, Self::PodExec | Self::PodAttach | Self::PodPortForward)
    }

    /// Every subresource but `pods/log` is a `rest.Connecter`: `dryRun` is
    /// refused and `CONNECT` admission runs (upstream `ConnectResource`).
    #[must_use]
    pub const fn is_connect(self) -> bool {
        !matches!(self, Self::PodLog)
    }

    /// Kind of the decoded options object (`CONNECT` admission object,
    /// discovery kind).
    #[must_use]
    pub const fn options_kind(self) -> &'static str {
        match self {
            Self::PodLog => "PodLogOptions",
            Self::PodExec => "PodExecOptions",
            Self::PodAttach => "PodAttachOptions",
            Self::PodPortForward => "PodPortForwardOptions",
            Self::PodProxy => "PodProxyOptions",
            Self::ServiceProxy => "ServiceProxyOptions",
            Self::NodeProxy => "NodeProxyOptions",
        }
    }

    /// `pods|services|nodes/proxy`.
    #[must_use]
    pub const fn is_proxy(self) -> bool {
        matches!(self, Self::PodProxy | Self::ServiceProxy | Self::NodeProxy)
    }

    /// Whether the subresource is served for `method` (upstream
    /// `ConnectMethods()` / the `LogREST` getter).
    #[must_use]
    pub fn allows(self, method: &Method) -> bool {
        match self {
            Self::PodLog => method == Method::GET,
            Self::PodExec | Self::PodAttach | Self::PodPortForward => {
                method == Method::GET || method == Method::POST
            }
            Self::PodProxy | Self::ServiceProxy | Self::NodeProxy => PROXY_METHODS.contains(method),
        }
    }
}

/// Upstream `RequestInfoFactory` verb of a named-resource request:
/// `POST` → `create`, `GET` / `HEAD` → `get`, `PUT` → `update`, `PATCH` →
/// `patch`, `DELETE` → `delete`, anything else (`OPTIONS`) → `""`.
#[must_use]
pub fn verb_for(method: &Method) -> &'static str {
    match *method {
        Method::POST => "create",
        Method::GET | Method::HEAD => "get",
        Method::PUT => "update",
        Method::PATCH => "patch",
        Method::DELETE => "delete",
        _ => "",
    }
}

/// A routed connect-subresource request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyRoute {
    /// Subresource.
    pub kind: ProxyKind,
    /// Namespace (`""` for nodes).
    pub namespace: String,
    /// Percent-decoded `{[scheme:]name[:port]}` segment (the authorized name).
    pub id: String,
    /// Raw path after `/proxy` (`""` or starting with `/`; proxy kinds only).
    pub rest: String,
}

impl ProxyRoute {
    /// Routes `path`; `None` when it is not a connect subresource (the
    /// request then falls through to the regular REST pipeline).
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        let tail = path.strip_prefix("/api/v1/")?;
        let mut it = tail.splitn(6, '/');
        let first = it.next()?;
        if first == "nodes" {
            let id = it.next()?;
            if it.next()? != "proxy" {
                return None;
            }
            // `/api/v1/nodes/{id}/proxy`
            let rest = rest_after(path, "/api/v1/nodes/".len() + id.len() + "/proxy".len())?;
            return Some(Self {
                kind: ProxyKind::NodeProxy,
                namespace: String::new(),
                id: decode_segment(id)?,
                rest,
            });
        }
        if first != "namespaces" {
            return None;
        }
        let ns = it.next()?;
        let resource = it.next()?;
        let id = it.next()?;
        let sub = it.next()?;
        let more = it.next();
        let kind = match (resource, sub) {
            ("pods", "log") => ProxyKind::PodLog,
            ("pods", "exec") => ProxyKind::PodExec,
            ("pods", "attach") => ProxyKind::PodAttach,
            ("pods", "portforward") => ProxyKind::PodPortForward,
            ("pods", "proxy") => ProxyKind::PodProxy,
            ("services", "proxy") => ProxyKind::ServiceProxy,
            _ => return None,
        };
        let rest = if kind.is_proxy() {
            // `/api/v1/namespaces/{ns}/{resource}/{id}/proxy`
            let at = "/api/v1/namespaces/".len()
                + ns.len()
                + 1
                + resource.len()
                + 1
                + id.len()
                + "/proxy".len();
            rest_after(path, at)?
        } else if more.is_some() {
            return None;
        } else {
            String::new()
        };
        Some(Self {
            kind,
            namespace: decode_segment(ns)?,
            id: decode_segment(id)?,
            rest,
        })
    }

    /// Splits [`Self::id`] (`name`, `name:port` or `scheme:name:port`) for
    /// the proxy kinds; streaming kinds take the id as a plain name.
    ///
    /// # Errors
    /// `400` for a malformed id (upstream `invalid pod request "…"`).
    pub fn target(&self) -> ApiResult<SchemeNamePort<'_>> {
        if !self.kind.is_proxy() {
            return Ok(SchemeNamePort {
                scheme: "",
                name: &self.id,
                port: "",
            });
        }
        split_scheme_name_port(&self.id).ok_or_else(|| {
            let what = match self.kind {
                ProxyKind::ServiceProxy => "service",
                ProxyKind::NodeProxy => "node",
                _ => "pod",
            };
            ApiError::bad_request(format!("invalid {what} request {:?}", self.id))
        })
    }
}

/// The verbatim suffix of `path` after the `/proxy` segment ending at byte
/// `at` (`""` or `/…`).
fn rest_after(path: &str, at: usize) -> Option<String> {
    let rest = path.get(at..)?;
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest.to_owned())
    } else {
        // `/proxyfoo`: not the proxy subresource.
        None
    }
}

/// Percent-decodes one path segment; `None` for malformed escapes,
/// non-UTF-8, an empty segment, or a decoded `/`, `\` or control byte.
fn decode_segment(raw: &str) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let b = raw.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hi = hex(*b.get(i + 1)?)?;
            let lo = hex(*b.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    if s.is_empty() || s.chars().any(|c| c == '/' || c == '\\' || c.is_control()) {
        return None;
    }
    Some(s)
}

pub(crate) const fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `utilnet.SplitSchemeNamePort` result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeNamePort<'a> {
    /// `""`, `http` or `https`.
    pub scheme: &'a str,
    /// Object name.
    pub name: &'a str,
    /// `""`, a number, or a port name.
    pub port: &'a str,
}

/// Upstream `utilnet.SplitSchemeNamePort`: `name`, `name:port` or
/// `scheme:name:port`, scheme in {`""`, `http`, `https`}, name non-empty.
#[must_use]
pub fn split_scheme_name_port(id: &str) -> Option<SchemeNamePort<'_>> {
    let mut parts = id.split(':');
    let (a, b, c) = (parts.next(), parts.next(), parts.next());
    if parts.next().is_some() {
        return None;
    }
    let r = match (a, b, c) {
        (Some(name), None, None) => SchemeNamePort {
            scheme: "",
            name,
            port: "",
        },
        (Some(name), Some(port), None) => SchemeNamePort {
            scheme: "",
            name,
            port,
        },
        (Some(scheme), Some(name), Some(port)) => SchemeNamePort { scheme, name, port },
        _ => return None,
    };
    (!r.name.is_empty() && matches!(r.scheme, "" | "http" | "https")).then_some(r)
}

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

/// DNS-1123 label (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, ≤ 63 bytes).
#[must_use]
pub fn is_dns1123_label(s: &str) -> bool {
    s.len() <= 63 && is_dns1123_label_chars(s)
}

/// DNS-1123 subdomain (`apimachinery/pkg/util/validation.IsDNS1123Subdomain`):
/// dot-separated `[a-z0-9]([-a-z0-9]*[a-z0-9])?` segments, total ≤ 253 bytes
/// (upstream does not cap individual dot-separated segments at 63 bytes, so
/// mirror pod names like `static-pod-envfiles-<uuid>-<node>` are valid).
#[must_use]
pub fn is_dns1123_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns1123_label_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_every_connect_subresource() {
        let r = ProxyRoute::parse("/api/v1/namespaces/default/pods/web/log").unwrap();
        assert_eq!(
            (r.kind, r.namespace.as_str(), r.id.as_str()),
            (ProxyKind::PodLog, "default", "web")
        );
        for (sub, kind) in [
            ("exec", ProxyKind::PodExec),
            ("attach", ProxyKind::PodAttach),
            ("portforward", ProxyKind::PodPortForward),
        ] {
            let r = ProxyRoute::parse(&format!("/api/v1/namespaces/ns/pods/p/{sub}")).unwrap();
            assert_eq!(r.kind, kind);
            assert!(r.kind.is_streaming());
            assert!(ProxyRoute::parse(&format!("/api/v1/namespaces/ns/pods/p/{sub}/x")).is_none());
        }
        let r = ProxyRoute::parse("/api/v1/namespaces/ns/pods/https:p:8443/proxy/a/b/").unwrap();
        assert_eq!(r.kind, ProxyKind::PodProxy);
        assert_eq!(r.rest, "/a/b/");
        assert_eq!(
            r.target().unwrap(),
            SchemeNamePort {
                scheme: "https",
                name: "p",
                port: "8443"
            }
        );
        let r = ProxyRoute::parse("/api/v1/namespaces/ns/services/svc%3Ahttp/proxy").unwrap();
        assert_eq!(
            (r.kind, r.id.as_str(), r.rest.as_str()),
            (ProxyKind::ServiceProxy, "svc:http", "")
        );
        let r = ProxyRoute::parse("/api/v1/nodes/n1:10255/proxy/stats").unwrap();
        assert_eq!(
            (r.kind, r.namespace.as_str(), r.rest.as_str()),
            (ProxyKind::NodeProxy, "", "/stats")
        );
        // Not connect subresources: fall through to the REST pipeline.
        for p in [
            "/api/v1/namespaces/ns/pods/p",
            "/api/v1/namespaces/ns/pods/p/status",
            "/api/v1/namespaces/ns/pods/p/proxyx",
            "/api/v1/namespaces/ns/configmaps/c/proxy",
            "/api/v1/nodes/n1",
            "/apis/apps/v1/namespaces/ns/deployments/d/proxy",
            "/api/v1/namespaces/ns/pods/a%2Fb/log",
            "/api/v1/namespaces/ns/pods/%zz/log",
        ] {
            assert!(ProxyRoute::parse(p).is_none(), "{p}");
        }
    }

    #[test]
    fn upstream_verb_and_method_tables() {
        assert_eq!(verb_for(&Method::POST), "create");
        assert_eq!(verb_for(&Method::GET), "get");
        assert_eq!(verb_for(&Method::HEAD), "get");
        assert_eq!(verb_for(&Method::PUT), "update");
        assert_eq!(verb_for(&Method::PATCH), "patch");
        assert_eq!(verb_for(&Method::DELETE), "delete");
        assert_eq!(verb_for(&Method::OPTIONS), "");
        assert!(ProxyKind::PodLog.allows(&Method::GET));
        assert!(!ProxyKind::PodLog.allows(&Method::POST));
        assert!(ProxyKind::PodExec.allows(&Method::POST));
        assert!(!ProxyKind::PodExec.allows(&Method::PUT));
        assert!(ProxyKind::NodeProxy.allows(&Method::OPTIONS));
        assert!(!ProxyKind::NodeProxy.allows(&Method::CONNECT));
    }

    #[test]
    fn split_scheme_name_port_matches_upstream() {
        assert!(split_scheme_name_port("a:b:c:d").is_none());
        assert!(split_scheme_name_port("ftp:a:1").is_none());
        assert!(split_scheme_name_port(":80").is_none());
        assert_eq!(split_scheme_name_port("https:a:").unwrap().port, "");
        assert_eq!(split_scheme_name_port("a:http").unwrap().port, "http");
        assert!(is_dns1123_subdomain("web-0.a"));
        assert!(!is_dns1123_subdomain("Web"));
        assert!(!is_dns1123_label("a.b"));
        // Mirror pod names exceed 63 bytes without dots (upstream IsDNS1123Subdomain allows <= 253).
        let long_mirror = "static-pod-envfiles-135500b2-0c05-42ba-80b1-5ba9310b6d4b-ip-10-0-139-48";
        assert!(long_mirror.len() > 63);
        assert!(is_dns1123_subdomain(long_mirror));
        assert!(is_dns1123_subdomain(&"a".repeat(253)));
        assert!(!is_dns1123_subdomain(&"a".repeat(254)));
        assert!(!is_dns1123_label(long_mirror));
    }
}
