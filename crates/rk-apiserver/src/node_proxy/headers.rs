//! Header and path hygiene for proxied requests and responses.
//!
//! * Hop-by-hop headers (RFC 9110 §7.6.1: `Connection` and every field it
//!   names, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`,
//!   `Proxy-Connection`, `TE`, `Trailer(s)`, `Transfer-Encoding`, `Upgrade`)
//!   never cross the proxy; a legitimate upgrade re-adds exactly
//!   `Connection: Upgrade` + the validated `Upgrade` token.
//! * The caller's API-server credentials (`Authorization`), impersonation
//!   headers (`Impersonate-*`) and front-proxy identity headers
//!   (`X-Remote-User`, `X-Remote-Group`, `X-Remote-Extra-*`) are consumed by
//!   the API server (upstream `WithAuthentication` / `WithImpersonation` /
//!   the request-header authenticator delete them) and never reach a
//!   kubelet, pod or service — a backend trusting the front-proxy protocol
//!   can never be handed a caller-chosen identity.
//! * Browser CORS policy headers (`Access-Control-Allow-*`) of a proxied
//!   backend never reach the client (upstream `removeCORSHeaders`): a pod
//!   cannot widen the API server origin's CORS policy.
//! * Proxied paths are cleaned like Go `path.Join` (`.` / `..`, including
//!   their percent-encoded forms, can never climb above the proxy root;
//!   encoded `/` / `\` and control bytes are refused).

use http::HeaderMap;
use http::header::{self, HeaderName, HeaderValue};

use super::route::hex;
use crate::error::{ApiError, ApiResult};

/// Static hop-by-hop field names (lower-case).
const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Every impersonation header starts with this lower-case prefix.
const IMPERSONATE_PREFIX: &str = "impersonate-";
/// Front-proxy (`--requestheader-*`) identity headers (lower-case).
const REMOTE_IDENTITY: [&str; 2] = ["x-remote-user", "x-remote-group"];
/// Front-proxy extra-attribute headers start with this lower-case prefix.
const REMOTE_EXTRA_PREFIX: &str = "x-remote-extra-";

/// Backend CORS policy headers removed from proxied responses (upstream
/// `upgradeaware.go` `removeCORSHeaders`).
pub const CORS_RESPONSE_HEADERS: [&str; 4] = [
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
];

/// Whether `name` is a static hop-by-hop field.
#[must_use]
pub fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// Removes every hop-by-hop field, including the ones the `Connection`
/// header nominates.
pub fn strip_hop_by_hop(h: &mut HeaderMap) {
    let nominated: Vec<String> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    for n in nominated {
        h.remove(n.as_str());
    }
    for n in HOP_BY_HOP {
        h.remove(n);
    }
}

/// Whether `name` (lower-case, as [`HeaderName`] stores it) carries a
/// caller identity the API server already consumed.
fn is_identity_header(name: &str) -> bool {
    name.starts_with(IMPERSONATE_PREFIX)
        || name.starts_with(REMOTE_EXTRA_PREFIX)
        || REMOTE_IDENTITY.contains(&name)
}

/// Removes the caller's API-server credentials, impersonation headers and
/// front-proxy identity headers (`X-Remote-User`, `X-Remote-Group`,
/// `X-Remote-Extra-*`; header names are case-insensitive).
pub fn strip_credentials(h: &mut HeaderMap) {
    h.remove(header::AUTHORIZATION);
    let identity: Vec<HeaderName> = h
        .keys()
        .filter(|k| is_identity_header(k.as_str()))
        .cloned()
        .collect();
    for k in identity {
        h.remove(k);
    }
}

/// Removes the backend's CORS policy headers ([`CORS_RESPONSE_HEADERS`]).
pub fn strip_cors(h: &mut HeaderMap) {
    for n in CORS_RESPONSE_HEADERS {
        h.remove(n);
    }
}

/// Upstream `proxyRedirectsforRootPath`: a plain `GET` / `HEAD` of the bare
/// proxy root (`…/proxy`, empty suffix) is answered with a `301` to
/// `…/proxy/`, keeping the raw query. Returns the `Location`.
#[must_use]
pub fn root_redirect(request_path: &str, raw_query: Option<&str>) -> String {
    let mut loc = String::with_capacity(request_path.len() + 2 + raw_query.map_or(0, str::len));
    loc.push_str(request_path);
    loc.push('/');
    if let Some(q) = raw_query.filter(|q| !q.is_empty()) {
        loc.push('?');
        loc.push_str(q);
    }
    loc
}

/// The comma-separated tokens of every `name` field line (lower-cased).
pub fn tokens(h: &HeaderMap, name: &HeaderName) -> Vec<String> {
    h.get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Cleans the raw proxied path suffix (`""` or `/…`) into an absolute
/// origin-form path: `.` / `..` segments (also `%2e`-encoded) are resolved
/// without ever climbing above `/`, empty segments collapse, a trailing
/// slash is preserved (upstream `JoinPreservingTrailingSlash`).
///
/// # Errors
/// `400` for control bytes, backslashes, encoded `/` / `\`, or malformed
/// percent-encoding.
pub fn clean_path(raw: &str) -> ApiResult<String> {
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b == b'\\' || b == b' ')
    {
        return Err(ApiError::bad_request("invalid characters in proxy path"));
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match decoded_dots(seg)? {
            Dots::Empty | Dots::One => {}
            Dots::Two => {
                segs.pop();
            }
            Dots::Other => segs.push(seg),
        }
    }
    let mut out = String::with_capacity(raw.len() + 1);
    for s in &segs {
        out.push('/');
        out.push_str(s);
    }
    let trailing = raw.len() > 1 && raw.ends_with('/');
    if out.is_empty() || trailing {
        out.push('/');
    }
    Ok(out)
}

enum Dots {
    Empty,
    One,
    Two,
    Other,
}

fn decoded_dots(seg: &str) -> ApiResult<Dots> {
    if seg.is_empty() {
        return Ok(Dots::Empty);
    }
    let b = seg.as_bytes();
    let mut dots = 0_usize;
    let mut other = false;
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let byte = if c == b'%' {
            let v = b
                .get(i + 1)
                .and_then(|&h| hex(h))
                .zip(b.get(i + 2).and_then(|&l| hex(l)));
            let Some((hi, lo)) = v else {
                return Err(ApiError::bad_request(
                    "malformed percent-encoding in proxy path",
                ));
            };
            i += 3;
            let d = (hi << 4) | lo;
            if d == b'/' || d == b'\\' || d.is_ascii_control() {
                return Err(ApiError::bad_request(
                    "encoded path separators are not allowed in proxy paths",
                ));
            }
            d
        } else {
            i += 1;
            c
        };
        if byte == b'.' {
            dots += 1;
        } else {
            other = true;
        }
    }
    Ok(match (other, dots) {
        (false, 1) => Dots::One,
        (false, 2) => Dots::Two,
        _ => Dots::Other,
    })
}

/// Rewrites a backend `Location` so redirects stay inside the proxy:
/// an absolute path, or an absolute URL whose authority is the backend's,
/// becomes `prefix` + path (+ query / fragment, also when they follow the
/// authority directly: `http://backend?x=1` → `prefix/?x=1`); other origins
/// are left untouched.
#[must_use]
pub fn rewrite_location(
    loc: &HeaderValue,
    backend_authority: &str,
    prefix: &str,
) -> Option<HeaderValue> {
    let s = loc.to_str().ok()?;
    let path = if s.starts_with('/') && !s.starts_with("//") {
        s
    } else {
        let rest = s
            .strip_prefix("http://")
            .or_else(|| s.strip_prefix("https://"))?;
        let (authority, path) = rest.find(['/', '?', '#']).map_or((rest, "/"), |i| {
            (rest.get(..i).unwrap_or(rest), rest.get(i..).unwrap_or("/"))
        });
        if !authority.eq_ignore_ascii_case(backend_authority) {
            return None;
        }
        path
    };
    let mut out = String::with_capacity(prefix.len() + path.len() + 1);
    out.push_str(prefix.trim_end_matches('/'));
    if !path.starts_with('/') {
        // `?query` / `#fragment` right after the authority: the root path.
        out.push('/');
    }
    out.push_str(path);
    HeaderValue::from_str(&out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hop_by_hop_credentials_and_nominated_fields() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("connection", "keep-alive, X-Secret"),
            ("keep-alive", "timeout=5"),
            ("x-secret", "1"),
            ("te", "trailers"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("proxy-authorization", "Basic x"),
            ("authorization", "Bearer api-server-token"),
            ("impersonate-user", "root"),
            ("impersonate-extra-scopes", "x"),
            ("x-remote-user", "system:admin"),
            ("x-remote-group", "system:masters"),
            ("x-remote-extra-scopes", "all"),
            ("x-remote-extra-", "empty-suffix"),
            ("x-remote-userx", "not-an-identity-header"),
            ("accept", "text/html"),
            ("cookie", "a=b"),
        ] {
            h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        strip_hop_by_hop(&mut h);
        strip_credentials(&mut h);
        let mut left: Vec<_> = h.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["accept", "cookie", "x-remote-userx"]);
    }

    #[test]
    fn strips_backend_cors_policy() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("access-control-allow-origin", "*"),
            ("access-control-allow-credentials", "true"),
            ("access-control-allow-headers", "authorization"),
            ("access-control-allow-methods", "DELETE"),
            ("access-control-expose-headers", "x-kept"),
            ("content-type", "text/html"),
        ] {
            h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        strip_cors(&mut h);
        let mut left: Vec<_> = h.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["access-control-expose-headers", "content-type"]);
    }

    #[test]
    fn root_redirect_keeps_the_query() {
        let p = "/api/v1/namespaces/ns/pods/web/proxy";
        assert_eq!(root_redirect(p, None), format!("{p}/"));
        assert_eq!(root_redirect(p, Some("")), format!("{p}/"));
        assert_eq!(root_redirect(p, Some("a=1&b=2")), format!("{p}/?a=1&b=2"));
    }

    #[test]
    fn cleans_paths_like_go_path_join() {
        for (raw, want) in [
            ("", "/"),
            ("/", "/"),
            ("/a/b", "/a/b"),
            ("/a/b/", "/a/b/"),
            ("/a/../../etc/passwd", "/etc/passwd"),
            ("/%2e%2e/%2E%2e/x", "/x"),
            ("/a/./b//c", "/a/b/c"),
            ("/..", "/"),
            ("/a%20b", "/a%20b"),
        ] {
            assert_eq!(clean_path(raw).unwrap(), want, "{raw}");
        }
        for bad in ["/a%2fb", "/a%5Cb", "/a\\b", "/%zz", "/a\u{7}"] {
            assert_eq!(clean_path(bad).unwrap_err().code(), 400, "{bad}");
        }
    }

    #[test]
    fn rewrites_backend_locations_only() {
        let p = "/api/v1/namespaces/ns/pods/web:8080/proxy";
        let r =
            |l: &'static str| rewrite_location(&HeaderValue::from_static(l), "10.0.0.1:8080", p);
        assert_eq!(
            r("/login?x=1").unwrap(),
            "/api/v1/namespaces/ns/pods/web:8080/proxy/login?x=1"
        );
        assert_eq!(
            r("http://10.0.0.1:8080/a").unwrap(),
            "/api/v1/namespaces/ns/pods/web:8080/proxy/a"
        );
        assert_eq!(
            r("http://10.0.0.1:8080").unwrap(),
            "/api/v1/namespaces/ns/pods/web:8080/proxy/"
        );
        assert_eq!(
            r("http://10.0.0.1:8080?next=%2Fa#frag").unwrap(),
            "/api/v1/namespaces/ns/pods/web:8080/proxy/?next=%2Fa#frag"
        );
        assert_eq!(
            r("http://10.0.0.1:8080#top").unwrap(),
            "/api/v1/namespaces/ns/pods/web:8080/proxy/#top"
        );
        assert_eq!(
            r("/a/b?c=d#e").unwrap(),
            "/api/v1/namespaces/ns/pods/web:8080/proxy/a/b?c=d#e"
        );
        assert!(r("https://example.com/a").is_none());
        assert!(r("//evil.example/a").is_none());
        assert!(r("relative/path").is_none());
    }
}
