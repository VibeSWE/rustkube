//! Header and path hygiene for proxied requests and responses.
//!
//! * Hop-by-hop headers (RFC 9110 §7.6.1: `Connection` and every field it
//!   names, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`,
//!   `Proxy-Connection`, `TE`, `Trailer(s)`, `Transfer-Encoding`, `Upgrade`)
//!   never cross the proxy; a legitimate upgrade re-adds exactly
//!   `Connection: Upgrade` + the validated `Upgrade` token.
//! * The caller's API-server credentials (`Authorization`) and
//!   impersonation headers (`Impersonate-*`) are consumed by the API server
//!   (upstream `WithAuthentication` / `WithImpersonation` delete them) and
//!   never reach a kubelet, pod or service.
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

/// Removes the caller's API-server credentials and impersonation headers.
pub fn strip_credentials(h: &mut HeaderMap) {
    h.remove(header::AUTHORIZATION);
    let imp: Vec<HeaderName> = h
        .keys()
        .filter(|k| k.as_str().starts_with(IMPERSONATE_PREFIX))
        .cloned()
        .collect();
    for k in imp {
        h.remove(k);
    }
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
/// becomes `prefix` + path (+ query); other origins are left untouched.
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
        if path.starts_with('/') { path } else { "/" }
    };
    let mut out = String::with_capacity(prefix.len() + path.len());
    out.push_str(prefix.trim_end_matches('/'));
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
            ("accept", "text/html"),
            ("cookie", "a=b"),
        ] {
            h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        strip_hop_by_hop(&mut h);
        strip_credentials(&mut h);
        let mut left: Vec<_> = h.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["accept", "cookie"]);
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
        assert!(r("https://example.com/a").is_none());
        assert!(r("//evil.example/a").is_none());
        assert!(r("relative/path").is_none());
    }
}
