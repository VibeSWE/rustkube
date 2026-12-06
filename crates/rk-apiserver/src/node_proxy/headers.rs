//! Header and path hygiene for proxied requests and responses.
//!
//! * Hop-by-hop headers (RFC 9110 §7.6.1: `Connection` and every field it
//!   names, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`,
//!   `Proxy-Connection`, `TE`, `Trailer(s)`, `Transfer-Encoding`, `Upgrade`)
//!   never cross the proxy; a legitimate upgrade re-adds exactly
//!   `Connection: Upgrade` + the validated `Upgrade` token.
//! * The caller's API-server credentials (`Authorization`), impersonation
//!   headers (`Impersonate-*`) and front-proxy identity headers
//!   (`X-Remote-User`, `X-Remote-Uid`, `X-Remote-Group`, `X-Remote-Extra-*`)
//!   are consumed by the API server (upstream `WithAuthentication` /
//!   `WithImpersonation` / the request-header authenticator delete them) and
//!   never reach a kubelet, pod or service — a backend trusting the
//!   front-proxy protocol can never be handed a caller-chosen identity.
//! * Browser CORS policy headers (`Access-Control-Allow-*`) of a proxied
//!   backend never reach the client (upstream `removeCORSHeaders`): a pod
//!   cannot widen the API server origin's CORS policy.
//! * Proxied paths are cleaned like Go `path.Join` (`.` / `..`, including
//!   their percent-encoded forms, can never climb above the proxy root;
//!   encoded `/` / `\` and control bytes are refused).

use std::io::{Read, Write};
use std::net::IpAddr;

use flate2::Compression;
use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::write::{DeflateEncoder, GzEncoder};
use http::HeaderMap;
use http::header::{self, HeaderName, HeaderValue};

use super::route::hex;
use crate::aggregation::IdentityHeaders;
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
/// Standard front-proxy (`--requestheader-*`) identity headers cleared by
/// upstream `pkg/endpoints/filters/authentication.go:56-61,93-99` (lower-case).
const REMOTE_IDENTITY: [&str; 3] = ["x-remote-user", "x-remote-uid", "x-remote-group"];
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
/// standard front-proxy identity headers (`X-Remote-User`, `X-Remote-Uid`,
/// `X-Remote-Group`, `X-Remote-Extra-*`; header names are case-insensitive),
/// matching upstream `pkg/endpoints/filters/authentication.go:90-99` and
/// `pkg/endpoints/filters/impersonation/impersonation.go:173-180`.
pub fn strip_credentials(h: &mut HeaderMap) {
    strip_credentials_with(h, None);
}

/// Like [`strip_credentials`], and also removes any custom configured
/// front-proxy request-header names / extra prefixes
/// (`pkg/endpoints/filters/authentication.go:102-110`).
pub fn strip_credentials_with(h: &mut HeaderMap, extra_identity: Option<&IdentityHeaders>) {
    h.remove(header::AUTHORIZATION);
    let identity: Vec<HeaderName> = h
        .keys()
        .filter(|k| is_identity_header(k.as_str()))
        .cloned()
        .collect();
    for k in identity {
        h.remove(k);
    }
    if let Some(custom) = extra_identity {
        custom.strip(h);
    }
}

/// Appends `client_ip` to `X-Forwarded-For`, folding any prior values into one
/// comma+space separated list, matching upstream
/// `apimachinery/pkg/util/net/http.go:380-391` (`AppendForwardedForHeader`) and
/// Go `httputil.NewSingleHostReverseProxy`.
pub fn append_forwarded_for(h: &mut HeaderMap, client_ip: IpAddr) {
    let mut combined = String::new();
    for v in h.get_all("x-forwarded-for") {
        if let Ok(s) = v.to_str() {
            if !combined.is_empty() {
                combined.push_str(", ");
            }
            combined.push_str(s);
        }
    }
    let ip_str = client_ip.to_string();
    if !combined.is_empty() {
        combined.push_str(", ");
    }
    combined.push_str(&ip_str);
    if let Ok(v) = HeaderValue::from_str(&combined) {
        h.insert(HeaderName::from_static("x-forwarded-for"), v);
    }
}

/// Computes `X-Forwarded-Uri` like upstream
/// `apimachinery/pkg/util/proxy/transport.go:86-90`:
/// `path.Join(prefix, backend_path)` with a trailing `/` preserved when
/// `backend_path` ends with `/`.
#[must_use]
pub fn forwarded_uri(prefix: &str, backend_path: &str) -> String {
    let base = prefix.trim_end_matches('/');
    let rel = backend_path.trim_start_matches('/');
    let mut out = String::with_capacity(base.len() + 1 + rel.len() + 1);
    out.push_str(base);
    if !rel.is_empty() {
        out.push('/');
        out.push_str(rel);
    }
    if backend_path.ends_with('/') && !out.ends_with('/') {
        out.push('/');
    }
    out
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

/// Parameters for upstream `proxy.Transport.rewriteURL`
/// (`apimachinery/pkg/util/proxy/transport.go:136-174`).
#[derive(Clone, Copy, Debug)]
pub struct UrlRewriter<'a> {
    /// Scheme of the incoming request URI (`t.Scheme`, empty for origin-form requests).
    pub scheme: &'a str,
    /// Host of the incoming request URI (`t.Host`, empty for origin-form requests).
    pub host: &'a str,
    /// Proxy prefix (`t.PathPrepend`, without trailing `/`).
    pub path_prepend: &'a str,
    /// Backend `req.URL.Host` (`sourceURL.Host`).
    pub source_url_host: &'a str,
    /// Incoming `req.Host` (`sourceRequestHost`).
    pub source_request_host: &'a str,
}

impl UrlRewriter<'_> {
    /// Rewrites a single URL string (`Location` header or HTML attribute)
    /// matching upstream `apimachinery/pkg/util/proxy/transport.go:136-174`.
    /// Returns `Some(rewritten)` if the URL changed, or `None` if left as-is.
    #[must_use]
    pub fn rewrite_str(&self, raw: &str) -> Option<String> {
        let prefix = self.path_prepend.trim_end_matches('/');
        // Parse scheme/authority/path/tail like Go `url.Parse` for HTTP(S) and
        // origin-form paths; protocol-relative (`//other/...`) or relative
        // paths (`relative/path`, `mailto:...`, `#frag`, `?q`) are left alone
        // unless their host matches sourceURL.Host or sourceRequestHost.
        let (orig_scheme, orig_host, path, tail) = split_url_parts(raw)?;
        let is_different_host = !orig_host.is_empty()
            && !orig_host.eq_ignore_ascii_case(self.source_url_host)
            && (self.source_request_host.is_empty()
                || !orig_host.eq_ignore_ascii_case(self.source_request_host));
        if is_different_host {
            return None;
        }
        // Absolute URL with matching host but empty path (e.g. `http://10.0.0.1:8080`
        // or `http://10.0.0.1:8080?x=1`): normalize empty path to `/` so existing
        // same-origin root redirects stay inside the proxy; bare relative paths
        // (no host, not starting with `/`) are never rewritten.
        if orig_host.is_empty() && !path.starts_with('/') {
            return None;
        }
        let keep_req_host = !orig_host.is_empty()
            && !self.source_request_host.is_empty()
            && orig_host.eq_ignore_ascii_case(self.source_request_host)
            && self.scheme.is_empty()
            && self.host.is_empty();
        let (new_scheme, new_host) = if keep_req_host {
            (orig_scheme, orig_host)
        } else {
            (self.scheme, self.host)
        };
        let effective_path = if path.is_empty() { "/" } else { path };
        // Upstream `transport.go:164`: do not double-prefix a URL whose path
        // already begins with `t.PathPrepend` (at a path segment boundary).
        let already_prefixed = !prefix.is_empty()
            && effective_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        let new_path = if already_prefixed {
            effective_path.to_owned()
        } else {
            join_prefix_path(prefix, effective_path)
        };
        let mut out = String::with_capacity(
            new_scheme.len() + new_host.len() + new_path.len() + tail.len() + 4,
        );
        if !new_scheme.is_empty() {
            out.push_str(new_scheme);
            out.push_str("://");
            out.push_str(new_host);
        } else if !new_host.is_empty() {
            out.push_str("//");
            out.push_str(new_host);
        }
        out.push_str(&new_path);
        out.push_str(tail);
        if out == raw { None } else { Some(out) }
    }
}

/// Splits a URL into `(scheme, authority, path, query_and_fragment)` for
/// absolute-path (`/…`), protocol-relative (`//host/…`), or `http(s)://host…`
/// URLs. Returns `None` for other schemes or relative paths.
fn split_url_parts(raw: &str) -> Option<(&str, &str, &str, &str)> {
    let (scheme, after_scheme) = if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("//") {
        ("", rest)
    } else if raw.starts_with('/') {
        let (path, tail) = raw.find(['?', '#']).map_or((raw, ""), |i| {
            (raw.get(..i).unwrap_or(raw), raw.get(i..).unwrap_or(""))
        });
        return Some(("", "", path, tail));
    } else {
        return None;
    };
    let (authority, path_and_tail) =
        after_scheme
            .find(['/', '?', '#'])
            .map_or((after_scheme, ""), |i| {
                (
                    after_scheme.get(..i).unwrap_or(after_scheme),
                    after_scheme.get(i..).unwrap_or(""),
                )
            });
    let (path, tail) = path_and_tail
        .find(['?', '#'])
        .map_or((path_and_tail, ""), |i| {
            (
                path_and_tail.get(..i).unwrap_or(path_and_tail),
                path_and_tail.get(i..).unwrap_or(""),
            )
        });
    Some((scheme, authority, path, tail))
}

/// Joins `prefix` (without trailing `/`) and `orig_path` like Go
/// `path.Join(t.PathPrepend, url.Path)` while preserving a trailing `/`
/// (`transport.go:167-171`).
fn join_prefix_path(prefix: &str, orig_path: &str) -> String {
    let trailing = orig_path.ends_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for s in prefix.split('/').chain(orig_path.split('/')) {
        match s {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let mut out = String::with_capacity(prefix.len() + orig_path.len() + 2);
    for s in &segs {
        out.push('/');
        out.push_str(s);
    }
    if out.is_empty() || (trailing && !out.ends_with('/')) {
        out.push('/');
    }
    out
}

/// Rewrites a backend `Location` so redirects stay inside the proxy, matching
/// upstream `apimachinery/pkg/util/proxy/transport.go:108-115,136-174` (never
/// double-prefixing a `Location` that already starts with `prefix`).
#[must_use]
pub fn rewrite_location(
    loc: &HeaderValue,
    backend_authority: &str,
    prefix: &str,
) -> Option<HeaderValue> {
    rewrite_location_with_host(loc, backend_authority, "", "", "", prefix)
}

/// Full [`rewrite_location`] with incoming request `Host`, scheme, and host
/// (`apimachinery/pkg/util/proxy/transport.go:136-174`).
#[must_use]
pub fn rewrite_location_with_host(
    loc: &HeaderValue,
    backend_authority: &str,
    source_request_host: &str,
    transport_scheme: &str,
    transport_host: &str,
    prefix: &str,
) -> Option<HeaderValue> {
    let s = loc.to_str().ok()?;
    let rw = UrlRewriter {
        scheme: transport_scheme,
        host: transport_host,
        path_prepend: prefix,
        source_url_host: backend_authority,
        source_request_host,
    };
    let out = rw.rewrite_str(s)?;
    HeaderValue::from_str(&out).ok()
}

/// Upstream `apimachinery/pkg/util/proxy/transport.go:43-71` (`atomsToAttrs`):
/// HTML `(tag, attr)` pairs whose URL values are rewritten under the proxy prefix.
fn is_rewritable_html_attr(tag: &str, attr: &str) -> bool {
    match tag {
        "a" | "area" | "base" | "link" => attr == "href",
        "applet" => attr == "codebase",
        "audio" | "embed" | "script" | "source" => attr == "src",
        "blockquote" | "del" | "ins" | "q" => attr == "cite",
        "body" => attr == "background",
        "button" => attr == "formaction",
        "command" => attr == "icon",
        "form" => attr == "action",
        "frame" | "iframe" => matches!(attr, "longdesc" | "src"),
        "head" => attr == "profile",
        "html" => attr == "manifest",
        "img" => matches!(attr, "longdesc" | "src" | "usemap"),
        "input" => matches!(attr, "src" | "usemap" | "formaction"),
        "object" => matches!(attr, "classid" | "codebase" | "data" | "usemap"),
        "video" => matches!(attr, "poster" | "src"),
        _ => false,
    }
}

/// Whether `Content-Type` is `text/html` (ignoring `; charset=...` parameters),
/// matching upstream `apimachinery/pkg/util/proxy/transport.go:117-122`.
#[must_use]
pub fn is_html_content_type(h: &HeaderMap) -> bool {
    let Some(ct) = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media = ct.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("text/html")
}

/// Rewrites URL-valued attributes in UTF-8 HTML bytes per upstream
/// `apimachinery/pkg/util/proxy/transport.go:179-214`.
#[must_use]
pub fn rewrite_html(input: &[u8], rewriter: &UrlRewriter<'_>) -> Vec<u8> {
    let Ok(s) = core::str::from_utf8(input) else {
        return input.to_vec();
    };
    let b = s.as_bytes();
    let len = b.len();
    let mut out = String::with_capacity(len + 64);
    let mut i = 0;

    while i < len {
        let Some(rel_lt) = b.get(i..).and_then(|sl| sl.iter().position(|&c| c == b'<')) else {
            if let Some(rest) = s.get(i..) {
                out.push_str(rest);
            }
            break;
        };
        let lt = i + rel_lt;
        if let Some(text) = s.get(i..lt) {
            out.push_str(text);
        }
        // Comment `<!-- ... -->`
        if s.get(lt..).is_some_and(|t| t.starts_with("<!--")) {
            if let Some(end_rel) = s.get(lt + 4..).and_then(|t| t.find("-->")) {
                let end = lt + 4 + end_rel + 3;
                if let Some(chunk) = s.get(lt..end) {
                    out.push_str(chunk);
                }
                i = end;
                continue;
            }
            if let Some(rest) = s.get(lt..) {
                out.push_str(rest);
            }
            break;
        }
        // Closing tag, doctype, or processing instruction (`</...`, `<!...`, `<?...`)
        let next_b = b.get(lt + 1).copied();
        if !next_b.is_some_and(|c| c.is_ascii_alphabetic()) {
            out.push('<');
            i = lt + 1;
            continue;
        }
        // Parse tag name
        let mut p = lt + 1;
        while b
            .get(p)
            .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b':')
        {
            p += 1;
        }
        let tag_raw = s.get(lt + 1..p).unwrap_or("");
        let tag_lower = tag_raw.to_ascii_lowercase();
        let Some(tag_end) = find_tag_end(b, p) else {
            if let Some(rest) = s.get(lt..) {
                out.push_str(rest);
            }
            break;
        };
        // Rewrite attributes inside `[p..tag_end]`
        if let Some(tag_prefix) = s.get(lt..p) {
            out.push_str(tag_prefix);
        }
        rewrite_tag_attrs(s, b, p, tag_end, &tag_lower, rewriter, &mut out);
        out.push('>');
        i = tag_end + 1;

        // Raw text elements (`<script>`, `<style>`): skip body until matching
        // closing tag so URLs inside inline JS/CSS strings are not rewritten.
        if (tag_lower == "script" || tag_lower == "style")
            && !s
                .get(p..tag_end)
                .is_some_and(|inner| inner.trim_end().ends_with('/'))
        {
            let close_pat = if tag_lower == "script" {
                "</script"
            } else {
                "</style"
            };
            if let Some(end_idx) = find_ascii_case_insensitive(s, i, close_pat) {
                if let Some(raw_body) = s.get(i..end_idx) {
                    out.push_str(raw_body);
                }
                i = end_idx;
            } else {
                if let Some(rest) = s.get(i..) {
                    out.push_str(rest);
                }
                break;
            }
        }
    }
    out.into_bytes()
}

fn find_tag_end(b: &[u8], mut p: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    while let Some(&c) = b.get(p) {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None if c == b'>' => return Some(p),
            Some(_) | None => {}
        }
        p += 1;
    }
    None
}

fn find_ascii_case_insensitive(hay: &str, start: usize, needle_lower: &str) -> Option<usize> {
    let h = hay.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < start + n.len() {
        return None;
    }
    for pos in start..=(h.len() - n.len()) {
        let Some(slice) = h.get(pos..pos + n.len()) else {
            break;
        };
        if slice.eq_ignore_ascii_case(n) {
            return Some(pos);
        }
    }
    None
}

fn rewrite_tag_attrs(
    s: &str,
    b: &[u8],
    mut p: usize,
    end: usize,
    tag_lower: &str,
    rewriter: &UrlRewriter<'_>,
    out: &mut String,
) {
    while p < end {
        // Copy leading whitespace or `/`
        let ws_start = p;
        while p < end
            && b.get(p)
                .is_some_and(|&c| c.is_ascii_whitespace() || c == b'/')
        {
            p += 1;
        }
        if let Some(ws) = s.get(ws_start..p) {
            out.push_str(ws);
        }
        if p >= end {
            break;
        }
        // Attribute name
        let name_start = p;
        while p < end
            && b.get(p)
                .is_some_and(|&c| !c.is_ascii_whitespace() && c != b'=' && c != b'/' && c != b'>')
        {
            p += 1;
        }
        let attr_name = s.get(name_start..p).unwrap_or("");
        out.push_str(attr_name);
        let attr_lower = attr_name.to_ascii_lowercase();

        // Optional whitespace before `=`
        let pre_eq = p;
        while p < end && b.get(p).is_some_and(u8::is_ascii_whitespace) {
            p += 1;
        }
        if b.get(p) != Some(&b'=') {
            if let Some(ws) = s.get(pre_eq..p) {
                out.push_str(ws);
            }
            continue;
        }
        p += 1; // skip '='
        while p < end && b.get(p).is_some_and(u8::is_ascii_whitespace) {
            p += 1;
        }
        if let Some(eq_chunk) = s.get(pre_eq..p) {
            out.push_str(eq_chunk);
        }
        if p >= end {
            break;
        }
        // Attribute value (quoted or unquoted)
        let (quote_ch, val_start, val_end, next_p) = match b.get(p).copied() {
            Some(q @ (b'"' | b'\'')) => {
                let vs = p + 1;
                let mut ve = vs;
                while ve < end && b.get(ve) != Some(&q) {
                    ve += 1;
                }
                let np = if ve < end { ve + 1 } else { ve };
                (Some(char::from(q)), vs, ve, np)
            }
            _ => {
                let vs = p;
                let mut ve = vs;
                while ve < end && b.get(ve).is_some_and(|&c| !c.is_ascii_whitespace()) {
                    ve += 1;
                }
                (None, vs, ve, ve)
            }
        };
        let raw_val = s.get(val_start..val_end).unwrap_or("");
        if is_rewritable_html_attr(tag_lower, &attr_lower) {
            let unescaped = raw_val.replace("&amp;", "&");
            if let Some(rewritten) = rewriter.rewrite_str(&unescaped) {
                let escaped = rewritten.replace('&', "&amp;");
                if let Some(q) = quote_ch {
                    out.push(q);
                    out.push_str(&escaped);
                    out.push(q);
                } else {
                    out.push_str(&escaped);
                }
                p = next_p;
                continue;
            }
        }
        if let Some(orig) = s.get(p..next_p) {
            out.push_str(orig);
        }
        p = next_p;
    }
}

/// Decompresses (when `encoding` is `"gzip"` or `"deflate"`), rewrites HTML
/// links via [`rewrite_html`], and re-compresses into the same content coding
/// (upstream `apimachinery/pkg/util/proxy/transport.go:218-272`). Unknown
/// encodings pass through untouched.
///
/// # Errors
/// Malformed gzip / deflate payload.
pub fn rewrite_html_encoded(
    raw: &[u8],
    encoding: &str,
    rewriter: &UrlRewriter<'_>,
) -> std::io::Result<Vec<u8>> {
    match encoding {
        "" => Ok(rewrite_html(raw, rewriter)),
        "gzip" => {
            let mut dec = GzDecoder::new(raw);
            let mut plain = Vec::new();
            dec.read_to_end(&mut plain)?;
            let rewritten = rewrite_html(&plain, rewriter);
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&rewritten)?;
            enc.finish()
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(raw);
            let mut plain = Vec::new();
            dec.read_to_end(&mut plain)?;
            let rewritten = rewrite_html(&plain, rewriter);
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
            enc.write_all(&rewritten)?;
            enc.finish()
        }
        _ => Ok(raw.to_vec()),
    }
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
            ("x-remote-uid", "uid-123"),
            ("x-remote-group", "system:masters"),
            ("x-remote-uid", "0"),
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
        // Already prefixed Location must NOT be prefixed a second time (`transport.go:164`).
        assert!(
            r("/api/v1/namespaces/ns/pods/web:8080/proxy/already").is_none(),
            "already-prefixed Location must stay unchanged"
        );
        // Same-Host (`sourceRequestHost`) redirect is also rewritten (`transport.go:149`).
        let same_host = rewrite_location_with_host(
            &HeaderValue::from_static("http://api.example/dashboard"),
            "10.0.0.1:8080",
            "api.example",
            "",
            "",
            p,
        )
        .unwrap();
        assert_eq!(
            same_host,
            "http://api.example/api/v1/namespaces/ns/pods/web:8080/proxy/dashboard"
        );
    }

    #[test]
    fn rewrites_html_links_and_preserves_scripts_and_prefixed_urls() {
        let p = "/api/v1/namespaces/default/services/web/proxy";
        let rw = UrlRewriter {
            scheme: "",
            host: "",
            path_prepend: p,
            source_url_host: "10.0.0.1:8080",
            source_request_host: "api.example",
        };
        let html = br#"<html><head><link rel="stylesheet" href="/assets/app.css"></head><body><a href="/next/">Next</a><a href="/api/v1/namespaces/default/services/web/proxy/kept">Kept</a><a href="https://other.example/x">Ext</a><img src="http://10.0.0.1:8080/logo.png"><script src="/app.js">const x = '<a href="/not-touched">';</script></body></html>"#;
        let out = String::from_utf8(rewrite_html(html, &rw)).unwrap();
        assert!(
            out.contains(&format!(r#"href="{p}/assets/app.css""#)),
            "{out}"
        );
        assert!(out.contains(&format!(r#"href="{p}/next/""#)), "{out}");
        assert!(out.contains(&format!(r#"href="{p}/kept""#)), "{out}");
        assert!(!out.contains(&format!("{p}{p}")), "double-prefixed: {out}");
        assert!(out.contains(r#"href="https://other.example/x""#), "{out}");
        assert!(out.contains(&format!(r#"src="{p}/logo.png""#)), "{out}");
        assert!(out.contains(&format!(r#"src="{p}/app.js""#)), "{out}");
        assert!(
            out.contains(r#"const x = '<a href="/not-touched">';"#),
            "{out}"
        );
    }
}
