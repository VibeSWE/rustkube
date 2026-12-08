//! HTTP caching and negotiation helpers shared by aggregated discovery and
//! OpenAPI serving.
//!
//! * [`Artifact`]: an immutable, pre-rendered response body with its strong
//!   content ETag (upstream `computeETag`: `%X` of SHA-512 of the body) and a
//!   lazily pre-compressed gzip copy.
//! * [`serve`]: every representation carries its **own** strong ETag (RFC
//!   9110 §8.8.3): the body hash identifies the media type (JSON and
//!   protobuf bodies hash differently), and the gzip content-coding appends
//!   [`GZIP_ETAG_SUFFIX`], so a validator of one representation never
//!   revalidates another.
//! * [`if_none_match`]: RFC 9110 §13.1.2 `If-None-Match` evaluation (weak
//!   comparison, a bare `*`, comma-separated lists, `W/` prefixes).
//! * [`accepts_gzip`]: RFC 9110 §12.5.3 `Accept-Encoding` evaluation.
//! * [`accept_clauses`]: `goautoneg.ParseAccept` (q descending, then
//!   `type/subtype` > `type/*` > `*/*`, stable for ties).
//! * [`negotiate`]: RFC 9110 §12.5.1 proactive negotiation: each candidate
//!   takes the quality of its **most specific** matching media range, so an
//!   explicit `application/json;q=0` excludes JSON even under `*/*`.

use std::borrow::Cow;
use std::io::Write as _;
use std::sync::OnceLock;

use crate::rest::{RestRequest, RestResponse};

/// Bodies at least this large are gzip-compressed when the client accepts it
/// (upstream `defaultGzipThresholdBytes`, 128 KiB).
pub const GZIP_MIN_BYTES: usize = 128 * 1024;

/// Upstream `computeETag`: uppercase hex SHA-512 of `data`.
#[must_use]
pub fn sha512_hex(data: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA512, data);
    let mut s = String::with_capacity(128);
    for b in d.as_ref() {
        s.push(hex_upper(b >> 4));
        s.push(hex_upper(b & 0x0f));
    }
    s
}

fn hex_upper(n: u8) -> char {
    char::from(match n {
        0..=9 => b'0' + n,
        _ => b'A' + (n & 0x0f) - 10,
    })
}

/// `strconv.Quote(etag)` for the hex ETags used here.
#[must_use]
pub fn quoted(etag: &str) -> String {
    let mut s = String::with_capacity(etag.len() + 2);
    s.push('"');
    s.push_str(etag);
    s.push('"');
    s
}

/// Appended to the identity ETag of a gzip-coded representation.
pub const GZIP_ETAG_SUFFIX: &str = "-gzip";

/// RFC 9110 §13.1.2: whether an `If-None-Match` header matches the current
/// entity tag `etag` (unquoted opaque value) under **weak** comparison.
///
/// Only a bare, unquoted `*` (the whole field value) is the wildcard; a
/// quoted `"*"` is an ordinary opaque tag. Accepts comma-separated lists
/// (several field lines joined with `, `), `W/"…"` weak tags and
/// (leniently) unquoted tokens; anything unparsable never matches.
#[must_use]
pub fn if_none_match(header: &str, etag: &str) -> bool {
    let mut rest = header.trim();
    if rest.is_empty() {
        return false;
    }
    if rest == "*" {
        return true;
    }
    while !rest.is_empty() {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            break;
        }
        let tag = rest
            .strip_prefix("W/")
            .or_else(|| rest.strip_prefix("w/"))
            .unwrap_or(rest);
        let (value, after) = if let Some(q) = tag.strip_prefix('"') {
            match q.find('"') {
                Some(end) => (q.get(..end).unwrap_or(""), q.get(end + 1..).unwrap_or("")),
                None => return false,
            }
        } else {
            let end = tag.find(',').unwrap_or(tag.len());
            (
                tag.get(..end).unwrap_or("").trim(),
                tag.get(end..).unwrap_or(""),
            )
        };
        if !value.is_empty() && value == etag {
            return true;
        }
        rest = after;
    }
    false
}

/// RFC 9110 §12.5.3 content-coding acceptability for `(gzip, identity)`.
///
/// An explicit `gzip` / `x-gzip` / `identity` entry wins over `*`; `q=0`
/// refuses that coding. When `identity` is not explicitly rejected (and `*`
/// does not carry `q=0`), `identity` remains acceptable.
#[must_use]
pub fn encoding_acceptability(header: &str) -> (bool, bool) {
    let mut gzip: Option<f32> = None;
    let mut identity: Option<f32> = None;
    let mut star: Option<f32> = None;
    for part in header.split(',') {
        let mut it = part.split(';');
        let coding = it.next().unwrap_or("").trim();
        if coding.is_empty() {
            continue;
        }
        let mut q = 1.0_f32;
        for p in it {
            if let Some((k, v)) = p.trim().split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    q = v
                        .trim()
                        .parse::<f32>()
                        .ok()
                        .filter(|v| v.is_finite() && *v >= 0.0)
                        .unwrap_or(0.0);
                }
            }
        }
        if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            gzip = Some(gzip.map_or(q, |prev| prev.max(q)));
        } else if coding.eq_ignore_ascii_case("identity") {
            identity = Some(identity.map_or(q, |prev| prev.max(q)));
        } else if coding == "*" {
            star = Some(star.map_or(q, |prev| prev.max(q)));
        }
    }
    let can_gzip = gzip.or(star).unwrap_or(0.0) > 0.0;
    let can_identity = identity.or(star).unwrap_or(1.0) > 0.0;
    (can_gzip, can_identity)
}

/// RFC 9110 §12.5.3: whether `Accept-Encoding` admits `gzip` (an explicit
/// `gzip` coding wins over `*`; `q=0` refuses).
#[must_use]
pub fn accepts_gzip(header: &str) -> bool {
    encoding_acceptability(header).0
}

/// gzip (default level 6) of `data`: for bodies compressed once and cached
/// (the discovery / OpenAPI [`Artifact`]s).
#[must_use]
pub fn gzip(data: &[u8]) -> Vec<u8> {
    gzip_level(data, flate2::Compression::default())
}

/// gzip (fastest level 1) of `data`: for dynamic per-request bodies, which
/// are compressed synchronously on the serving thread for every response.
#[must_use]
pub fn gzip_fast(data: &[u8]) -> Vec<u8> {
    gzip_level(data, flate2::Compression::fast())
}

fn gzip_level(data: &[u8], level: flate2::Compression) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::with_capacity(data.len() / 4 + 64), level);
    // Writing into a `Vec` cannot fail.
    if enc.write_all(data).is_err() {
        return Vec::new();
    }
    enc.finish().unwrap_or_default()
}

/// A pre-rendered, immutable response body with its strong ETag.
#[derive(Debug)]
pub struct Artifact {
    body: Vec<u8>,
    etag: String,
    gz: OnceLock<Vec<u8>>,
}

impl Artifact {
    /// Wraps `body`, hashing it into the ETag.
    #[must_use]
    pub fn new(body: Vec<u8>) -> Self {
        let etag = sha512_hex(&body);
        Self {
            body,
            etag,
            gz: OnceLock::new(),
        }
    }

    /// The identity-encoded body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Unquoted ETag (uppercase hex SHA-512 of the body).
    #[must_use]
    pub fn etag(&self) -> &str {
        &self.etag
    }

    /// The gzip-encoded body (compressed once, on first use).
    #[must_use]
    pub fn gzipped(&self) -> &[u8] {
        self.gz.get_or_init(|| gzip(&self.body))
    }
}

/// How [`serve`] answers.
#[derive(Clone, Copy, Debug)]
pub struct ServeOpts {
    /// `Content-Type`.
    pub content_type: &'static str,
    /// `Vary`.
    pub vary: &'static str,
    /// `Cache-Control` (`None` = unset).
    pub cache_control: Option<&'static str>,
    /// Whether gzip content-coding may be applied.
    pub gzip: bool,
}

/// The strong ETag (unquoted) of `a` as sent with or without the gzip
/// content-coding.
#[must_use]
pub fn representation_etag(a: &Artifact, gzip: bool) -> String {
    let mut e = String::with_capacity(a.etag().len() + GZIP_ETAG_SUFFIX.len());
    e.push_str(a.etag());
    if gzip {
        e.push_str(GZIP_ETAG_SUFFIX);
    }
    e
}

/// Answers a GET for `a`: `304 Not Modified` when `If-None-Match` matches
/// the ETag of the representation that would be sent, otherwise `200` with
/// the (optionally gzip-encoded) body. Identity and gzip representations
/// carry distinct strong ETags (see the module docs).
#[must_use]
pub fn serve(a: &Artifact, req: &RestRequest<'_>, o: ServeOpts) -> RestResponse {
    let (can_gzip, can_identity) = encoding_acceptability(req.accept_encoding);
    if !can_identity && (!o.gzip || !can_gzip) {
        let mut r = crate::rest::error_response(
            req.accept,
            &crate::error::ApiError::from_status(rk_api_meta::Status::failure(
                406,
                "NotAcceptable",
                "none of the requested content-codings are supported",
            )),
        );
        r.headers.push(("Vary", o.vary.to_owned()));
        return r;
    }
    let gz = o.gzip && can_gzip && (a.body().len() >= GZIP_MIN_BYTES || !can_identity);
    let etag = representation_etag(a, gz);
    let mut headers = Vec::with_capacity(5);
    headers.push(("ETag", quoted(&etag)));
    headers.push(("Vary", o.vary.to_owned()));
    if let Some(cc) = o.cache_control {
        headers.push(("Cache-Control", cc.to_owned()));
    }
    if if_none_match(req.if_none_match, &etag) {
        return RestResponse {
            code: 304,
            content_type: "",
            headers,
            ..RestResponse::default()
        };
    }
    let body = if gz {
        headers.push(("Content-Encoding", "gzip".to_owned()));
        a.gzipped().to_vec()
    } else {
        a.body().to_vec()
    };
    RestResponse {
        code: 200,
        content_type: o.content_type,
        body,
        headers,
        ..RestResponse::default()
    }
}

/// One parsed `Accept` clause.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AcceptClause<'a> {
    /// Media type (`application`, `*`), lower-cased by comparison only.
    pub ty: &'a str,
    /// Media subtype (`json`, `*`).
    pub subtype: &'a str,
    /// Parameters other than `q`, in header order (unquoted with RFC 9110
    /// `quoted-pair` escapes decoded).
    pub params: Vec<(&'a str, Cow<'a, str>)>,
    /// Quality (`1.0` when absent).
    pub q: f32,
}

impl AcceptClause<'_> {
    /// The value of parameter `k` (`""` when absent).
    #[must_use]
    pub fn param(&self, k: &str) -> &str {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map_or("", |(_, v)| v.as_ref())
    }

    /// Whether this clause's range matches `ty/subtype`.
    #[must_use]
    pub fn matches(&self, ty: &str, subtype: &str) -> bool {
        (self.ty == "*" || self.ty.eq_ignore_ascii_case(ty))
            && (self.subtype == "*" || self.subtype.eq_ignore_ascii_case(subtype))
    }

    /// `2` for `type/subtype`, `1` for `type/*`, `0` for `*/*`.
    #[must_use]
    pub const fn specificity(&self) -> u8 {
        match (self.ty.as_bytes(), self.subtype.as_bytes()) {
            (b"*", _) => 0,
            (_, b"*") => 1,
            _ => 2,
        }
    }
}

/// Splits `s` on `sep` bytes **outside** RFC 9110 §5.6.4 quoted strings
/// (`"…"`, with `\"` / `\\` quoted-pairs), so a parameter value such as
/// `note="a, b;c"` never splits a list member or a parameter.
fn split_unquoted(s: &str, sep: u8) -> impl Iterator<Item = &str> {
    let mut rest = Some(s);
    core::iter::from_fn(move || {
        let cur = rest?;
        let (mut quoted, mut escaped) = (false, false);
        let end = cur.bytes().position(|b| {
            if escaped {
                escaped = false;
            } else if quoted && b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = !quoted;
            } else if !quoted && b == sep {
                return true;
            }
            false
        });
        match end {
            Some(i) => {
                rest = cur.get(i + 1..);
                cur.get(..i)
            }
            None => {
                rest = None;
                Some(cur)
            }
        }
    })
}

/// A parameter value without its surrounding quotes (`"x"` → `x`),
/// decoding RFC 9110 §5.6.4 `quoted-pair` escapes (`\X` → `X`, e.g.
/// `"v\2"` → `v2`, `"a\"b"` → `a"b`).
fn unquote(v: &str) -> Cow<'_, str> {
    let Some(inner) = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')) else {
        return Cow::Borrowed(v);
    };
    if !inner.contains('\\') {
        return Cow::Borrowed(inner);
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push('\\');
            }
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// The non-empty comma-separated members of an `Accept` value: RFC 9110
/// §5.6.1.2 empty list elements (`text/html,`, `, ,`) do not count, and a
/// comma inside a quoted parameter value (`;note="a, b"`) separates
/// nothing. A value with no member at all (absent, empty or only commas)
/// is `*/*`.
pub fn accept_members(header: &str) -> impl Iterator<Item = &str> {
    let mut members = split_unquoted(header, b',')
        .filter(|m| !m.trim().is_empty())
        .peekable();
    let none = members.peek().is_none();
    none.then_some("*/*").into_iter().chain(members)
}

/// `goautoneg.ParseAccept`: clauses sorted by q (descending) then
/// specificity, header order among equals. An empty header (or one of only
/// empty list members) is `*/*`.
#[must_use]
pub fn accept_clauses(header: &str) -> Vec<AcceptClause<'_>> {
    let mut out: Vec<AcceptClause<'_>> = Vec::new();
    for raw in accept_members(header) {
        let mut parts = split_unquoted(raw, b';');
        let range = parts.next().unwrap_or("").trim();
        let (ty, subtype) = match range.split_once('/') {
            Some((t, s)) => (t.trim(), s.trim()),
            None if range == "*" => ("*", "*"),
            None => continue,
        };
        if ty.is_empty() || subtype.is_empty() {
            continue;
        }
        let mut c = AcceptClause {
            ty,
            subtype,
            params: Vec::new(),
            q: 1.0,
        };
        for p in parts {
            let Some((k, v)) = p.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), unquote(v.trim()));
            if k.eq_ignore_ascii_case("q") {
                c.q = v.parse::<f32>().unwrap_or(0.0).clamp(0.0, 1.0);
            } else {
                c.params.push((k, v));
            }
        }
        out.push(c);
    }
    out.sort_by(|a, b| {
        b.q.partial_cmp(&a.q)
            .unwrap_or(core::cmp::Ordering::Equal)
            .then(b.specificity().cmp(&a.specificity()))
    });
    out
}

/// A media type the server can produce, for [`negotiate`].
#[derive(Clone, Copy, Debug)]
pub struct Offer<'a> {
    /// Type (`application`).
    pub ty: &'a str,
    /// Subtype (`json`).
    pub subtype: &'a str,
    /// Parameters the offered representation carries (`g`, `v`, `as`).
    pub params: &'a [(&'a str, &'a str)],
    /// A request-only synonym of another offer (answered with the
    /// canonical `Content-Type`): matched only by a clause naming it
    /// exactly, never by `type/*` or `*/*`, so a wildcard can never revive
    /// a canonical type the client excluded.
    pub alias: bool,
}

/// Clause parameters that never restrict a match (`charset` of a JSON
/// body is always UTF-8).
fn ignorable_param(k: &str) -> bool {
    k.eq_ignore_ascii_case("charset")
}

/// How specifically `c` matches `o`: `(range level, matched params)`;
/// `None` when it does not match (type / subtype differ, or a clause
/// parameter the offer does not carry).
fn match_level(c: &AcceptClause<'_>, o: &Offer<'_>) -> Option<(u8, usize)> {
    if !c.matches(o.ty, o.subtype) || (o.alias && c.specificity() < 2) {
        return None;
    }
    let mut n = 0;
    for (k, v) in &c.params {
        if ignorable_param(k) {
            continue;
        }
        let ok = o
            .params
            .iter()
            .any(|(ok, ov)| ok.eq_ignore_ascii_case(k) && *ov == v.as_ref());
        if !ok {
            return None;
        }
        n += 1;
    }
    Some((c.specificity(), n))
}

/// RFC 9110 §12.5.1 proactive negotiation over `offers` (server preference
/// order): every offer takes the quality of the **most specific** clause
/// matching it (`type/subtype` > `type/*` > `*/*`, then more matched
/// parameters, then the higher `q`); an offer whose most specific match has
/// `q=0` is excluded. Among acceptable offers the highest quality wins, then
/// the more specific match, then the clause listed first, then server
/// preference. An empty header accepts everything; empty list members
/// (`text/html,`) are ignored. Returns the offer index.
#[must_use]
pub fn negotiate(header: &str, offers: &[Offer<'_>]) -> Option<usize> {
    // Header order (accept_clauses sorts by q); empty list members are
    // skipped, never read as `*/*`.
    let mut clauses: Vec<AcceptClause<'_>> = Vec::new();
    for raw in accept_members(header) {
        clauses.extend(accept_clauses(raw));
    }
    // ((q, range level, matched params, clause index), offer index)
    let mut best: Option<((f32, u8, usize, usize), usize)> = None;
    for (oi, o) in offers.iter().enumerate() {
        let mut m: Option<((u8, usize), f32, usize)> = None;
        for (ci, c) in clauses.iter().enumerate() {
            let Some(level) = match_level(c, o) else {
                continue;
            };
            let better = m.is_none_or(|(l, q, _)| level > l || (level == l && c.q > q));
            if better {
                m = Some((level, c.q, ci));
            }
        }
        let Some(((lvl, np), q, ci)) = m else {
            continue;
        };
        if q <= 0.0 {
            continue;
        }
        let key = (q, lvl, np, ci);
        let wins = best.is_none_or(|((bq, bl, bn, bc), _)| {
            q.total_cmp(&bq)
                .then((lvl, np).cmp(&(bl, bn)))
                .then(bc.cmp(&ci))
                .is_gt()
        });
        if wins {
            best = Some((key, oi));
        }
    }
    best.map(|(_, i)| i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_none_match_rfc9110() {
        assert!(if_none_match("\"ABC\"", "ABC"));
        assert!(if_none_match("W/\"ABC\"", "ABC"));
        assert!(if_none_match("\"x\", W/\"ABC\"", "ABC"));
        assert!(if_none_match(" \"x\" ,\"ABC\" ", "ABC"));
        assert!(if_none_match("*", "ABC"));
        assert!(if_none_match(" * ", "ABC"));
        assert!(if_none_match("ABC", "ABC"));
        // A quoted "*" is an ordinary opaque tag, not the wildcard.
        assert!(!if_none_match("\"*\"", "ABC"));
        assert!(!if_none_match("\"x\", \"*\"", "ABC"));
        assert!(!if_none_match("W/\"*\"", "ABC"));
        assert!(if_none_match("\"*\"", "*"));
        // Several field lines joined with ", ".
        assert!(if_none_match("\"x\", \"ABC\"", "ABC"));
        assert!(!if_none_match("", "ABC"));
        assert!(!if_none_match("\"ABD\"", "ABC"));
        assert!(!if_none_match("\"AB", "ABC"));
        assert!(!if_none_match("\"\"", ""));
    }

    #[test]
    fn accept_encoding_gzip() {
        assert!(accepts_gzip("gzip"));
        assert!(accepts_gzip("deflate, gzip;q=0.5"));
        assert!(accepts_gzip("*"));
        assert!(!accepts_gzip("gzip;q=0"));
        assert!(!accepts_gzip("gzip;q=0, *"));
        assert!(!accepts_gzip("identity"));
        assert!(!accepts_gzip(""));
        assert_eq!(encoding_acceptability("gzip, identity;q=0"), (true, false));
        assert_eq!(encoding_acceptability("gzip;q=0.5, *;q=0"), (true, false));
        assert_eq!(encoding_acceptability("identity;q=0"), (false, false));
        assert_eq!(encoding_acceptability("*;q=0"), (false, false));
        assert_eq!(encoding_acceptability("br, *;q=0"), (false, false));
        assert_eq!(encoding_acceptability("identity, *;q=0"), (false, true));
    }

    #[test]
    fn accept_ordering() {
        let c = accept_clauses("*/*;q=0.5, application/json;q=0.9, application/*");
        assert_eq!((c[0].ty, c[0].subtype), ("application", "*"));
        assert_eq!(c[1].subtype, "json");
        assert_eq!(c[2].ty, "*");
        let c = accept_clauses("");
        assert!(c[0].matches("application", "json"));
    }

    /// Commas / semicolons inside RFC 9110 quoted strings (with `\"` and
    /// `\\` quoted-pairs) split nothing.
    #[test]
    fn accept_quoted_strings_split_nothing() {
        let c = accept_clauses(r#"text/html;note="a, application/json, b""#);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].ty, c[0].subtype), ("text", "html"));
        assert_eq!(c[0].param("note"), "a, application/json, b");
        let c = accept_clauses(r#"text/html;n="x\";q=0.1, application/json";q=0.5, image/png"#);
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].ty, c[0].subtype), ("image", "png"));
        assert_eq!(c[1].param("n"), r#"x";q=0.1, application/json"#);
        assert!((c[1].q - 0.5).abs() < f32::EPSILON);
        let c = accept_clauses(r#"text/html;n="a\\", application/json"#);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].param("n"), r"a\");
        assert_eq!(c[1].subtype, "json");
        let json = Offer {
            ty: "application",
            subtype: "json",
            params: &[],
            alias: false,
        };
        assert_eq!(
            negotiate(r#"text/html;note="a, application/json, b""#, &[json]),
            None
        );
        // RFC 9110 quoted-pairs (`\X` -> `X`) decode during parameter comparison.
        let c = accept_clauses(
            r#"application/json;g=apidiscovery.k8s.io;v="v\2";as="APIGroupDiscovery\List""#,
        );
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].param("v"), "v2");
        assert_eq!(c[0].param("as"), "APIGroupDiscoveryList");
        let agg = Offer {
            ty: "application",
            subtype: "json",
            params: &[
                ("g", "apidiscovery.k8s.io"),
                ("v", "v2"),
                ("as", "APIGroupDiscoveryList"),
            ],
            alias: false,
        };
        assert_eq!(
            negotiate(
                r#"application/json;g=apidiscovery.k8s.io;v="v\2";as=APIGroupDiscoveryList"#,
                &[agg]
            ),
            Some(0)
        );
    }

    #[test]
    fn negotiate_most_specific_range_wins() {
        let json = Offer {
            ty: "application",
            subtype: "json",
            params: &[],
            alias: false,
        };
        let pb = Offer {
            ty: "application",
            subtype: "com.github.proto-openapi.spec.v2.v1.0+protobuf",
            params: &[],
            alias: false,
        };
        let json_alias = Offer {
            subtype: "com.github.proto-openapi.spec.v2@v1.0+json",
            alias: true,
            ..json
        };
        // Aliases answer only when named.
        let aliased = [json, json_alias, pb];
        assert_eq!(negotiate("application/json;q=0, */*", &aliased), Some(2));
        assert_eq!(
            negotiate(
                "application/json;q=0, application/com.github.proto-openapi.spec.v2@v1.0+json",
                &aliased
            ),
            Some(1)
        );
        let offers = [json, pb];
        assert_eq!(negotiate("", &offers), Some(0));
        assert_eq!(negotiate("*/*", &offers), Some(0));
        // An explicit exclusion beats a wildcard of higher quality.
        assert_eq!(negotiate("application/json;q=0, */*;q=1", &offers), Some(1));
        assert_eq!(negotiate("application/json;q=0, */*;q=1", &[json]), None);
        assert_eq!(negotiate("application/*;q=0, */*", &offers), None);
        // Specific beats wildcard regardless of header order.
        assert_eq!(
            negotiate("application/*;q=0.1, application/json", &[json]),
            Some(0)
        );
        assert_eq!(
            negotiate("application/json, application/*;q=0", &offers),
            Some(0)
        );
        // Equal quality: the clause listed first.
        assert_eq!(
            negotiate(
                "application/com.github.proto-openapi.spec.v2.v1.0+protobuf, application/json",
                &offers
            ),
            Some(1)
        );
        assert_eq!(
            negotiate("application/json;q=0.5, */*;q=0.9", &offers),
            Some(1)
        );
        assert_eq!(negotiate("text/html", &offers), None);
        // RFC 9110 §5.6.1.2: empty list members are not `*/*`.
        assert_eq!(negotiate("text/html,", &offers), None);
        assert_eq!(negotiate(", text/html, ,", &offers), None);
        assert_eq!(negotiate(" , ", &offers), Some(0));
        assert_eq!(negotiate(",application/json;q=0,", &offers), None);
        assert_eq!(negotiate(",application/json;q=0, */*,", &offers), Some(1));
        // Unknown parameters never match; charset is ignored.
        assert_eq!(negotiate("application/json;g=x", &[json]), None);
        assert_eq!(
            negotiate("application/json;charset=utf-8", &[json]),
            Some(0)
        );
    }

    #[test]
    fn etag_is_upper_sha512() {
        let e = sha512_hex(b"");
        assert_eq!(e.len(), 128);
        assert!(e.starts_with("CF83E1357EEFB8BD"));
        let a = Artifact::new(vec![b'x'; 10]);
        let mut d = flate2::read::GzDecoder::new(a.gzipped());
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut d, &mut out).unwrap();
        assert_eq!(out, a.body());
    }
}
