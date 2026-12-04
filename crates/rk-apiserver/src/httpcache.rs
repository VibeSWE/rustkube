//! HTTP caching and negotiation helpers shared by aggregated discovery and
//! OpenAPI serving.
//!
//! * [`Artifact`]: an immutable, pre-rendered response body with its strong
//!   content ETag (upstream `computeETag`: `%X` of SHA-512) and a lazily
//!   pre-compressed gzip copy.
//! * [`if_none_match`]: RFC 9110 §13.1.2 `If-None-Match` evaluation (weak
//!   comparison, `*`, comma-separated lists, `W/` prefixes).
//! * [`accepts_gzip`]: RFC 9110 §12.5.3 `Accept-Encoding` evaluation.
//! * [`accept_clauses`]: `goautoneg.ParseAccept` (q descending, then
//!   `type/subtype` > `type/*` > `*/*`, stable for ties).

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

/// RFC 9110 §13.1.2: whether an `If-None-Match` header matches the current
/// entity tag `etag` (unquoted opaque value) under **weak** comparison.
///
/// Accepts `*`, comma-separated lists, `W/"…"` weak tags and (leniently)
/// unquoted tokens; anything unparsable never matches.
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
        if value == "*" || (!value.is_empty() && value == etag) {
            return true;
        }
        rest = after;
    }
    false
}

/// RFC 9110 §12.5.3: whether `Accept-Encoding` admits `gzip` (an explicit
/// `gzip` coding wins over `*`; `q=0` refuses).
#[must_use]
pub fn accepts_gzip(header: &str) -> bool {
    let mut gzip: Option<bool> = None;
    let mut star: Option<bool> = None;
    for part in header.split(',') {
        let mut it = part.split(';');
        let coding = it.next().unwrap_or("").trim();
        let ok = it.all(|p| {
            p.trim()
                .split_once('=')
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("q"))
                .is_none_or(|(_, v)| v.trim().parse::<f32>().is_ok_and(|q| q > 0.0))
        });
        if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            gzip = Some(ok);
        } else if coding == "*" {
            star = Some(ok);
        }
    }
    gzip.or(star).unwrap_or(false)
}

/// gzip (default level) of `data`.
#[must_use]
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(
        Vec::with_capacity(data.len() / 4 + 64),
        flate2::Compression::default(),
    );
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

    /// Wraps `body` under an explicit ETag (one validator shared by several
    /// encodings of the same object, like upstream aggregated discovery).
    #[must_use]
    pub fn with_etag(body: Vec<u8>, etag: String) -> Self {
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

/// Answers a GET for `a`: `304 Not Modified` when `If-None-Match` matches,
/// otherwise `200` with the (optionally gzip-encoded) body. The ETag is the
/// same for both content-codings, like upstream's compression filter.
#[must_use]
pub fn serve(a: &Artifact, req: &RestRequest<'_>, o: ServeOpts) -> RestResponse {
    let mut headers = Vec::with_capacity(4);
    headers.push(("ETag", quoted(a.etag())));
    headers.push(("Vary", o.vary.to_owned()));
    if let Some(cc) = o.cache_control {
        headers.push(("Cache-Control", cc.to_owned()));
    }
    if if_none_match(req.if_none_match, a.etag()) {
        return RestResponse {
            code: 304,
            content_type: "",
            headers,
            ..RestResponse::default()
        };
    }
    let body = if o.gzip && a.body().len() >= GZIP_MIN_BYTES && accepts_gzip(req.accept_encoding) {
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
    /// Parameters other than `q`, in header order.
    pub params: Vec<(&'a str, &'a str)>,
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
            .map_or("", |(_, v)| *v)
    }

    /// Whether this clause's range matches `ty/subtype`.
    #[must_use]
    pub fn matches(&self, ty: &str, subtype: &str) -> bool {
        (self.ty == "*" || self.ty.eq_ignore_ascii_case(ty))
            && (self.subtype == "*" || self.subtype.eq_ignore_ascii_case(subtype))
    }

    const fn specificity(&self) -> u8 {
        match (self.ty.as_bytes(), self.subtype.as_bytes()) {
            (b"*", _) => 0,
            (_, b"*") => 1,
            _ => 2,
        }
    }
}

/// `goautoneg.ParseAccept`: clauses sorted by q (descending) then
/// specificity, header order among equals. An empty header is `*/*`.
#[must_use]
pub fn accept_clauses(header: &str) -> Vec<AcceptClause<'_>> {
    let header = if header.trim().is_empty() {
        "*/*"
    } else {
        header
    };
    let mut out: Vec<AcceptClause<'_>> = Vec::new();
    for raw in header.split(',') {
        let mut parts = raw.split(';');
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
            let (k, v) = (k.trim(), v.trim().trim_matches('"'));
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
        assert!(if_none_match("ABC", "ABC"));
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
