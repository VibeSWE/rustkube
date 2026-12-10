//! Proxied-response URL rewriting (upstream
//! `k8s.io/apimachinery/pkg/util/proxy/transport.go` `Transport`, which
//! `pods|services|nodes/proxy` wrap around their backend transport).
//!
//! * A backend `Location` is rewritten under the proxy prefix
//!   ([`super::headers::rewrite_location`]) and the body is left alone.
//! * Otherwise a `text/html` body (identity, `gzip` or `deflate` encoded) is
//!   buffered and every URL-valued attribute of the upstream `atomsToAttrs`
//!   table (`<a href>`, `<img src>`, `<form action>`, …) that is an absolute
//!   path, or an absolute URL of the backend itself, is moved under the proxy
//!   prefix: `<a href="/rewriteme">` served by
//!   `/api/v1/namespaces/ns/pods/web:80/proxy/` becomes
//!   `<a href="/api/v1/namespaces/ns/pods/web:80/proxy/rewriteme">`. Relative
//!   URLs, other origins and paths already under the prefix are unchanged.
//!
//! Only the rewritten attribute values change; every other byte of the
//! document (text, comments, raw-text elements such as `<script>`, the
//! other attributes) is copied verbatim. A body larger than
//! [`MAX_HTML_REWRITE_BYTES`] (wire size), or whose decoded or rewritten
//! form exceeds four times that, is relayed unmodified; URL attributes over
//! 64 KiB are left alone, and no other attribute is ever decoded.

use std::io::{Read as _, Write as _};

/// Largest buffered (wire-size) `text/html` body that is rewritten; larger
/// bodies stream through unmodified.
pub const MAX_HTML_REWRITE_BYTES: usize = 8 * 1024 * 1024;

/// Largest decoded `text/html` document that is rewritten (bounds a
/// compression bomb), and the cap on the rewritten output: a document whose
/// rewritten form would exceed it is relayed unmodified.
const MAX_HTML_DECODED_BYTES: usize = 4 * MAX_HTML_REWRITE_BYTES;

/// Longest URL attribute value (raw bytes) that is decoded and rewritten;
/// longer values are copied through untouched, so no allocation is ever
/// proportional to one attribute.
const MAX_URL_ATTR_BYTES: usize = 64 * 1024;

/// Bytes after `&` searched for the `;` closing a character reference
/// (`&#x10FFFF;` is the longest one decoded), keeping decoding linear.
const MAX_ENTITY_BYTES: usize = 12;

/// Upstream `atomsToAttrs`: the URL-valued attributes of each element.
const URL_ATTRS: [(&str, &[&str]); 25] = [
    ("a", &["href"]),
    ("applet", &["codebase"]),
    ("area", &["href"]),
    ("audio", &["src"]),
    ("base", &["href"]),
    ("blockquote", &["cite"]),
    ("body", &["background"]),
    ("button", &["formaction"]),
    ("command", &["icon"]),
    ("del", &["cite"]),
    ("embed", &["src"]),
    ("form", &["action"]),
    ("frame", &["longdesc", "src"]),
    ("head", &["profile"]),
    ("html", &["manifest"]),
    ("iframe", &["longdesc", "src"]),
    ("img", &["longdesc", "src", "usemap"]),
    ("input", &["src", "usemap", "formaction"]),
    ("ins", &["cite"]),
    ("link", &["href"]),
    ("object", &["classid", "codebase", "data", "usemap"]),
    ("q", &["cite"]),
    ("script", &["src"]),
    ("source", &["src"]),
    ("video", &["poster", "src"]),
];

/// Elements whose content is raw text (Go `html.Tokenizer` `rawTag`): no
/// markup inside them is tokenized until the matching end tag.
const RAW_TEXT: [&str; 10] = [
    "iframe",
    "noembed",
    "noframes",
    "noscript",
    "plaintext",
    "script",
    "style",
    "textarea",
    "title",
    "xmp",
];

/// A `text/html` body's `Content-Encoding` that can be rewritten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HtmlEncoding {
    /// No content coding.
    Identity,
    /// `gzip`.
    Gzip,
    /// `deflate` (raw DEFLATE, like Go `compress/flate`).
    Deflate,
}

/// Whether a response with this `Content-Type` / `Content-Encoding` gets its
/// HTML rewritten, and how its body is coded. Upstream compares the media
/// type (parameters dropped) with `text/html`; an unknown coding is relayed
/// unmodified.
#[must_use]
pub fn html_encoding(content_type: Option<&str>, encoding: Option<&str>) -> Option<HtmlEncoding> {
    let media = content_type?.split(';').next().unwrap_or_default().trim();
    if !media.eq_ignore_ascii_case("text/html") {
        return None;
    }
    match encoding.map(str::trim).unwrap_or_default() {
        "" => Some(HtmlEncoding::Identity),
        e if e.eq_ignore_ascii_case("gzip") => Some(HtmlEncoding::Gzip),
        e if e.eq_ignore_ascii_case("deflate") => Some(HtmlEncoding::Deflate),
        _ => None,
    }
}

/// Upstream `Transport.rewriteURL` for one URL: an absolute path (not
/// `//authority`), or an `http(s)` URL whose authority is the backend's,
/// becomes `prefix` + path (+ query / fragment, also when they follow the
/// authority directly: `http://backend?x=1` → `prefix/?x=1`); a path already
/// under `prefix` only loses the backend authority. `None`: leave the URL
/// unchanged (relative, another origin, a non-HTTP scheme).
#[must_use]
pub fn rewrite_url(s: &str, backend_authority: &str, prefix: &str) -> Option<String> {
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
    let prefix = prefix.trim_end_matches('/');
    if !prefix.is_empty() && path.starts_with('/') && under_prefix(path, prefix) {
        return Some(path.to_owned());
    }
    let mut out = String::with_capacity(prefix.len() + path.len() + 1);
    out.push_str(prefix);
    if !path.starts_with('/') {
        // `?query` / `#fragment` right after the authority: the root path.
        out.push('/');
    }
    out.push_str(path);
    Some(out)
}

/// Whether `path` is `prefix` itself or lies below it (`prefix/…`,
/// `prefix?…`, `prefix#…`).
fn under_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
}

/// Decodes `body` (bounded by [`MAX_HTML_DECODED_BYTES`]), rewrites its URL
/// attributes with `rewrite`, and re-encodes it. `None`: undecodable or too
/// large once decoded, or nothing to rewrite — relay `body` unmodified.
#[must_use]
pub fn rewrite_body(
    body: &[u8],
    encoding: HtmlEncoding,
    rewrite: &mut dyn FnMut(&str) -> Option<String>,
) -> Option<Vec<u8>> {
    let decoded;
    let html: &[u8] = match encoding {
        HtmlEncoding::Identity => body,
        HtmlEncoding::Gzip => {
            decoded = read_bounded(flate2::read::MultiGzDecoder::new(body))?;
            &decoded
        }
        HtmlEncoding::Deflate => {
            decoded = read_bounded(flate2::read::DeflateDecoder::new(body))?;
            &decoded
        }
    };
    let rewritten = rewrite_html_capped(html, MAX_HTML_DECODED_BYTES, rewrite)?;
    match encoding {
        HtmlEncoding::Identity => Some(rewritten),
        HtmlEncoding::Gzip => {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&rewritten).ok()?;
            enc.finish().ok()
        }
        HtmlEncoding::Deflate => {
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&rewritten).ok()?;
            enc.finish().ok()
        }
    }
}

fn read_bounded(r: impl std::io::Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let limit = u64::try_from(MAX_HTML_DECODED_BYTES).unwrap_or(u64::MAX);
    r.take(limit.saturating_add(1)).read_to_end(&mut out).ok()?;
    (out.len() <= MAX_HTML_DECODED_BYTES).then_some(out)
}

/// Rewrites the URL attributes of every start tag of `html` (upstream
/// `rewriteHTML`). `None` when no attribute changed, or when the rewritten
/// document would exceed [`MAX_HTML_DECODED_BYTES`] (relay it unmodified).
#[must_use]
pub fn rewrite_html(
    html: &[u8],
    rewrite: &mut dyn FnMut(&str) -> Option<String>,
) -> Option<Vec<u8>> {
    rewrite_html_capped(html, MAX_HTML_DECODED_BYTES, rewrite)
}

/// [`rewrite_html`] with an explicit output cap (`None` once exceeded).
fn rewrite_html_capped(
    html: &[u8],
    cap: usize,
    rewrite: &mut dyn FnMut(&str) -> Option<String>,
) -> Option<Vec<u8>> {
    let n = html.len();
    let mut out = Splicer::new(cap);
    let mut i = 0_usize;
    while let Some(off) = html
        .get(i..)
        .and_then(|r| r.iter().position(|&b| b == b'<'))
    {
        i += off;
        i = match html.get(i + 1) {
            // `<!-- … -->` comments and `<!DOCTYPE …>`-style declarations.
            Some(b'!') => {
                if html.get(i..).is_some_and(|r| r.starts_with(b"<!--")) {
                    find(html, i + 4, b"-->").map_or(n, |e| e + 3)
                } else {
                    find(html, i + 2, b">").map_or(n, |e| e + 1)
                }
            }
            // Processing instructions and end tags carry no URL attribute.
            Some(b'?' | b'/') => find(html, i + 2, b">").map_or(n, |e| e + 1),
            Some(c) if c.is_ascii_alphabetic() => {
                let tag = rewrite_start_tag(html, i + 1, rewrite, &mut out);
                if out.overflowed {
                    return None;
                }
                content_start(html, &tag)
            }
            _ => i + 1,
        };
    }
    out.finish(html)
}

/// A parsed start tag (ranges into the document; nothing is allocated).
#[derive(Debug)]
struct StartTag {
    /// Element name range.
    name: (usize, usize),
    self_closing: bool,
    /// Index after the closing `>` (or the end of input).
    end: usize,
}

/// One step of attribute parsing.
enum Step {
    /// The tag ends: `end` is after its `>` (or the end of input).
    End { end: usize, self_closing: bool },
    /// A token without a value (a bare attribute name, a lone `/`): resume
    /// at the index.
    Skip(usize),
    /// `key=value`: the key and value ranges and the value token `span`
    /// (quotes included) a rewrite replaces; resume at `span.1`.
    Attr {
        key: (usize, usize),
        value: (usize, usize),
        span: (usize, usize),
    },
}

/// Parses the start tag whose name begins at `i` (just after `<`), like the
/// Go tokenizer, rewriting its URL attributes into `out` as they are met:
/// only the attributes of the upstream table are ever decoded, every other
/// one is skipped without allocating.
fn rewrite_start_tag(
    html: &[u8],
    i: usize,
    rewrite: &mut dyn FnMut(&str) -> Option<String>,
    out: &mut Splicer,
) -> StartTag {
    let name_end = scan(html, i, |b| !is_space(b) && b != b'/' && b != b'>');
    let url_attrs = html.get(i..name_end).and_then(url_attrs_of);
    let mut at = name_end;
    loop {
        match next_attr(html, at) {
            Step::End { end, self_closing } => {
                return StartTag {
                    name: (i, name_end),
                    self_closing,
                    end,
                };
            }
            Step::Skip(next) => at = next,
            Step::Attr { key, value, span } => {
                at = span.1;
                let wanted = url_attrs.is_some_and(|attrs| {
                    html.get(key.0..key.1)
                        .is_some_and(|k| attrs.iter().any(|a| k.eq_ignore_ascii_case(a.as_bytes())))
                });
                if wanted && !out.overflowed {
                    rewrite_value(html, value, span, rewrite, out);
                }
            }
        }
    }
}

/// The next attribute token at or after `i`: attribute names run to
/// whitespace, `/`, `=` or `>` (a leading `=` belongs to the name).
fn next_attr(html: &[u8], i: usize) -> Step {
    let i = scan(html, i, is_space);
    match html.get(i) {
        None => {
            return Step::End {
                end: html.len(),
                self_closing: false,
            };
        }
        Some(b'>') => {
            return Step::End {
                end: i + 1,
                self_closing: false,
            };
        }
        Some(b'/') => {
            return if html.get(i + 1) == Some(&b'>') {
                Step::End {
                    end: i + 2,
                    self_closing: true,
                }
            } else {
                Step::Skip(i + 1)
            };
        }
        Some(_) => {}
    }
    let key_end = scan(html, i + 1, |b| {
        !is_space(b) && b != b'/' && b != b'=' && b != b'>'
    });
    let eq = scan(html, key_end, is_space);
    if html.get(eq) != Some(&b'=') {
        return Step::Skip(eq);
    }
    let span_start = scan(html, eq + 1, is_space);
    let (value, span_end) = parse_value(html, span_start);
    Step::Attr {
        key: (i, key_end),
        value,
        span: (span_start, span_end),
    }
}

/// Decodes and rewrites one URL attribute value (at most
/// [`MAX_URL_ATTR_BYTES`]; longer ones are left alone).
fn rewrite_value(
    html: &[u8],
    value: (usize, usize),
    span: (usize, usize),
    rewrite: &mut dyn FnMut(&str) -> Option<String>,
    out: &mut Splicer,
) {
    let Some(raw) = html
        .get(value.0..value.1)
        .filter(|r| r.len() <= MAX_URL_ATTR_BYTES)
    else {
        return;
    };
    let Ok(raw) = core::str::from_utf8(raw) else {
        return;
    };
    if let Some(new) = rewrite(&unescape(raw)) {
        out.replace(html, span, &new);
    }
}

/// The URL attributes of element `name` (ASCII case-insensitive).
fn url_attrs_of(name: &[u8]) -> Option<&'static [&'static str]> {
    URL_ATTRS
        .iter()
        .find(|(t, _)| name.eq_ignore_ascii_case(t.as_bytes()))
        .map(|(_, attrs)| *attrs)
}

/// Where tokenizing resumes after `tag`: past the content of a raw-text
/// element (to its end tag), else right after the tag.
fn content_start(html: &[u8], tag: &StartTag) -> usize {
    let name = html.get(tag.name.0..tag.name.1).unwrap_or_default();
    if tag.self_closing
        || !RAW_TEXT
            .iter()
            .any(|t| name.eq_ignore_ascii_case(t.as_bytes()))
    {
        tag.end
    } else if name.eq_ignore_ascii_case(b"plaintext") {
        html.len()
    } else {
        raw_text_end(html, tag.end, name)
    }
}

/// Copies untouched input through and splices rewritten attribute values,
/// never growing past `cap` bytes.
struct Splicer {
    out: Vec<u8>,
    /// Bytes of the input before `copied` are already in `out`.
    copied: usize,
    changed: bool,
    cap: usize,
    /// The output would exceed `cap`: the document is relayed unmodified.
    overflowed: bool,
}

impl Splicer {
    const fn new(cap: usize) -> Self {
        Self {
            out: Vec::new(),
            copied: 0,
            changed: false,
            cap,
            overflowed: false,
        }
    }

    /// Replaces the value token `span` (quotes included) of `html` with the
    /// double-quoted, escaped `value`.
    fn replace(&mut self, html: &[u8], span: (usize, usize), value: &str) {
        let gap = html.get(self.copied..span.0).unwrap_or_default();
        let need = self
            .out
            .len()
            .saturating_add(gap.len())
            .saturating_add(escaped_len(value))
            .saturating_add(2);
        if self.overflowed || need > self.cap {
            self.overflowed = true;
            return;
        }
        self.out.extend_from_slice(gap);
        self.out.push(b'"');
        escape_into(value, &mut self.out);
        self.out.push(b'"');
        self.copied = span.1;
        self.changed = true;
    }

    fn finish(mut self, html: &[u8]) -> Option<Vec<u8>> {
        let rest = html.get(self.copied..).unwrap_or_default();
        if !self.changed || self.overflowed || self.out.len().saturating_add(rest.len()) > self.cap
        {
            return None;
        }
        self.out.extend_from_slice(rest);
        Some(self.out)
    }
}

/// First index `>= from` where `needle` starts.
fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Index of the `<` of the end tag closing raw-text element `name` (ASCII
/// case-insensitive `</name` followed by whitespace, `/` or `>`), or the end.
fn raw_text_end(html: &[u8], from: usize, name: &[u8]) -> usize {
    let mut i = from;
    while let Some(p) = find(html, i, b"</") {
        let after = p + 2;
        let end = after + name.len();
        let matches = html
            .get(after..end)
            .is_some_and(|t| t.eq_ignore_ascii_case(name));
        let delimited = html
            .get(end)
            .is_none_or(|&b| is_space(b) || b == b'/' || b == b'>');
        if matches && delimited {
            return p;
        }
        i = after;
    }
    html.len()
}

const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

/// First index `>= i` whose byte fails `keep` (or the end).
fn scan(html: &[u8], mut i: usize, keep: impl Fn(u8) -> bool) -> usize {
    while html.get(i).is_some_and(|&b| keep(b)) {
        i += 1;
    }
    i
}

/// An attribute value starting at `i`: `"…"`, `'…'` (an unterminated quote
/// runs to the end) or unquoted up to whitespace or `>`. Returns the value
/// range and the index after the value token.
fn parse_value(html: &[u8], i: usize) -> ((usize, usize), usize) {
    match html.get(i) {
        Some(&q @ (b'"' | b'\'')) => {
            let v_start = i + 1;
            let close = scan(html, v_start, |b| b != q);
            if close < html.len() {
                ((v_start, close), close + 1)
            } else {
                ((v_start, close), close)
            }
        }
        _ => {
            let end = scan(html, i, |b| !is_space(b) && b != b'>');
            ((i, end), end)
        }
    }
}

/// Decodes the character references an attribute value commonly carries
/// (`&amp;` `&lt;` `&gt;` `&quot;` `&apos;` and numeric ones); any other `&`
/// sequence is kept literally.
fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(rest.get(..p).unwrap_or_default());
        let tail = rest.get(p..).unwrap_or_default();
        // Only the next `MAX_ENTITY_BYTES` bytes are searched: `&` runs without
        // `;` stay linear.
        let semi = tail
            .as_bytes()
            .iter()
            .take(MAX_ENTITY_BYTES + 1)
            .position(|&b| b == b';');
        let decoded = semi.and_then(|e| {
            let ent = tail.get(1..e)?;
            let c = match ent {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let num = ent.strip_prefix('#')?;
                    let v = match num.strip_prefix(['x', 'X']) {
                        Some(h) => u32::from_str_radix(h, 16).ok()?,
                        None => num.parse::<u32>().ok()?,
                    };
                    char::from_u32(v)?
                }
            };
            Some((c, e + 1))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = tail.get(len..).unwrap_or_default();
            }
            None => {
                out.push('&');
                rest = tail.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    out
}

/// Length of [`escape_into`]'s output for `s`.
fn escaped_len(s: &str) -> usize {
    s.bytes()
        .map(|b| match b {
            b'&' | b'\'' | b'"' | b'\r' => 5,
            b'<' | b'>' => 4,
            _ => 1,
        })
        .sum()
}

/// Go `html.escape` of an attribute value (`&`, `'`, `<`, `>`, `"`, `\r`).
fn escape_into(s: &str, out: &mut Vec<u8>) {
    for &b in s.as_bytes() {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'\'' => out.extend_from_slice(b"&#39;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&#34;"),
            b'\r' => out.extend_from_slice(b"&#13;"),
            _ => out.push(b),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    const PREFIX: &str = "/api/v1/namespaces/proxy-1381/pods/http:web-0:1080/proxy";
    const BACKEND: &str = "10.42.0.7:1080";

    fn rw(html: &str) -> String {
        let out = rewrite_html(html.as_bytes(), &mut |u| rewrite_url(u, BACKEND, PREFIX));
        out.map_or_else(|| html.to_owned(), |b| String::from_utf8(b).unwrap())
    }

    /// Conformance `Proxy version v1 should proxy through a service and a
    /// pod`: agnhost `porter` serves `<a href="/rewriteme">test</a>`.
    #[test]
    fn rewrites_the_conformance_anchor() {
        assert_eq!(
            rw(r#"<a href="/rewriteme">test</a>"#),
            format!(r#"<a href="{PREFIX}/rewriteme">test</a>"#)
        );
        let https = "/api/v1/namespaces/proxy-1381/pods/https:web-0:443/proxy";
        let out = rewrite_html(br#"<a href="/tlsrewriteme">test</a>"#, &mut |u| {
            rewrite_url(u, "10.42.0.7:443", https)
        })
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(r#"<a href="{https}/tlsrewriteme">test</a>"#)
        );
    }

    #[test]
    fn rewrites_every_url_attribute_and_quoting_style() {
        let html = concat!(
            "<!DOCTYPE html><HTML><Head><title>x <a href=\"/no\"></title>",
            "<IMG SRC='/i.png' alt=\"/kept\">",
            "<form method=post action=/submit>",
            "<script src=\"/app.js\">var s = '<a href=\"/in-script\">';</script>",
            "<a href=\"http://10.42.0.7:1080/abs?q=1&amp;r=2#f\">x</a>",
            "<a href=\"http://other.example/x\">o</a>",
            "<a href=\"relative/x\">r</a>",
            "<a href=\"//10.42.0.7:1080/proto-relative\">p</a>",
            "<!-- <a href=\"/in-comment\"> -->",
            "<link rel=stylesheet href=\"/s.css\"/>",
            "<div data-href=\"/not-a-url-attr\"></div>",
            "</HTML>"
        );
        let want = format!(
            concat!(
                "<!DOCTYPE html><HTML><Head><title>x <a href=\"/no\"></title>",
                "<IMG SRC=\"{p}/i.png\" alt=\"/kept\">",
                "<form method=post action=\"{p}/submit\">",
                "<script src=\"{p}/app.js\">var s = '<a href=\"/in-script\">';</script>",
                "<a href=\"{p}/abs?q=1&amp;r=2#f\">x</a>",
                "<a href=\"http://other.example/x\">o</a>",
                "<a href=\"relative/x\">r</a>",
                "<a href=\"//10.42.0.7:1080/proto-relative\">p</a>",
                "<!-- <a href=\"/in-comment\"> -->",
                "<link rel=stylesheet href=\"{p}/s.css\"/>",
                "<div data-href=\"/not-a-url-attr\"></div>",
                "</HTML>"
            ),
            p = PREFIX
        );
        assert_eq!(rw(html), want);
    }

    #[test]
    fn leaves_prefixed_paths_and_untouched_documents_alone() {
        let already = format!(r#"<a href="{PREFIX}/x">x</a>"#);
        assert_eq!(rw(&already), already);
        assert!(rewrite_html(b"<p>no links</p>", &mut |_| Some("/x".to_owned())).is_none());
        // Escapes in the rewritten value follow Go `html.escape`.
        assert_eq!(
            rw(r#"<a href="/a?x=&quot;y&quot;&lt;">t</a>"#),
            format!(r#"<a href="{PREFIX}/a?x=&#34;y&#34;&lt;">t</a>"#)
        );
        // Truncated markup never panics and never loses bytes.
        for bad in [
            "<a href=\"/x",
            "<a href=",
            "<a",
            "<",
            "<!--",
            "<script>",
            "<a href='/x",
        ] {
            let out = rw(bad);
            assert!(out.len() >= bad.len(), "{bad:?} -> {out:?}");
        }
    }

    /// Attributes are handled one at a time: a tag with a huge non-URL
    /// attribute and thousands of other attributes still gets its URL
    /// attribute rewritten (and only it), and a URL attribute larger than
    /// [`MAX_URL_ATTR_BYTES`] is copied through untouched.
    #[test]
    fn huge_and_numerous_attributes_are_bounded() {
        let big = "x".repeat(4 * 1024 * 1024);
        let many = " data-k=v".repeat(20_000);
        let html = format!(r#"<a data-big="{big}"{many} href="/r">t</a>"#);
        assert_eq!(
            rw(&html),
            format!(r#"<a data-big="{big}"{many} href="{PREFIX}/r">t</a>"#)
        );

        let huge_url = format!("/{}", "u".repeat(MAX_URL_ATTR_BYTES));
        let mut calls = 0_usize;
        let html = format!(r#"<a href="{huge_url}">t</a><img src="/i.png">"#);
        let out = rewrite_html(html.as_bytes(), &mut |u| {
            calls += 1;
            rewrite_url(u, BACKEND, PREFIX)
        })
        .unwrap();
        assert_eq!(calls, 1, "the oversized URL is never decoded");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(r#"<a href="{huge_url}">t</a><img src="{PREFIX}/i.png">"#)
        );
    }

    /// Rewrites grow the document; past the output cap it is relayed
    /// unmodified instead.
    #[test]
    fn output_expansion_past_the_cap_falls_back() {
        let html = "<a href=/x>".repeat(1000);
        let grown =
            rewrite_html(html.as_bytes(), &mut |u| rewrite_url(u, BACKEND, PREFIX)).unwrap();
        assert!(grown.len() > html.len() * 5);
        let rw_capped = |cap: usize| {
            rewrite_html_capped(html.as_bytes(), cap, &mut |u| {
                rewrite_url(u, BACKEND, PREFIX)
            })
        };
        assert!(rw_capped(html.len() * 2).is_none());
        assert!(
            rw_capped(grown.len() - 1).is_none(),
            "the tail is capped too"
        );
        assert_eq!(rw_capped(grown.len()).unwrap(), grown);
    }

    /// `&` runs without `;` decode in linear time.
    #[test]
    fn entity_decoding_is_linear() {
        let amps = "&".repeat(1_000_000);
        assert_eq!(unescape(&amps), amps);
        let mixed = "&amp&;&#;&#x;&#99999999999;&lt;".repeat(50_000);
        let out = unescape(&mixed);
        assert!(out.ends_with("&amp&;&#;&#x;&#99999999999;<"));
        let html = format!(r#"<a href="/{}">t</a>"#, "&".repeat(60_000));
        assert_eq!(
            rw(&html),
            format!(r#"<a href="{PREFIX}/{}">t</a>"#, "&amp;".repeat(60_000))
        );
    }

    #[test]
    fn rewrite_url_matches_upstream_rewrite_url() {
        let r = |u: &str| rewrite_url(u, BACKEND, PREFIX);
        assert_eq!(r("/x/y?z#f").unwrap(), format!("{PREFIX}/x/y?z#f"));
        assert_eq!(r("http://10.42.0.7:1080/x").unwrap(), format!("{PREFIX}/x"));
        assert_eq!(
            r(&format!("http://10.42.0.7:1080{PREFIX}/x")).unwrap(),
            format!("{PREFIX}/x")
        );
        assert_eq!(r(PREFIX).unwrap(), PREFIX);
        assert_eq!(
            r(&format!("{PREFIX}x")).unwrap(),
            format!("{PREFIX}{PREFIX}x"),
            "a sibling path is not under the prefix"
        );
        for kept in [
            "x",
            "",
            "#top",
            "?q",
            "//evil/x",
            "mailto:a@b",
            "https://evil/x",
        ] {
            assert!(r(kept).is_none(), "{kept:?}");
        }
    }

    #[test]
    fn content_type_and_encoding_gate() {
        let e = html_encoding;
        assert_eq!(
            e(Some("text/html; charset=utf-8"), None),
            Some(HtmlEncoding::Identity)
        );
        assert_eq!(e(Some("TEXT/HTML"), Some("gzip")), Some(HtmlEncoding::Gzip));
        assert_eq!(
            e(Some("text/html"), Some("deflate")),
            Some(HtmlEncoding::Deflate)
        );
        assert_eq!(e(Some("text/html"), Some("br")), None);
        assert_eq!(e(Some("text/plain"), None), None);
        assert_eq!(e(Some("application/xhtml+xml"), None), None);
        assert_eq!(e(None, None), None);
    }

    #[test]
    fn rewrites_compressed_bodies() {
        let html = br#"<a href="/rewriteme">test</a>"#;
        let want = format!(r#"<a href="{PREFIX}/rewriteme">test</a>"#);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(html).unwrap();
        let gz = gz.finish().unwrap();
        let out = rewrite_body(&gz, HtmlEncoding::Gzip, &mut |u| {
            rewrite_url(u, BACKEND, PREFIX)
        })
        .unwrap();
        let mut plain = String::new();
        flate2::read::GzDecoder::new(out.as_slice())
            .read_to_string(&mut plain)
            .unwrap();
        assert_eq!(plain, want);

        let mut df = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        df.write_all(html).unwrap();
        let df = df.finish().unwrap();
        let out = rewrite_body(&df, HtmlEncoding::Deflate, &mut |u| {
            rewrite_url(u, BACKEND, PREFIX)
        })
        .unwrap();
        let mut plain = String::new();
        flate2::read::DeflateDecoder::new(out.as_slice())
            .read_to_string(&mut plain)
            .unwrap();
        assert_eq!(plain, want);

        // Corrupt gzip: relayed unmodified.
        assert!(
            rewrite_body(b"not gzip", HtmlEncoding::Gzip, &mut |_| Some(
                "/x".to_owned()
            ))
            .is_none()
        );
    }
}
