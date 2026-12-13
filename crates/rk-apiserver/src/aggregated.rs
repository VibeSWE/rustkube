//! KEP-3352 aggregated discovery (`apidiscovery.k8s.io/v2`) for `/api` and
//! `/apis`, negotiated against legacy discovery on the same URLs.
//!
//! * [`negotiate_root`] follows upstream `NegotiateMediaTypeOptions` with the
//!   aggregated `DiscoveryEndpointRestrictions`, evaluating **every**
//!   representation (legacy JSON / protobuf, aggregated JSON / protobuf)
//!   with the RFC 9110 most-specific-range matcher: a clause asking for
//!   `…;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList` addresses the
//!   aggregated documents, a clause without `g` / `v` / `as` the legacy ones,
//!   and an unusable clause (`;stream=invalid`) is skipped rather than
//!   hiding a valid fallback, while an explicit `q=0` exclusion
//!   (`application/json;q=0, */*`) is honoured. The highest `q` wins, then
//!   the more specific range, then the clause listed first. Any other `g` /
//!   `v` / `as` (the removed `v2beta1`, a typo) never matches; if nothing
//!   does, `406 Not Acceptable`.
//! * Documents are rendered once per [`CatalogSnapshot`] (JSON in Go field
//!   order and gogo-compatible `k8s\0` protobuf). Each encoding carries its
//!   own strong ETag (`%X` SHA-512 of its body, plus the gzip suffix when
//!   compressed — see [`httpcache::serve`]), `Vary: Accept,
//!   Accept-Encoding` and `Cache-Control: public`; a matching
//!   `If-None-Match` answers `304 Not Modified`.
//! * `responseKind` mirrors the legacy `APIResource` exactly like upstream
//!   `ConvertGroupVersionIntoToDiscovery` (empty group / version for main
//!   resources and same-group subresources).

use std::sync::Arc;

use rk_api_meta::{ListMeta, ObjectMeta};
use rk_wire::protobuf::{begin_nested, end_nested, put_bytes, put_key};
use rk_wire::{EndpointKind, Negotiated, NegotiationContext, WireFormat};

use crate::catalog::{CatalogSnapshot, GroupInfo, ResourceInfo, SubresourceInfo};
use crate::error::{ApiError, ApiResult};
use crate::httpcache::{self, Artifact, ServeOpts};
use crate::rest::{RestRequest, RestResponse, SERVED};

/// `Content-Type` (and `Accept`) of aggregated discovery as JSON.
pub const AGGREGATED_JSON: &str =
    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";
/// `Content-Type` (and `Accept`) of aggregated discovery as protobuf.
pub const AGGREGATED_PROTOBUF: &str =
    "application/vnd.kubernetes.protobuf;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";

const WT_LEN: u8 = 2;
const MAGIC: [u8; 4] = *b"k8s\0";

/// Which discovery root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    /// `/api` (the legacy core group).
    Api,
    /// `/apis` (every named group).
    Apis,
}

impl Root {
    const fn index(self) -> usize {
        match self {
            Self::Api => 0,
            Self::Apis => 1,
        }
    }

    fn includes(self, g: &GroupInfo) -> bool {
        match self {
            Self::Api => g.name.is_empty(),
            Self::Apis => !g.name.is_empty(),
        }
    }
}

/// Outcome of root discovery negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootChoice {
    /// Aggregated discovery as JSON.
    AggregatedJson,
    /// Aggregated discovery as protobuf.
    AggregatedProtobuf,
    /// Legacy discovery in the negotiated format.
    Legacy(Negotiated),
}

fn negotiate_legacy(accept: &str) -> ApiResult<Negotiated> {
    rk_wire::negotiate_output(
        accept,
        &NegotiationContext {
            served: SERVED,
            endpoint: EndpointKind::Other,
            tables: false,
        },
    )
    .map_err(|e| ApiError::wire(&e))
}

/// One `/api` / `/apis` representation: `(type, subtype, aggregated)`.
type Candidate = (&'static str, &'static str, bool);

/// Every root discovery representation, in server preference order.
const CANDIDATES: [Candidate; 4] = [
    ("application", "json", false),
    ("application", "vnd.kubernetes.protobuf", false),
    ("application", "json", true),
    ("application", "vnd.kubernetes.protobuf", true),
];

/// Whether `c` addresses aggregated discovery (`Some(true)`: `g`, `v`, `as`
/// exactly `apidiscovery.k8s.io` / `v2` / `APIGroupDiscoveryList`) or a
/// legacy document (`Some(false)`: none of them); any other `g` / `v` /
/// `as` (the removed `v2beta1`, `as=Table`, a typo) addresses nothing.
fn clause_target(c: &httpcache::AcceptClause<'_>) -> Option<bool> {
    let (g, v, as_) = (c.param("g"), c.param("v"), c.param("as"));
    if g.is_empty() && v.is_empty() && as_.is_empty() {
        Some(false)
    } else {
        (g == "apidiscovery.k8s.io" && v == "v2" && as_ == "APIGroupDiscoveryList").then_some(true)
    }
}

/// The choice clause `c` makes for candidate `cand` if it is **usable**
/// for it (upstream `acceptMediaTypeOptions` with the discovery endpoint
/// restrictions): its range covers the candidate, it addresses the
/// candidate's kind of document, and its parameters are acceptable — a
/// `stream` other than `watch` (`;stream=invalid`) or any non-empty `sv`
/// (`AllowsServerVersion` is always `false`) rejects the clause for both
/// kinds; `export` / `pretty` / `profile` and unrecognized parameters are
/// ignored like upstream. A legacy
/// clause is checked by the legacy negotiator against the concrete
/// candidate type, so `pretty=1` / `stream=watch` survive.
fn usable(c: &httpcache::AcceptClause<'_>, cand: Candidate) -> Option<RootChoice> {
    let (ty, subtype, aggregated) = cand;
    if !c.matches(ty, subtype) || clause_target(c)? != aggregated {
        return None;
    }
    for (k, v) in &c.params {
        if k.eq_ignore_ascii_case("stream") && !v.is_empty() && v.as_ref() != "watch" {
            return None;
        }
        // `AllowsServerVersion` is `false` for every discovery endpoint
        // (aggregated and default restrictions alike): any non-empty `sv`
        // rejects the clause.
        if k.eq_ignore_ascii_case("sv") && !v.is_empty() {
            return None;
        }
    }
    if aggregated {
        return Some(if subtype == "json" {
            RootChoice::AggregatedJson
        } else {
            RootChoice::AggregatedProtobuf
        });
    }
    let mut text = format!("{ty}/{subtype}");
    for (k, v) in &c.params {
        // Forward only the parameters legacy negotiation inspects (unknown
        // parameters such as `note="a;q=0;b"` are ignored per upstream).
        if !(k.eq_ignore_ascii_case("as")
            || k.eq_ignore_ascii_case("g")
            || k.eq_ignore_ascii_case("v")
            || k.eq_ignore_ascii_case("stream")
            || k.eq_ignore_ascii_case("sv")
            || k.eq_ignore_ascii_case("pretty"))
        {
            continue;
        }
        text.push(';');
        text.push_str(k);
        text.push('=');
        if !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b))
        {
            text.push_str(v);
        } else {
            text.push('"');
            for ch in v.chars() {
                if matches!(ch, '"' | '\\') {
                    text.push('\\');
                }
                text.push(ch);
            }
            text.push('"');
        }
    }
    let n = negotiate_legacy(&text).ok()?;
    let want = if subtype == "json" {
        WireFormat::Json
    } else {
        WireFormat::Protobuf
    };
    (n.format == want).then_some(RootChoice::Legacy(n))
}

#[cold]
#[inline(never)]
fn not_acceptable() -> ApiError {
    let types: Vec<&str> = SERVED.iter().map(WireFormat::media_type).collect();
    ApiError::from_status(rk_api_meta::Status::failure(
        406,
        "NotAcceptable",
        format!(
            "only the following media types are accepted: {}",
            types.join(", ")
        ),
    ))
}

/// Negotiates `/api` / `/apis` (see the module docs): RFC 9110 §12.5.1
/// over all four representations — each takes the quality of the most
/// specific `Accept` clause usable for it (`type/subtype` > `type/*` >
/// `*/*`, then the higher `q`), and one whose most specific clause has
/// `q=0` is excluded (`application/json;q=0, */*` selects legacy
/// protobuf). Among the rest the highest `q` wins, then the more specific
/// clause, then the clause listed first, then server preference
/// ([`CANDIDATES`] order). Empty list members are ignored; nothing
/// acceptable is `406 Not Acceptable`.
pub fn negotiate_root(accept: &str) -> ApiResult<RootChoice> {
    // Header order (one clause per non-empty member).
    let clauses: Vec<httpcache::AcceptClause<'_>> = httpcache::accept_members(accept)
        .filter_map(|m| httpcache::accept_clauses(m).into_iter().next())
        .collect();
    // ((q, specificity, clause index), choice)
    let mut best: Option<((f32, u8, usize), RootChoice)> = None;
    for cand in CANDIDATES {
        // The most specific usable clause (higher q among equals).
        let mut m: Option<((f32, u8, usize), RootChoice)> = None;
        for (i, c) in clauses.iter().enumerate() {
            let Some(choice) = usable(c, cand) else {
                continue;
            };
            let spec = c.specificity();
            if m.is_none_or(|((q, s, _), _)| spec > s || (spec == s && c.q > q)) {
                m = Some(((c.q, spec, i), choice));
            }
        }
        let Some((key @ (q, spec, i), choice)) = m else {
            continue;
        };
        if q <= 0.0 {
            continue;
        }
        let wins = best.is_none_or(|((bq, bs, bi), _)| {
            q.total_cmp(&bq)
                .then(spec.cmp(&bs))
                .then(bi.cmp(&i))
                .is_gt()
        });
        if wins {
            best = Some((key, choice));
        }
    }
    best.map(|(_, choice)| choice).ok_or_else(not_acceptable)
}

/// Serves aggregated discovery for `root` (JSON or protobuf).
#[must_use]
pub fn serve(
    snap: &CatalogSnapshot,
    root: Root,
    protobuf: bool,
    req: &RestRequest<'_>,
) -> RestResponse {
    let a = rendered_format(snap, root, protobuf);
    let ct = if protobuf {
        AGGREGATED_PROTOBUF
    } else {
        AGGREGATED_JSON
    };
    httpcache::serve(
        &a,
        req,
        ServeOpts {
            content_type: ct,
            vary: "Accept, Accept-Encoding",
            cache_control: Some("public"),
            gzip: true,
        },
    )
}

/// The cached JSON or protobuf document of `root` in `snap`, rendered lazily
/// per representation so a JSON caller never pays for protobuf rendering.
pub(crate) fn rendered_format(snap: &CatalogSnapshot, root: Root, protobuf: bool) -> Arc<Artifact> {
    let Some(cell) = snap
        .caches
        .aggregated
        .get(root.index())
        .and_then(|pair| pair.get(usize::from(protobuf)))
    else {
        return Arc::new(render_one(snap, root, protobuf));
    };
    Arc::clone(cell.get_or_init(|| Arc::new(render_one(snap, root, protobuf))))
}

fn render_one(snap: &CatalogSnapshot, root: Root, protobuf: bool) -> Artifact {
    let groups: Vec<&GroupInfo> = snap
        .served_groups()
        .iter()
        .filter(|g| root.includes(g))
        .collect();
    // Distinct representations, distinct strong ETags (RFC 9110 §8.8.3).
    if protobuf {
        Artifact::new(render_proto(snap, &groups))
    } else {
        Artifact::new(render_json(snap, &groups))
    }
}

// ---------------------------------------------------------------------------
// JSON (Go struct field order, `omitempty` honoured).
// ---------------------------------------------------------------------------

fn jstr(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if u32::from(c) < 0x20 => {
                out.push_str("\\u00");
                let b = u32::from(c);
                for d in [b >> 4, b & 0xf] {
                    out.push(char::from_digit(d, 16).unwrap_or('0'));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn jkey(out: &mut String, first: &mut bool, k: &str) {
    if !*first {
        out.push(',');
    }
    *first = false;
    jstr(out, k);
    out.push(':');
}

fn jstrs(out: &mut String, v: &[String]) {
    out.push('[');
    for (i, s) in v.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        jstr(out, s);
    }
    out.push(']');
}

fn jgvk(out: &mut String, group: &str, version: &str, kind: &str) {
    out.push_str("{\"group\":");
    jstr(out, group);
    out.push_str(",\"version\":");
    jstr(out, version);
    out.push_str(",\"kind\":");
    jstr(out, kind);
    out.push('}');
}

const fn scope(namespaced: bool) -> &'static str {
    if namespaced { "Namespaced" } else { "Cluster" }
}

fn json_sub(out: &mut String, s: &SubresourceInfo) {
    out.push_str("{\"subresource\":");
    jstr(out, &s.name);
    out.push_str(",\"responseKind\":");
    jgvk(out, &s.group, &s.version, &s.kind);
    out.push_str(",\"verbs\":");
    jstrs(out, &s.verbs);
    out.push('}');
}

fn json_resource(out: &mut String, r: &ResourceInfo) {
    let mut first = true;
    out.push('{');
    jkey(out, &mut first, "resource");
    jstr(out, &r.resource);
    jkey(out, &mut first, "responseKind");
    jgvk(out, "", "", &r.kind);
    jkey(out, &mut first, "scope");
    jstr(out, scope(r.namespaced));
    jkey(out, &mut first, "singularResource");
    jstr(out, &r.singular);
    jkey(out, &mut first, "verbs");
    jstrs(out, &r.verbs);
    if !r.short_names.is_empty() {
        jkey(out, &mut first, "shortNames");
        jstrs(out, &r.short_names);
    }
    if !r.categories.is_empty() {
        jkey(out, &mut first, "categories");
        jstrs(out, &r.categories);
    }
    if !r.subresources.is_empty() {
        jkey(out, &mut first, "subresources");
        out.push('[');
        for (i, s) in r.subresources.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            json_sub(out, s);
        }
        out.push(']');
    }
    out.push('}');
}

/// `freshness` of `group/version`: `Stale` for a remote group-version
/// whose last discovery fetch failed, `Current` otherwise.
fn freshness(snap: &CatalogSnapshot, group: &str, version: &str) -> &'static str {
    if snap.is_stale(group, version) {
        "Stale"
    } else {
        "Current"
    }
}

fn json_group(out: &mut String, snap: &CatalogSnapshot, g: &GroupInfo) {
    out.push_str("{\"metadata\":{");
    if !g.name.is_empty() {
        out.push_str("\"name\":");
        jstr(out, &g.name);
    }
    out.push_str("},\"versions\":[");
    for (i, v) in g.versions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"version\":");
        jstr(out, &v.version);
        if !v.resources.is_empty() {
            out.push_str(",\"resources\":[");
            for (j, r) in v.resources.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                json_resource(out, r);
            }
            out.push(']');
        }
        out.push_str(",\"freshness\":\"");
        out.push_str(freshness(snap, &g.name, &v.version));
        out.push_str("\"}");
    }
    out.push_str("]}");
}

fn render_json(snap: &CatalogSnapshot, groups: &[&GroupInfo]) -> Vec<u8> {
    let mut out = String::with_capacity(16 * 1024);
    out.push_str(
        "{\"kind\":\"APIGroupDiscoveryList\",\"apiVersion\":\"apidiscovery.k8s.io/v2\",\"metadata\":{},\"items\":[",
    );
    for (i, g) in groups.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_group(&mut out, snap, g);
    }
    out.push_str("]}");
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// Protobuf (`k8s.io/api/apidiscovery/v2/generated.proto`, gogo: optional
// non-pointer strings are always written).
// ---------------------------------------------------------------------------

fn pstr(out: &mut Vec<u8>, tag: u32, s: &str) {
    put_bytes(out, tag, s.as_bytes());
}

fn pgvk(out: &mut Vec<u8>, tag: u32, group: &str, version: &str, kind: &str) {
    put_key(out, tag, WT_LEN);
    let at = begin_nested(out);
    pstr(out, 1, group);
    pstr(out, 2, version);
    pstr(out, 3, kind);
    end_nested(out, at);
}

fn proto_sub(out: &mut Vec<u8>, s: &SubresourceInfo) {
    put_key(out, 8, WT_LEN);
    let at = begin_nested(out);
    pstr(out, 1, &s.name);
    pgvk(out, 2, &s.group, &s.version, &s.kind);
    for v in &s.verbs {
        pstr(out, 4, v);
    }
    end_nested(out, at);
}

fn proto_resource(out: &mut Vec<u8>, r: &ResourceInfo) {
    put_key(out, 2, WT_LEN);
    let at = begin_nested(out);
    pstr(out, 1, &r.resource);
    pgvk(out, 2, "", "", &r.kind);
    pstr(out, 3, scope(r.namespaced));
    pstr(out, 4, &r.singular);
    for v in &r.verbs {
        pstr(out, 5, v);
    }
    for v in &r.short_names {
        pstr(out, 6, v);
    }
    for v in &r.categories {
        pstr(out, 7, v);
    }
    for s in &r.subresources {
        proto_sub(out, s);
    }
    end_nested(out, at);
}

fn proto_group(out: &mut Vec<u8>, snap: &CatalogSnapshot, g: &GroupInfo) {
    put_key(out, 2, WT_LEN);
    let at = begin_nested(out);
    put_key(out, 1, WT_LEN);
    let meta = begin_nested(out);
    let om = ObjectMeta {
        name: g.name.clone(),
        ..ObjectMeta::default()
    };
    // Encoding a well-formed `ObjectMeta` cannot fail.
    drop(rk_wire::encode_protobuf_body(&om, out));
    end_nested(out, meta);
    for v in &g.versions {
        put_key(out, 2, WT_LEN);
        let va = begin_nested(out);
        pstr(out, 1, &v.version);
        for r in &v.resources {
            proto_resource(out, r);
        }
        pstr(out, 3, freshness(snap, &g.name, &v.version));
        end_nested(out, va);
    }
    end_nested(out, at);
}

fn render_proto(snap: &CatalogSnapshot, groups: &[&GroupInfo]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 * 1024);
    out.extend_from_slice(&MAGIC);
    // runtime.Unknown.typeMeta
    put_key(&mut out, 1, WT_LEN);
    let tm = begin_nested(&mut out);
    pstr(&mut out, 1, "apidiscovery.k8s.io/v2");
    pstr(&mut out, 2, "APIGroupDiscoveryList");
    end_nested(&mut out, tm);
    // runtime.Unknown.raw
    put_key(&mut out, 2, WT_LEN);
    let raw = begin_nested(&mut out);
    put_key(&mut out, 1, WT_LEN);
    let lm = begin_nested(&mut out);
    drop(rk_wire::encode_protobuf_body(
        &ListMeta::default(),
        &mut out,
    ));
    end_nested(&mut out, lm);
    for g in groups {
        proto_group(&mut out, snap, g);
    }
    end_nested(&mut out, raw);
    // contentEncoding, contentType
    out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::ApiCatalog;

    #[test]
    fn negotiation() {
        assert_eq!(
            negotiate_root(AGGREGATED_JSON).unwrap(),
            RootChoice::AggregatedJson
        );
        assert_eq!(
            negotiate_root(&format!(
                "{AGGREGATED_PROTOBUF},{AGGREGATED_JSON},application/json"
            ))
            .unwrap(),
            RootChoice::AggregatedProtobuf
        );
        assert_eq!(
            negotiate_root(&format!("{AGGREGATED_JSON};q=0.5,application/json")).unwrap(),
            RootChoice::Legacy(Negotiated::default())
        );
        assert!(matches!(
            negotiate_root("application/json").unwrap(),
            RootChoice::Legacy(_)
        ));
        assert!(matches!(negotiate_root("").unwrap(), RootChoice::Legacy(_)));
        // The removed v2beta1 never matches; alone it is a 406.
        let beta = "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList";
        assert_eq!(negotiate_root(beta).unwrap_err().code(), 406);
        assert_eq!(negotiate_root("text/html").unwrap_err().code(), 406);
        assert_eq!(
            negotiate_root(&format!("{beta},{AGGREGATED_JSON}")).unwrap(),
            RootChoice::AggregatedJson
        );
        // An unusable legacy clause does not hide the aggregated fallback.
        assert_eq!(
            negotiate_root(&format!(
                "application/json;stream=invalid, {AGGREGATED_JSON};q=0.8"
            ))
            .unwrap(),
            RootChoice::AggregatedJson
        );
        // The higher q wins regardless of order.
        assert_eq!(
            negotiate_root(&format!(
                "application/json;q=0.5, {AGGREGATED_PROTOBUF};q=0.9"
            ))
            .unwrap(),
            RootChoice::AggregatedProtobuf
        );
        assert!(matches!(
            negotiate_root(&format!("{AGGREGATED_JSON};q=0, application/json")).unwrap(),
            RootChoice::Legacy(_)
        ));
    }

    fn legacy_format(accept: &str) -> WireFormat {
        match negotiate_root(accept).unwrap() {
            RootChoice::Legacy(n) => n.format,
            other => panic!("{accept}: {other:?}"),
        }
    }

    /// An explicit `q=0` exclusion is never revived by a wildcard.
    #[test]
    fn explicit_exclusions_are_honoured() {
        assert_eq!(
            legacy_format("application/json;q=0, */*"),
            WireFormat::Protobuf
        );
        assert_eq!(
            legacy_format("*/*, application/json;q=0"),
            WireFormat::Protobuf
        );
        assert_eq!(
            legacy_format("application/vnd.kubernetes.protobuf;q=0, application/*"),
            WireFormat::Json
        );
        assert_eq!(
            negotiate_root("application/*;q=0, */*").unwrap_err().code(),
            406
        );
        // A q=0 aggregated clause does not exclude legacy, and vice versa.
        assert_eq!(
            negotiate_root(&format!("application/json;q=0, {AGGREGATED_JSON};q=0.1")).unwrap(),
            RootChoice::AggregatedJson
        );
        assert_eq!(legacy_format(""), WireFormat::Json);
        assert_eq!(legacy_format(" , "), WireFormat::Json);
        assert_eq!(negotiate_root("text/html,").unwrap_err().code(), 406);
        // pretty / stream=watch are kept on the legacy choice.
        match negotiate_root("application/json;pretty=1").unwrap() {
            RootChoice::Legacy(n) => assert!(n.pretty()),
            other => panic!("{other:?}"),
        }
    }

    /// An aggregated clause with an unusable `stream` is skipped (upstream
    /// `acceptMediaTypeOptions`), falling back to the next clause.
    #[test]
    fn unusable_aggregated_clauses_fall_back() {
        assert_eq!(
            negotiate_root(&format!(
                "{AGGREGATED_JSON};stream=invalid, application/json;q=0.8"
            ))
            .unwrap(),
            RootChoice::Legacy(Negotiated::default())
        );
        assert_eq!(
            negotiate_root(&format!(
                "{AGGREGATED_PROTOBUF};stream=x, {AGGREGATED_JSON};q=0.5"
            ))
            .unwrap(),
            RootChoice::AggregatedJson
        );
        assert_eq!(
            negotiate_root(&format!("{AGGREGATED_JSON};stream=invalid"))
                .unwrap_err()
                .code(),
            406
        );
        assert_eq!(
            negotiate_root(&format!("{AGGREGATED_JSON};pretty=1")).unwrap(),
            RootChoice::AggregatedJson
        );
        // A non-empty `sv` is never allowed (`AllowsServerVersion`), on
        // either kind of clause; an empty one is.
        assert_eq!(
            negotiate_root(&format!("{AGGREGATED_JSON};sv=v9, application/json;q=0.8")).unwrap(),
            RootChoice::Legacy(Negotiated::default())
        );
        assert_eq!(
            negotiate_root(&format!("{AGGREGATED_JSON};sv=v9"))
                .unwrap_err()
                .code(),
            406
        );
        assert_eq!(
            negotiate_root(&format!("{AGGREGATED_JSON};sv=")).unwrap(),
            RootChoice::AggregatedJson
        );
        assert_eq!(
            legacy_format("application/json;sv=v1, application/vnd.kubernetes.protobuf;q=0.5"),
            WireFormat::Protobuf
        );
        assert_eq!(
            negotiate_root(&format!("{AGGREGATED_JSON};profile=nopeer;foo=bar")).unwrap(),
            RootChoice::AggregatedJson
        );
        // R4 P2-3: quoted semicolons inside an unknown parameter never spoof `q=0`.
        assert_eq!(
            legacy_format(r#"application/json;note="a;q=0;b""#),
            WireFormat::Json
        );
        // R4 P2-4: RFC 9110 quoted-pairs decode before comparing `g`/`v`/`as`.
        assert_eq!(
            negotiate_root(
                r#"application/json;g=apidiscovery.k8s.io;v="v\2";as=APIGroupDiscoveryList"#
            )
            .unwrap(),
            RootChoice::AggregatedJson
        );
    }

    #[test]
    fn documents() {
        let snap = ApiCatalog::builtin().snapshot();
        let apis_json = rendered_format(&snap, Root::Apis, false);
        let apis_proto = rendered_format(&snap, Root::Apis, true);
        let v: serde_json::Value = serde_json::from_slice(&apis_json.body()).unwrap();
        assert_eq!(v["kind"], "APIGroupDiscoveryList");
        assert_eq!(v["items"][0]["metadata"]["name"], "apps");
        let deploy = v["items"][0]["versions"][0]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["resource"] == "deployments")
            .unwrap()
            .clone();
        assert_eq!(deploy["scope"], "Namespaced");
        assert_eq!(deploy["categories"][0], "all");
        assert_eq!(
            deploy["subresources"][0]["responseKind"]["group"],
            "autoscaling"
        );
        // JSON and protobuf never share a strong validator.
        assert_ne!(apis_json.etag(), apis_proto.etag());
        let api_json = rendered_format(&snap, Root::Api, false);
        let api_proto = rendered_format(&snap, Root::Api, true);
        let v: serde_json::Value = serde_json::from_slice(&api_json.body()).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        assert_eq!(v["items"][0]["metadata"], serde_json::json!({}));
        let proto_body = api_proto.body();
        assert!(proto_body.starts_with(&MAGIC));
        let u = rk_wire::parse_unknown(&proto_body).unwrap();
        assert_eq!(
            (u.api_version, u.kind),
            ("apidiscovery.k8s.io/v2", "APIGroupDiscoveryList")
        );
    }
}
