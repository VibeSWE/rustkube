//! KEP-3352 aggregated discovery (`apidiscovery.k8s.io/v2`) for `/api` and
//! `/apis`, negotiated against legacy discovery on the same URLs.
//!
//! * [`negotiate_root`] follows upstream `NegotiateMediaTypeOptions` with the
//!   aggregated `DiscoveryEndpointRestrictions`, evaluating **every** clause
//!   of `Accept` across both formats: a clause asking for
//!   `…;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList` (JSON or
//!   protobuf) is an aggregated candidate, any other clause a legacy one
//!   (kept only if legacy negotiation accepts it on its own, so an unusable
//!   clause such as `application/json;stream=invalid` is skipped rather
//!   than hiding a valid aggregated fallback). The highest `q` wins, then
//!   the more specific range, then the clause listed first. Any other `g` /
//!   `v` / `as` (the removed `v2beta1`, a typo) never matches; if nothing
//!   does, legacy negotiation answers `406 Not Acceptable`.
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
use rk_wire::{EndpointKind, Negotiated, NegotiationContext};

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

/// The choice one `Accept` clause (alone) would make, if any.
fn clause_choice(raw: &str, c: &httpcache::AcceptClause<'_>) -> Option<RootChoice> {
    let (g, v, as_) = (c.param("g"), c.param("v"), c.param("as"));
    if g.is_empty() && v.is_empty() && as_.is_empty() {
        return negotiate_legacy(raw).ok().map(RootChoice::Legacy);
    }
    if g != "apidiscovery.k8s.io" || v != "v2" || as_ != "APIGroupDiscoveryList" {
        return None;
    }
    if c.matches("application", "json") {
        Some(RootChoice::AggregatedJson)
    } else if c.matches("application", "vnd.kubernetes.protobuf") {
        Some(RootChoice::AggregatedProtobuf)
    } else {
        None
    }
}

/// Negotiates `/api` / `/apis` (see the module docs).
pub fn negotiate_root(accept: &str) -> ApiResult<RootChoice> {
    // ((q, specificity, clause index), choice)
    let mut best: Option<((f32, u8, usize), RootChoice)> = None;
    for (i, raw) in accept.split(',').enumerate() {
        let Some(c) = httpcache::accept_clauses(raw).into_iter().next() else {
            continue;
        };
        if c.q <= 0.0 || raw.trim().is_empty() {
            continue;
        }
        let Some(choice) = clause_choice(raw.trim(), &c) else {
            continue;
        };
        let key = (c.q, c.specificity(), i);
        let wins = best.is_none_or(|((bq, bs, bi), _)| {
            c.q.total_cmp(&bq)
                .then(key.1.cmp(&bs))
                .then(bi.cmp(&i))
                .is_gt()
        });
        if wins {
            best = Some((key, choice));
        }
    }
    match best {
        Some((_, choice)) => Ok(choice),
        None => negotiate_legacy(accept).map(RootChoice::Legacy),
    }
}

/// Serves aggregated discovery for `root` (JSON or protobuf).
#[must_use]
pub fn serve(
    snap: &CatalogSnapshot,
    root: Root,
    protobuf: bool,
    req: &RestRequest<'_>,
) -> RestResponse {
    let docs = rendered(snap, root);
    let (a, ct) = if protobuf {
        (&docs.1, AGGREGATED_PROTOBUF)
    } else {
        (&docs.0, AGGREGATED_JSON)
    };
    httpcache::serve(
        a,
        req,
        ServeOpts {
            content_type: ct,
            vary: "Accept, Accept-Encoding",
            cache_control: Some("public"),
            gzip: true,
        },
    )
}

/// The cached `(JSON, protobuf)` documents of `root` in `snap`.
pub(crate) fn rendered(snap: &CatalogSnapshot, root: Root) -> Arc<(Artifact, Artifact)> {
    let Some(cell) = snap.caches.aggregated.get(root.index()) else {
        return Arc::new(render(snap, root));
    };
    Arc::clone(cell.get_or_init(|| Arc::new(render(snap, root))))
}

fn render(snap: &CatalogSnapshot, root: Root) -> (Artifact, Artifact) {
    let groups: Vec<&GroupInfo> = snap.groups().iter().filter(|g| root.includes(g)).collect();
    // Distinct representations, distinct strong ETags (RFC 9110 §8.8.3).
    (
        Artifact::new(render_json(&groups)),
        Artifact::new(render_proto(&groups)),
    )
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

fn json_group(out: &mut String, g: &GroupInfo) {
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
        out.push_str(",\"freshness\":\"Current\"}");
    }
    out.push_str("]}");
}

fn render_json(groups: &[&GroupInfo]) -> Vec<u8> {
    let mut out = String::with_capacity(16 * 1024);
    out.push_str(
        "{\"kind\":\"APIGroupDiscoveryList\",\"apiVersion\":\"apidiscovery.k8s.io/v2\",\"metadata\":{},\"items\":[",
    );
    for (i, g) in groups.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_group(&mut out, g);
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

fn proto_group(out: &mut Vec<u8>, g: &GroupInfo) {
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
        pstr(out, 3, "Current");
        end_nested(out, va);
    }
    end_nested(out, at);
}

fn render_proto(groups: &[&GroupInfo]) -> Vec<u8> {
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
        proto_group(&mut out, g);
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

    #[test]
    fn documents() {
        let snap = ApiCatalog::builtin().snapshot();
        let apis = rendered(&snap, Root::Apis);
        let v: serde_json::Value = serde_json::from_slice(apis.0.body()).unwrap();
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
        assert_ne!(apis.0.etag(), apis.1.etag());
        let api = rendered(&snap, Root::Api);
        let v: serde_json::Value = serde_json::from_slice(api.0.body()).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        assert_eq!(v["items"][0]["metadata"], serde_json::json!({}));
        assert!(api.1.body().starts_with(&MAGIC));
        let u = rk_wire::parse_unknown(api.1.body()).unwrap();
        assert_eq!(
            (u.api_version, u.kind),
            ("apidiscovery.k8s.io/v2", "APIGroupDiscoveryList")
        );
    }
}
