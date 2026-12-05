//! OpenAPI v2 (`/openapi/v2`) and v3 (`/openapi/v3`, `/openapi/v3/<gv>`)
//! serving, matching `k8s.io/kube-openapi/pkg/handler{,3}`.
//!
//! * Documents come from the [`CatalogSnapshot`]: an external
//!   [`OpenApiBundle`] (`openapi.gz`, pruned to what is served) or, without
//!   one, the built-in generator ([`paths`] + [`schema`], driven by the
//!   compiled `apigen` tables). Over a bundle, built-in documents are merged
//!   in for every served group-version the bundle lacks, for every served
//!   resource it has no path for, and — replacing the bundle's paths and
//!   kind definitions — for every group-version installed or replaced after
//!   the bundle was loaded ([`CatalogSnapshot::openapi_overridden`]). They
//!   are rendered once per snapshot, so any catalog change rotates every
//!   ETag and every v3 `?hash=`.
//! * Negotiation is RFC 9110 §12.5.1 ([`httpcache::negotiate`]): each
//!   offered type takes the quality of its most specific matching range,
//!   so `application/json;q=0, */*` excludes JSON.
//! * `/openapi/v2` offers JSON (`application/json`,
//!   `application/com.github.proto-openapi.spec.v2@v1.0+json`) or the
//!   `gnostic` protobuf (`application/com.github.proto-openapi.spec.v2@v1.0+protobuf`
//!   and `…spec.v2.v1.0+protobuf`, answered as
//!   `application/com.github.proto-openapi.spec.v2.v1.0+protobuf`); `406`
//!   otherwise.
//! * `/openapi/v3` is the discovery index (`{"paths": {"apis/apps/v1":
//!   {"serverRelativeURL": "/openapi/v3/apis/apps/v1?hash=<HASH>"}}}`, JSON
//!   only, `406` otherwise). Each `/openapi/v3/<gv>` offers JSON or the
//!   `gnostic` `openapi.v3.Document` protobuf ([`gnostic_v3`]; accepted as
//!   client-go's `application/com.github.proto-openapi.spec.v3@v1.0+protobuf`,
//!   `…spec.v3.v1.0+protobuf` or `…spec.v3.v3_0.Document`, answered as
//!   [`MIME_V3_PROTOBUF`]), `404` for unknown group-versions. `<HASH>` is
//!   the SHA-512 of the JSON document; with `?hash=`: a matching hash adds
//!   `Cache-Control: public, immutable` and a one-year `Expires`, a stale one
//!   redirects (`301`) to the current hash.
//! * Every representation carries its own strong ETag (`%X` SHA-512 of its
//!   body; gzip-coded bodies add a suffix), answers `If-None-Match` with
//!   `304`, is gzip-encoded for `Accept-Encoding: gzip` above
//!   [`GZIP_MIN_BYTES`](crate::httpcache::GZIP_MIN_BYTES) and varies on
//!   `Accept, Accept-Encoding`.

pub mod bundle;
pub mod gnostic;
pub mod gnostic_v3;
pub(crate) mod meta;
pub(crate) mod paths;
pub(crate) mod schema;
pub(crate) mod tables;

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use serde_json::{Map, Value, json};

pub use bundle::{BundleError, OpenApiBundle};

use crate::catalog::CatalogSnapshot;
use crate::error::{ApiError, ApiResult};
use crate::httpcache::{self, Artifact, Offer, ServeOpts};
use crate::rest::{RestRequest, RestResponse};

/// JSON OpenAPI v2 / v3.
pub const MIME_JSON: &str = "application/json";
/// Protobuf OpenAPI v2 as answered by upstream.
pub const MIME_V2_PROTOBUF: &str = "application/com.github.proto-openapi.spec.v2.v1.0+protobuf";
/// Protobuf OpenAPI v2 as requested by `kubectl` / client-go.
pub const MIME_V2_PROTOBUF_ACCEPT: &str =
    "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";
/// Protobuf OpenAPI v3 (`openapi.v3.Document`) as answered by upstream
/// `kube-openapi` `handler3`.
pub const MIME_V3_PROTOBUF: &str = "application/com.github.proto-openapi.spec.v3.v1.0+protobuf";
/// Protobuf OpenAPI v3 as requested by client-go (`openapi.ContentTypeOpenAPIV3PB`).
pub const MIME_V3_PROTOBUF_ACCEPT: &str =
    "application/com.github.proto-openapi.spec.v3@v1.0+protobuf";

const VARY: &str = "Accept, Accept-Encoding";

/// An `application/<subtype>` offer; `alias` offers are request-only
/// synonyms answered with the canonical type.
const fn offer(subtype: &str, alias: bool) -> Offer<'_> {
    Offer {
        ty: "application",
        subtype,
        params: &[],
        alias,
    }
}

/// `/openapi/v2` offers; index `< 2` is JSON.
const V2_OFFERS: [Offer<'static>; 4] = [
    offer("json", false),
    offer("com.github.proto-openapi.spec.v2@v1.0+json", true),
    offer("com.github.proto-openapi.spec.v2.v1.0+protobuf", false),
    offer("com.github.proto-openapi.spec.v2@v1.0+protobuf", true),
];

/// `/openapi/v3/<gv>` offers; index `0` is JSON.
const V3_OFFERS: [Offer<'static>; 4] = [
    offer("json", false),
    offer("com.github.proto-openapi.spec.v3.v1.0+protobuf", false),
    offer("com.github.proto-openapi.spec.v3@v1.0+protobuf", true),
    offer("com.github.proto-openapi.spec.v3.v3_0.Document", true),
];

/// One `/openapi/v3/<gv>` document: JSON, and its gnostic protobuf
/// (encoded on first request).
#[derive(Debug)]
struct V3Doc {
    json: Artifact,
    proto: OnceLock<Result<Arc<Artifact>, ApiError>>,
}

impl V3Doc {
    fn proto(&self) -> ApiResult<Arc<Artifact>> {
        self.proto
            .get_or_init(|| {
                let v: Value = serde_json::from_slice(self.json.body())
                    .map_err(|e| ApiError::internal(format!("openapi: {e}")))?;
                gnostic_v3::encode_document(&v)
                    .map(|b| Arc::new(Artifact::new(b)))
                    .map_err(|e| ApiError::internal(e.to_string()))
            })
            .clone()
    }
}

/// Rendered OpenAPI documents of one snapshot.
#[derive(Debug)]
pub struct OpenApiDocs {
    v2_json: Artifact,
    v2_proto: Artifact,
    v3: BTreeMap<String, V3Doc>,
    v3_index: Artifact,
}

impl OpenApiDocs {
    /// The `/openapi/v2` JSON document.
    #[must_use]
    pub fn v2_json(&self) -> &[u8] {
        self.v2_json.body()
    }

    /// The `/openapi/v2` gnostic protobuf document.
    #[must_use]
    pub fn v2_protobuf(&self) -> &[u8] {
        self.v2_proto.body()
    }

    /// The `/openapi/v3/<key>` JSON document.
    #[must_use]
    pub fn v3(&self, key: &str) -> Option<&[u8]> {
        self.v3.get(key).map(|d| d.json.body())
    }

    /// The `?hash=` of `/openapi/v3/<key>` (the JSON document's ETag).
    #[must_use]
    pub fn v3_hash(&self, key: &str) -> Option<&str> {
        self.v3.get(key).map(|d| d.json.etag())
    }

    /// The `/openapi/v3/<key>` gnostic protobuf document.
    pub fn v3_protobuf(&self, key: &str) -> Option<ApiResult<Vec<u8>>> {
        self.v3
            .get(key)
            .map(|d| d.proto().map(|a| a.body().to_vec()))
    }
}

fn to_json(v: &Value) -> ApiResult<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| ApiError::internal(format!("openapi: {e}")))
}

fn build_v2(snap: &CatalogSnapshot) -> Value {
    let Some(b) = snap.openapi_bundle().and_then(OpenApiBundle::v2) else {
        return paths::build_v2(snap, &paths::Scope::all(snap));
    };
    let mut doc = bundle::prune_v2(snap, b);
    let mut missing = paths::Scope::default();
    let mut owned = Vec::new();
    for g in snap.groups() {
        for v in &g.versions {
            let gv = (g.name.clone(), v.version.clone());
            if snap.openapi_overridden(&g.name, &v.version) {
                owned.push(paths::definition_prefix(&g.name, &v.version));
            } else if bundle::has_gv_paths(&doc, &g.name, &v.version) {
                // Live CRDs here are always regenerated (bundled built-ins
                // of the group-version stay verbatim).
                owned.extend(bundle::drop_live_crd_paths(
                    snap, &mut doc, &g.name, &v.version,
                ));
                let only = bundle::missing_resources(snap, &doc, &g.name, &v.version);
                if only.is_empty() {
                    continue;
                }
                missing.only.insert(gv.clone(), only);
            }
            if !g.name.is_empty() {
                missing.groups.insert(g.name.clone());
            }
            missing.gvs.push(gv);
        }
    }
    if !missing.gvs.is_empty() {
        bundle::merge_v2(&mut doc, &paths::build_v2(snap, &missing), &owned);
    }
    doc
}

/// `(group, version)` of a v3 group-version key (`api/v1`,
/// `apis/apps/v1`).
fn v3_gv(key: &str) -> Option<(&str, &str)> {
    let mut parts = key.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("api"), Some(v), None, None) => Some(("", v)),
        (Some("apis"), Some(g), Some(v), None) => Some((g, v)),
        _ => None,
    }
}

fn build_v3(snap: &CatalogSnapshot, key: &str) -> Option<Value> {
    let scope = paths::Scope::v3(snap, key)?;
    let gv = v3_gv(key);
    let bundled = snap
        .openapi_bundle()
        .and_then(|b| b.v3(key))
        .filter(|_| gv.is_none_or(|(g, v)| !snap.openapi_overridden(g, v)));
    let Some(doc) = bundled else {
        return Some(paths::build_v3(snap, &scope));
    };
    let mut doc = bundle::prune_v3(snap, doc);
    if let Some((g, v)) = gv {
        // Live CRDs are always regenerated over a stale bundle capture.
        let owned = bundle::drop_live_crd_paths(snap, &mut doc, g, v);
        let only = bundle::missing_resources(snap, &doc, g, v);
        if !only.is_empty() {
            let mut extra = paths::Scope::default();
            extra.gvs.push((g.to_owned(), v.to_owned()));
            extra.only.insert((g.to_owned(), v.to_owned()), only);
            bundle::merge_v3(&mut doc, &paths::build_v3(snap, &extra), &owned);
        }
    }
    Some(doc)
}

/// Renders every document of `snap` (fails closed on an unencodable
/// bundle).
pub fn render(snap: &CatalogSnapshot) -> ApiResult<OpenApiDocs> {
    let v2 = build_v2(snap);
    let proto = gnostic::encode_document(&v2).map_err(|e| ApiError::internal(e.to_string()))?;
    let v2_json = Artifact::new(to_json(&v2)?);
    drop(v2);
    let mut v3 = BTreeMap::new();
    let mut index = Map::new();
    for key in paths::v3_keys(snap) {
        let Some(doc) = build_v3(snap, &key) else {
            continue;
        };
        let a = Artifact::new(to_json(&doc)?);
        index.insert(
            key.clone(),
            json!({ "serverRelativeURL": format!("/openapi/v3/{key}?hash={}", a.etag()) }),
        );
        v3.insert(
            key,
            V3Doc {
                json: a,
                proto: OnceLock::new(),
            },
        );
    }
    let v3_index = Artifact::new(to_json(&json!({ "paths": index }))?);
    Ok(OpenApiDocs {
        v2_json,
        v2_proto: Artifact::new(proto),
        v3,
        v3_index,
    })
}

/// The cached documents of `snap`.
pub fn docs(snap: &CatalogSnapshot) -> ApiResult<Arc<OpenApiDocs>> {
    snap.caches
        .openapi
        .get_or_init(|| render(snap).map(Arc::new))
        .clone()
}

fn not_acceptable(types: &str) -> ApiError {
    ApiError::from_status(rk_api_meta::Status::failure(
        406,
        "NotAcceptable",
        format!("only the following media types are accepted: {types}"),
    ))
}

const fn serve_opts(content_type: &'static str, cache_control: Option<&'static str>) -> ServeOpts {
    ServeOpts {
        content_type,
        vary: VARY,
        cache_control,
        gzip: true,
    }
}

/// `GET /openapi/v2`.
pub fn serve_v2(snap: &CatalogSnapshot, req: &RestRequest<'_>) -> ApiResult<RestResponse> {
    let Some(i) = httpcache::negotiate(req.accept, &V2_OFFERS) else {
        return Err(not_acceptable(&format!("{MIME_JSON}, {MIME_V2_PROTOBUF}")));
    };
    let d = docs(snap)?;
    let (a, ct) = if i < 2 {
        (&d.v2_json, MIME_JSON)
    } else {
        (&d.v2_proto, MIME_V2_PROTOBUF)
    };
    Ok(httpcache::serve(a, req, serve_opts(ct, None)))
}

fn query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, q) = target.split_once('?')?;
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then_some(v)
    })
}

/// `GET /openapi/v3[/<gv>]`; `path` is the request path.
pub fn serve_v3(
    snap: &CatalogSnapshot,
    path: &str,
    req: &RestRequest<'_>,
) -> ApiResult<RestResponse> {
    let key = path
        .strip_prefix("/openapi/v3")
        .unwrap_or("")
        .trim_matches('/');
    if key.is_empty() {
        // The index is JSON only.
        if httpcache::negotiate(req.accept, &V3_OFFERS[..1]).is_none() {
            return Err(not_acceptable(MIME_JSON));
        }
        let d = docs(snap)?;
        return Ok(httpcache::serve(
            &d.v3_index,
            req,
            serve_opts(MIME_JSON, None),
        ));
    }
    let Some(choice) = httpcache::negotiate(req.accept, &V3_OFFERS) else {
        return Err(not_acceptable(&format!("{MIME_JSON}, {MIME_V3_PROTOBUF}")));
    };
    let d = docs(snap)?;
    let doc = d.v3.get(key).ok_or_else(ApiError::route_not_found)?;
    // `?hash=` is the JSON content hash, whatever representation is sent.
    let current = doc.json.etag();
    let hash = query_param(req.target, "hash").filter(|h| !h.is_empty());
    if let Some(h) = hash {
        if h != current {
            return Ok(RestResponse {
                code: 301,
                content_type: "",
                headers: vec![
                    ("Location", format!("/openapi/v3/{key}?hash={current}")),
                    ("Vary", VARY.to_owned()),
                ],
                ..RestResponse::default()
            });
        }
    }
    let cc = hash.map(|_| "public, immutable");
    let mut r = if choice == 0 {
        httpcache::serve(&doc.json, req, serve_opts(MIME_JSON, cc))
    } else {
        let pb = doc.proto()?;
        httpcache::serve(&pb, req, serve_opts(MIME_V3_PROTOBUF, cc))
    };
    if hash.is_some() {
        let expires = SystemTime::now() + Duration::from_secs(365 * 24 * 3600);
        r.headers.push(("Expires", http_date(expires)));
    }
    Ok(r)
}

/// RFC 9110 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
#[must_use]
pub fn http_date(t: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant), proleptic Gregorian.
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let wd = usize::try_from(days % 7).unwrap_or(0);
    let mi = usize::try_from(month - 1).unwrap_or(0);
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        DAYS.get(wd).copied().unwrap_or("Thu"),
        MONTHS.get(mi).copied().unwrap_or("Jan"),
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::ApiCatalog;

    #[test]
    fn imf_fixdate() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(http_date(t), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            http_date(SystemTime::UNIX_EPOCH),
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(http_date(t), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn rendered_docs() {
        let snap = ApiCatalog::builtin().snapshot();
        let d = docs(&snap).unwrap();
        let v2: Value = serde_json::from_slice(d.v2_json()).unwrap();
        assert_eq!(v2["swagger"], "2.0");
        assert!(!d.v2_protobuf().is_empty());
        let idx: Value = serde_json::from_slice(d.v3_index.body()).unwrap();
        let pb = d.v3_protobuf("apis/apps/v1").unwrap().unwrap();
        assert_eq!(
            pb,
            gnostic_v3::encode_document(
                &serde_json::from_slice::<Value>(d.v3("apis/apps/v1").unwrap()).unwrap()
            )
            .unwrap()
        );
        let url = idx["paths"]["apis/apps/v1"]["serverRelativeURL"]
            .as_str()
            .unwrap();
        assert_eq!(
            url,
            format!(
                "/openapi/v3/apis/apps/v1?hash={}",
                d.v3_hash("apis/apps/v1").unwrap()
            )
        );
        assert!(d.v3("apis/batch/v1").is_none());
        // Cached per snapshot.
        assert!(Arc::ptr_eq(&d, &docs(&snap).unwrap()));
    }
}
