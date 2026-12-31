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
//! * **Aggregated APIs** ([`crate::aggregation`]): every remote group-version
//!   of the snapshot ([`CatalogSnapshot::remote`]) replaces the local paths
//!   under `/apis/<group>/<version>` in `/openapi/v2` (its validated
//!   `paths`, plus its `definitions`: one equal to an existing definition is
//!   shared, one that collides with a different schema is renamed
//!   `<name>_vN` with the extension's `$ref`s rewritten — built-in, CRD and
//!   other extensions' schemas are never overwritten) and serves
//!   its validated v3 document as `/openapi/v3/apis/<group>/<version>`. A
//!   remote group-version without a (valid) document only withdraws the
//!   local one. Should the merged documents still fail to encode, the local
//!   documents are served unchanged: an extension can never break built-in
//!   OpenAPI.

pub mod decltype;
pub use rk_apiserver_openapi::{bundle, gnostic, gnostic_v3};
pub(crate) use rk_apiserver_openapi::{meta, paths, tables};

#[cfg(test)]
mod bundle_tests;
#[cfg(test)]
mod paths_tests;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasherDefault, DefaultHasher, Hash, Hasher, RandomState};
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

/// One `/openapi/v3/<gv>` document: JSON (stored gzipped at rest when large),
/// and its gnostic protobuf (encoded on first request, also stored gzipped
/// when large).
#[derive(Debug)]
struct V3Doc {
    json: Artifact,
    proto: OnceLock<Result<Arc<Artifact>, ApiError>>,
}

impl V3Doc {
    fn proto(&self) -> ApiResult<Arc<Artifact>> {
        self.proto
            .get_or_init(|| {
                let raw = self.json.body();
                let v: Value = serde_json::from_slice(&raw)
                    .map_err(|e| ApiError::internal(format!("openapi: {e}")))?;
                gnostic_v3::encode_document(&v)
                    .map(|b| Arc::new(Artifact::new_compressed(&b)))
                    .map_err(|e| ApiError::internal(e.to_string()))
            })
            .clone()
    }
}

/// Lazily rendered `/openapi/v2` documents of one snapshot: JSON (stored
/// gzipped at rest when large), and gnostic protobuf encoded on first request.
#[derive(Debug)]
pub(crate) struct OpenApiV2 {
    json: Artifact,
    proto: OnceLock<Result<Artifact, ApiError>>,
}

impl OpenApiV2 {
    fn proto(&self) -> ApiResult<&Artifact> {
        let res = self.proto.get_or_init(|| {
            let built = (|| {
                let raw = self.json.body();
                let v: Value = serde_json::from_slice(&raw)
                    .map_err(|e| ApiError::internal(format!("openapi: {e}")))?;
                let proto_bytes =
                    gnostic::encode_document(&v).map_err(|e| ApiError::internal(e.to_string()))?;
                drop(v);
                Ok(Artifact::new_compressed(&proto_bytes))
            })();
            if let Some(hook) = POST_RENDER_HOOK.get() {
                hook();
            }
            built
        });
        res.as_ref().map_err(Clone::clone)
    }
}

/// Lazily rendered `/openapi/v3` documents and index of one snapshot.
#[derive(Debug)]
pub(crate) struct OpenApiV3 {
    v3: BTreeMap<String, V3Doc>,
    v3_index: Artifact,
}

/// Rendered OpenAPI documents of one snapshot.
#[derive(Debug)]
pub struct OpenApiDocs {
    v2: Arc<OpenApiV2>,
    v3: Arc<OpenApiV3>,
}

impl OpenApiDocs {
    /// The `/openapi/v2` JSON document.
    #[must_use]
    pub fn v2_json(&self) -> Cow<'_, [u8]> {
        self.v2.json.body()
    }

    /// The `/openapi/v2` gnostic protobuf document.
    #[must_use]
    pub fn v2_protobuf(&self) -> Cow<'_, [u8]> {
        self.v2
            .proto()
            .map_or_else(|_| Cow::Borrowed(&[][..]), Artifact::body)
    }

    /// The `/openapi/v3/<key>` JSON document.
    #[must_use]
    pub fn v3(&self, key: &str) -> Option<Cow<'_, [u8]>> {
        self.v3.v3.get(key).map(|d| d.json.body())
    }

    /// The `?hash=` of `/openapi/v3/<key>` (the JSON document's ETag).
    #[must_use]
    pub fn v3_hash(&self, key: &str) -> Option<&str> {
        self.v3.v3.get(key).map(|d| d.json.etag())
    }

    /// The `/openapi/v3/<key>` gnostic protobuf document.
    pub fn v3_protobuf(&self, key: &str) -> Option<ApiResult<Vec<u8>>> {
        self.v3
            .v3
            .get(key)
            .map(|d| d.proto().map(|a| a.body().into_owned()))
    }
}

fn to_json(v: &Value) -> ApiResult<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| ApiError::internal(format!("openapi: {e}")))
}

fn build_v2(snap: &CatalogSnapshot, meta: &meta::MetaMap) -> Value {
    let Some(b) = snap.openapi_bundle().and_then(OpenApiBundle::v2) else {
        return paths::build_v2(snap, &paths::Scope::all(snap), meta);
    };
    let mut doc = bundle::prune_v2(snap, &b);
    drop(b);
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
    if snap.oidc_discovery() {
        let paths_obj = doc.get("paths").and_then(Value::as_object);
        if paths_obj.is_none_or(|p| !p.contains_key("/.well-known/openid-configuration/")) {
            missing.oidc_discovery = true;
        }
        if paths_obj.is_none_or(|p| !p.contains_key("/openid/v1/jwks/")) {
            missing.oidc_jwks = true;
        }
    }
    if !missing.gvs.is_empty() || missing.oidc_discovery || missing.oidc_jwks {
        bundle::merge_v2(&mut doc, &paths::build_v2(snap, &missing, meta), &owned);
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

fn build_v3(snap: &CatalogSnapshot, key: &str, meta: &meta::MetaMap) -> Option<Value> {
    let scope = paths::Scope::v3(snap, key)?;
    let gv = v3_gv(key);
    let bundled = snap
        .openapi_bundle()
        .filter(|_| gv.is_none_or(|(g, v)| !snap.openapi_overridden(g, v)))
        .and_then(|b| b.v3(key));
    let Some(doc) = bundled else {
        return Some(paths::build_v3(snap, &scope, meta));
    };
    let mut doc = bundle::prune_v3(snap, &doc);
    if let Some((g, v)) = gv {
        // Live CRDs are always regenerated over a stale bundle capture.
        let owned = bundle::drop_live_crd_paths(snap, &mut doc, g, v);
        let only = bundle::missing_resources(snap, &doc, g, v);
        if !only.is_empty() {
            let mut extra = paths::Scope::default();
            extra.gvs.push((g.to_owned(), v.to_owned()));
            extra.only.insert((g.to_owned(), v.to_owned()), only);
            bundle::merge_v3(&mut doc, &paths::build_v3(snap, &extra, meta), &owned);
        }
    }
    Some(doc)
}

/// `/apis/<group>/<version>`, the OpenAPI path prefix of a group-version.
pub(crate) fn gv_path_prefix(group: &str, version: &str) -> String {
    format!("/apis/{group}/{version}")
}

/// Whether OpenAPI path `path` belongs to the group-version at `prefix`.
pub(crate) fn path_in_gv(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Merges the remote group-versions of `snap` into the local v2 document.
///
/// Definitions follow upstream `kube-openapi` `MergeSpecs`: a definition an
/// extension shares verbatim with the document (a built-in, a CRD or an
/// earlier extension) is reused; one that collides with a **different**
/// schema of the same name is renamed for that extension (`<name>_v2`,
/// `_v3`, …) and every `$ref` inside that extension's paths and
/// definitions is rewritten to the new name — built-in, CRD and sibling
/// extension schemas are never overwritten, and each extension's paths
/// keep referencing its own schema, transitively: a wrapper (`WidgetList`)
/// is compared after its `$ref`s were rewritten, so one referencing a
/// renamed schema is renamed too ([`definition_renames`]).
///
/// A [`DefIndex`] of the document's definitions is seeded once and updated
/// on every definition inserted, so picking a fresh `_vN` name is `O(1)`
/// however many (or however long) suffixes the document already holds. An
/// extension that would take the document past [`MAX_DEFINITIONS`]
/// definitions is not merged (its paths are dropped like a version without
/// a document).
fn merge_remote_v2(snap: &CatalogSnapshot, doc: &mut Value) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    let mut index = obj
        .get("definitions")
        .and_then(Value::as_object)
        .map(DefIndex::new)
        .unwrap_or_default();
    for r in snap.remote().values() {
        let prefix = gv_path_prefix(&r.group, &r.version);
        if let Some(paths) = obj.get_mut("paths").and_then(Value::as_object_mut) {
            paths.retain(|k, _| !path_in_gv(k, &prefix));
        }
        let Some(c) = &r.openapi_v2 else {
            continue;
        };
        let empty = Map::new();
        let src_defs = c
            .get("definitions")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let held = obj
            .get("definitions")
            .and_then(Value::as_object)
            .map_or(0, Map::len);
        let total = u64::try_from(held.saturating_add(src_defs.len())).unwrap_or(u64::MAX);
        if total >= MAX_DEFINITIONS {
            continue;
        }
        let renames = {
            let defs = obj
                .entry("definitions")
                .or_insert_with(|| Value::Object(Map::new()));
            defs.as_object()
                .map(|d| definition_renames(&index, d, src_defs))
                .unwrap_or_default()
        };
        if let Some(src) = c.get("paths").and_then(Value::as_object) {
            let paths = obj
                .entry("paths")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(paths) = paths.as_object_mut() {
                for (k, v) in src.iter().filter(|(k, _)| path_in_gv(k, &prefix)) {
                    let mut v = v.clone();
                    rewrite_refs(&mut v, &renames);
                    paths.insert(k.clone(), v);
                }
            }
        }
        if let Some(defs) = obj.get_mut("definitions").and_then(Value::as_object_mut) {
            for (k, v) in src_defs {
                let name = renames.get(k).unwrap_or(k);
                if defs.contains_key(name) {
                    // Shared verbatim (or already merged): keep.
                    continue;
                }
                let mut v = v.clone();
                rewrite_refs(&mut v, &renames);
                index.insert(name, &v);
                defs.insert(name.clone(), v);
            }
        }
    }
}

/// The renames (`name` → `name_vN`) an extension's definitions `src` need
/// against the document's definitions `dst` (indexed by `index`): only
/// names whose schema — **with its `$ref`s already rewritten by the other
/// renames** — differs from the one already defined.
///
/// Renames propagate transitively through `$ref` chains: once `Widget`
/// becomes `Widget_v2`, a `WidgetList` that references it no longer equals
/// the document's `WidgetList` (which references the original `Widget`)
/// and is renamed too — an extension's paths always resolve to its own
/// schemas. A renamed name reuses an existing `name_vN` only when that
/// schema is identical after rewriting (the one candidate
/// [`DefIndex::variant`] holds for its fingerprint); otherwise it gets a
/// fresh `<base>_v<n>` from the base's free suffix interval ([`FreshNames`])
/// — both `O(1)` lookups, never a probe over the suffixes `dst` already
/// holds, never a copy of one.
///
/// Computed with a worklist over the reverse `$ref` graph (built once,
/// `O(N + E)`): it starts with the definitions that collide as given, and
/// a definition whose name changes re-queues only the definitions that
/// reference it — never a rescan of every definition per step. Assigned
/// names live in a [`HashSet`] (`O(1)` uniqueness).
///
/// **Work bound.** Dequeues alone do not bound the cost: a `Summary`
/// referencing every link of an `N`-definition chain is re-queued after
/// each link's rename and re-read in full each time — `Θ(N)` visits of
/// `Θ(N)` nodes, `Θ(N²)` in total. So every JSON node visited — rewriting a
/// schema's `$ref`s, comparing it node by node ([`json_eq_budgeted`]),
/// fingerprinting it, allocating a fresh name, queueing referrers — is
/// charged to one [`RenameWork`] budget linear in the total node count `T`
/// of `src` ([`rename_work_budget`]). The instant the next charge would
/// exceed it (also when cyclic sharing decisions oscillate), every
/// colliding definition gets a fresh, unused `name_vN` instead
/// ([`fresh_definition_renames`]: never shared, `O(N + E)`, no JSON
/// traversal, charged to [`RenameWork::fallback`]), so the whole
/// computation — fallback included — is `O(T)`.
fn definition_renames(
    index: &DefIndex,
    dst: &Map<String, Value>,
    src: &Map<String, Value>,
) -> BTreeMap<String, String> {
    definition_renames_within(index, dst, src, None).0
}

/// Work units charged per JSON node of the extension's definitions.
const RENAME_WORK_PER_NODE: usize = 8;
/// The smallest work budget (tiny extensions).
const RENAME_WORK_MIN: usize = 64;

/// The default work budget of [`definition_renames`] for `total_nodes`
/// JSON nodes: `max(8·T, 64)` — room for a full settling pass (one
/// comparison as given, one rewrite, one comparison, one fingerprint and
/// one shared-name comparison per definition) while staying linear in `T`.
const fn rename_work_budget(total_nodes: usize) -> usize {
    let w = total_nodes.saturating_mul(RENAME_WORK_PER_NODE);
    if w < RENAME_WORK_MIN {
        RENAME_WORK_MIN
    } else {
        w
    }
}

/// The work [`definition_renames_within`] charged, in JSON nodes visited
/// (plus fresh names allocated and queued referrers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RenameWork {
    /// Units charged so far by the settling pass — never above `max`.
    used: usize,
    /// The budget.
    max: usize,
    /// Whether a charge was refused (the fresh-name fallback was taken).
    #[cfg_attr(not(test), allow(dead_code))]
    exhausted: bool,
    /// Units charged by the fresh-name fallback (dequeues, fresh names,
    /// queued referrers): never refused — the fallback must finish — and
    /// `O(N + E)` by construction.
    fallback: usize,
}

impl RenameWork {
    const fn new(max: usize) -> Self {
        Self {
            used: 0,
            max,
            exhausted: false,
            fallback: 0,
        }
    }

    /// Charges `n` units; `false` — nothing charged, `exhausted` set — when
    /// that would exceed the budget.
    fn charge(&mut self, n: usize) -> bool {
        match self.used.checked_add(n) {
            Some(u) if u <= self.max => {
                self.used = u;
                true
            }
            _ => {
                self.exhausted = true;
                false
            }
        }
    }

    /// Charges `n` units of fresh-name fallback work (never refused).
    const fn charge_fallback(&mut self, n: usize) {
        self.fallback = self.fallback.saturating_add(n);
    }

    /// Every unit charged, the fallback's included.
    #[cfg_attr(not(test), allow(dead_code))]
    const fn total(&self) -> usize {
        self.used.saturating_add(self.fallback)
    }
}

/// The smallest numeric `_v<n>` suffix: `Foo_v2` is the first rename of
/// `Foo` (`Foo_v0`, `Foo_v1` and leading zeros are names of their own).
const SUFFIX_MIN: u64 = 2;

/// `log2` of [`SUFFIX_BLOCK`].
const SUFFIX_BLOCK_BITS: u32 = 32;

/// The width of a suffix block, and the least room every [`FreeSuffixes`]
/// interval of the document keeps: block `b` is
/// `[SUFFIX_MIN + b·2^32, SUFFIX_MIN + (b + 1)·2^32)`.
const SUFFIX_BLOCK: u64 = 1 << SUFFIX_BLOCK_BITS;

/// The number of whole suffix blocks below `u64::MAX` (`2^32 - 1`).
const SUFFIX_BLOCKS: u64 = (u64::MAX - SUFFIX_MIN) / SUFFIX_BLOCK;

/// The most definitions a merged document may hold (`2^31`): an extension
/// that would take it past this is not merged ([`merge_remote_v2`]). Far
/// beyond any real document (each definition is a JSON schema), it makes
/// the suffix arithmetic total: a base has fewer suffixed names than
/// [`SUFFIX_BLOCKS`] (a free block always exists), and an extension's names
/// plus its fresh names never fill a [`SUFFIX_BLOCK`].
const MAX_DEFINITIONS: u64 = 1 << 31;

const _: () = assert!(MAX_DEFINITIONS < SUFFIX_BLOCKS);
const _: () = assert!(2 * MAX_DEFINITIONS <= SUFFIX_BLOCK);
// Every block lies below `u64::MAX`.
const _: () = assert!(match SUFFIX_BLOCKS.checked_mul(SUFFIX_BLOCK) {
    Some(end) => end.checked_add(SUFFIX_MIN).is_some(),
    None => false,
});

/// The most bytes a fresh name adds to its base: `_v` and at most 20
/// decimal digits (`u64::MAX`) — never a copy of a suffix the document
/// holds, however long.
#[cfg_attr(not(test), allow(dead_code))]
const FRESH_SUFFIX_MAX_BYTES: usize = 22;

/// The merger's index of the document's definitions (`dst`): seeded once
/// ([`DefIndex::new`]) and updated on every definition inserted
/// ([`DefIndex::insert`]).
#[derive(Debug, Default)]
struct DefIndex {
    /// For each base name with a suffixed definition (`<base>_v<n>`,
    /// [`split_suffix`]), a run of `≥ 2^32` consecutive suffixes no
    /// definition of the document uses ([`FreeSuffixes`]); a base absent
    /// here has every suffix free (`[2, u64::MAX)`).
    free_by_base: HashMap<String, FreeSuffixes>,
    /// [`variant_key`] of `(base, schema fingerprint)` → a `<base>_vN`
    /// (`N ≥ 2`) defined with that schema: the one name an identical
    /// renamed schema may share (confirmed by a full comparison).
    variants: HashMap<u64, String, BuildHasherDefault<PreHashed>>,
}

/// Identity hasher for [`DefIndex::variants`]: its keys already are 64-bit
/// hashes ([`variant_key`]). (A crafted collision only ever costs a share —
/// one name per key, so a fresh name is allocated instead.)
#[derive(Default)]
struct PreHashed(u64);

impl Hasher for PreHashed {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }

    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl DefIndex {
    /// The index of `dst`: `O(|dst|)` names (amortized `O(1)` each, see
    /// [`FreeSuffixes::insert`]), plus the nodes of the suffixed
    /// (`_vN`, `N ≥ 2`) definitions — once per merge.
    fn new(dst: &Map<String, Value>) -> Self {
        let mut index = Self::default();
        for (k, v) in dst {
            index.insert(k, v);
        }
        index
    }

    /// Records definition `k` (schema `v`) as defined in the document.
    fn insert(&mut self, k: &str, v: &Value) {
        let (base, Some(n)) = split_suffix(k) else {
            return;
        };
        if let Some(free) = self.free_by_base.get_mut(base) {
            free.insert(n);
        } else {
            let mut free = FreeSuffixes::default();
            free.insert(n);
            self.free_by_base.insert(base.to_owned(), free);
        }
        self.variants
            .entry(variant_key(base, fingerprint(v)))
            .or_insert_with(|| k.to_owned());
    }

    /// The free suffixes `[lo, hi)` of `base`: no `<base>_v<n>`,
    /// `lo ≤ n < hi`, is defined, and `hi - lo ≥ 2^32`.
    fn free(&self, base: &str) -> (u64, u64) {
        self.free_by_base
            .get(base)
            .map_or((SUFFIX_MIN, u64::MAX), |f| (f.lo, f.hi))
    }

    /// The `<base>_vN` defined with fingerprint `fp`, if any.
    fn variant(&self, base: &str, fp: u64) -> Option<&str> {
        self.variants
            .get(&variant_key(base, fp))
            .map(String::as_str)
    }
}

/// One base name's free suffixes in the document: the interval `[lo, hi)`
/// holds no suffix defined for the base and is always at least
/// [`SUFFIX_BLOCK`] (`2^32`) wide, so an extension's fresh names are taken
/// from it with no probe and never past `u64::MAX`.
///
/// It starts as `[2, u64::MAX)`. A suffix `n` defined inside it splits it
/// and the **larger** side is kept: an ordinary `Foo_v2 … Foo_v1001` keeps
/// `[1002, u64::MAX)` (the next name is `Foo_v1002`, as `max + 1`), while
/// `Foo_v<u64::MAX>` lies outside it and `Foo_v<2^63>` keeps a half. Should
/// crafted suffixes bisect it below `2^32`, it is refilled with the first
/// [`SUFFIX_BLOCK`] none of the base's suffixes falls in (the pigeonhole
/// principle: `c` suffixes occupy at most `c` of the
/// `2^32 - 1` blocks, [`MAX_DEFINITIONS`]). The block cursor only moves
/// forward, past blocks that stay occupied, so the refills of `c` inserts
/// cost `O(c)` in all: amortized `O(1)` per insert.
#[derive(Debug)]
struct FreeSuffixes {
    lo: u64,
    hi: u64,
    /// The next block a refill may use: every block below it is occupied.
    cursor: u64,
    /// The blocks holding at least one defined suffix of the base. Keyed
    /// SipHash on purpose: the block numbers come from definition names an
    /// extension chooses, so a fixed fast hash would let it craft
    /// colliding blocks (HashDoS).
    occupied: HashSet<u64, RandomState>,
}

impl Default for FreeSuffixes {
    fn default() -> Self {
        Self {
            lo: SUFFIX_MIN,
            hi: u64::MAX,
            cursor: 0,
            occupied: HashSet::default(),
        }
    }
}

impl FreeSuffixes {
    /// Records suffix `n ≥ 2` as defined: `O(1)` plus, rarely, a refill
    /// (amortized `O(1)`).
    fn insert(&mut self, n: u64) {
        self.occupied
            .insert(n.saturating_sub(SUFFIX_MIN) >> SUFFIX_BLOCK_BITS);
        if !(self.lo..self.hi).contains(&n) {
            return;
        }
        // `lo ≤ n < hi`: keep the larger of `[lo, n)` and `[n + 1, hi)`.
        if n - self.lo < self.hi - n {
            self.lo = n + 1;
        } else {
            self.hi = n;
        }
        if self.hi - self.lo < SUFFIX_BLOCK {
            self.refill();
        }
    }

    /// Moves `[lo, hi)` to the first unoccupied block at or after the
    /// cursor. (Past the last block — more suffixed names of one base than
    /// [`MAX_DEFINITIONS`] allows — the narrower interval is kept: it
    /// still holds no defined suffix.)
    fn refill(&mut self) {
        while self.cursor < SUFFIX_BLOCKS && self.occupied.contains(&self.cursor) {
            self.cursor += 1;
        }
        if self.cursor < SUFFIX_BLOCKS {
            self.lo = SUFFIX_MIN + self.cursor * SUFFIX_BLOCK;
            self.hi = self.lo + SUFFIX_BLOCK;
        }
    }
}

/// `k` split into its base name and numeric suffix (`Foo_v12` →
/// `("Foo", Some(12))`, `Foo_v2_v3` → `("Foo_v2", Some(3))`). Only a
/// canonical `_v<n>` with `2 ≤ n ≤ u64::MAX` (non-empty ASCII digits, no
/// leading zero) is a suffix; any other name — `Foo_v1`, `Foo_v007`, or a
/// suffix of more than 20 digits — is its own base with no suffix (`None`).
/// Exactly the names `<base>_v<n>` (`n ≥ 2` in decimal) split into
/// `(base, Some(n))`, so every name [`FreshNames`] generates splits back
/// into the base and suffix it was made from — and a name with an overlong
/// suffix can never equal a generated one, nor is it ever copied into one.
fn split_suffix(k: &str) -> (&str, Option<u64>) {
    if let Some((base, digits)) = k.rsplit_once("_v") {
        let canonical = digits.bytes().next().is_some_and(|b| b != b'0')
            && digits.bytes().all(|b| b.is_ascii_digit());
        if canonical {
            if let Some(n) = digits.parse::<u64>().ok().filter(|&n| n >= SUFFIX_MIN) {
                return (base, Some(n));
            }
        }
    }
    (k, None)
}

/// A structural hash of `v` consistent with `==` (object key order is
/// irrelevant): equal schemas have equal fingerprints. `O(nodes)`.
fn fingerprint(v: &Value) -> u64 {
    let mut h = DefaultHasher::new();
    match v {
        Value::Null => 0_u8.hash(&mut h),
        Value::Bool(b) => (1_u8, b).hash(&mut h),
        Value::Number(n) => (2_u8, n).hash(&mut h),
        Value::String(s) => (3_u8, s).hash(&mut h),
        Value::Array(a) => {
            (4_u8, a.len()).hash(&mut h);
            for c in a {
                fingerprint(c).hash(&mut h);
            }
        }
        Value::Object(m) => {
            // Order-independent: the sum of the entries' hashes.
            let sum = m.iter().fold(0_u64, |sum, (k, c)| {
                let mut e = DefaultHasher::new();
                (k, fingerprint(c)).hash(&mut e);
                sum.wrapping_add(e.finish())
            });
            (5_u8, m.len(), sum).hash(&mut h);
        }
    }
    h.finish()
}

/// The [`DefIndex::variants`] key of schema fingerprint `fp` under `base`.
fn variant_key(base: &str, fp: u64) -> u64 {
    let mut h = DefaultHasher::new();
    (base, fp).hash(&mut h);
    h.finish()
}

/// The work units of one [`FreshNames::alloc`], charged **before** it
/// runs: a constant — the allocation never loops, never probes and never
/// saturates.
const FRESH_NAME_WORK: usize = 1;

/// Fresh-name allocation for one extension, `O(1)` per name with **no
/// loop at all**, each name at most [`FRESH_SUFFIX_MAX_BYTES`] longer than
/// its base: the next name for `base` is `<base>_v<n>`, `n` the next value
/// of a run of suffixes inside the document's free interval of `base`
/// ([`DefIndex::free`]) that skips the suffixes the extension's own names
/// (`src`) take there. So it is unused in `dst`, in `src` and among the
/// names assigned. (An overlay, not the index itself: names a discarded
/// settling pass allocated leave no gaps; the index learns names as they
/// are inserted.) Every base's run is built up front by
/// [`FreshNames::new`]: no map at all, so [`FreshNames::alloc`] never
/// hashes, inserts or rehashes — two bounds-checked `Vec` reads.
struct FreshNames {
    /// One run per distinct base of the extension's definitions.
    runs: Vec<SuffixRun>,
    /// Definition index (in `src` order) → its base's run in `runs`.
    run_for_def: Vec<usize>,
}

/// The suffixes [`FreshNames`] hands out for one base: `[next, end)`, then
/// the non-empty `gaps` (last first) — all inside the document's free
/// interval and clear of the extension's own suffixes.
struct SuffixRun {
    next: u64,
    end: u64,
    gaps: Vec<(u64, u64)>,
}

impl SuffixRun {
    /// The free interval `[lo, hi)` less the extension's suffixes `taken`
    /// (sorted, distinct, inside it): `O(|taken|)`.
    fn new((lo, hi): (u64, u64), taken: &[u64]) -> Self {
        let mut gaps = Vec::with_capacity(taken.len() + 1);
        let mut start = lo;
        for &t in taken {
            if start < t {
                gaps.push((start, t));
            }
            start = t.saturating_add(1);
        }
        if start < hi {
            gaps.push((start, hi));
        }
        gaps.reverse();
        let (next, end) = gaps.pop().unwrap_or((hi, hi));
        Self { next, end, gaps }
    }

    /// The next suffix: no loop — every gap is non-empty, so one step
    /// reaches the next. (The run cannot run dry: it spans at least
    /// `2^32 - |taken|` suffixes and an extension of fewer than
    /// [`MAX_DEFINITIONS`] names allocates fewer than that.)
    fn take(&mut self) -> u64 {
        let n = self.next;
        self.next = n.saturating_add(1);
        if self.next >= self.end {
            if let Some((next, end)) = self.gaps.pop() {
                self.next = next;
                self.end = end;
            }
        }
        n
    }
}

impl FreshNames {
    /// The allocator for an extension's definitions `src`: `O(N)` plus the
    /// sort of the extension's own suffixes inside a free interval —
    /// independent of how many suffixes `dst` holds. The base → run map
    /// only deduplicates bases here and is dropped before returning.
    fn new(index: &DefIndex, src: &Map<String, Value>) -> Self {
        let mut run_of: HashMap<&str, usize> = HashMap::with_capacity(src.len());
        // Per run: the base's free interval and the extension's suffixes in it.
        let mut pending: Vec<((u64, u64), Vec<u64>)> = Vec::new();
        let mut run_for_def = Vec::with_capacity(src.len());
        for k in src.keys() {
            let (base, n) = split_suffix(k);
            let r = *run_of.entry(base).or_insert_with(|| {
                pending.push((index.free(base), Vec::new()));
                pending.len() - 1
            });
            run_for_def.push(r);
            if let (Some(n), Some(((lo, hi), taken))) = (n, pending.get_mut(r)) {
                if (*lo..*hi).contains(&n) {
                    taken.push(n);
                }
            }
        }
        let runs = pending
            .into_iter()
            .map(|(free, mut taken)| {
                taken.sort_unstable();
                SuffixRun::new(free, &taken)
            })
            .collect();
        Self { runs, run_for_def }
    }

    /// A fresh name for definition `i` of `src`, named `k` — `<base>_v<n>`,
    /// `base` being `k` less any `_vN` suffix and `n ≤ u64::MAX` the base's
    /// next free suffix (`None` only for an `i` outside `src`). The caller
    /// charges [`FRESH_NAME_WORK`] first; then two `Vec` reads, one
    /// [`SuffixRun::take`] and one `format!` — no map, no loop, whatever
    /// `dst` holds, and never more than [`FRESH_SUFFIX_MAX_BYTES`] past
    /// `base`.
    fn alloc(&mut self, i: usize, k: &str) -> Option<String> {
        let run = self.runs.get_mut(*self.run_for_def.get(i)?)?;
        Some(format!("{}_v{}", split_suffix(k).0, run.take()))
    }
}

/// One extension's definitions and their reverse `$ref` graph, against the
/// document's (`dst`, indexed by `index`).
struct RenameCtx<'a> {
    index: &'a DefIndex,
    dst: &'a Map<String, Value>,
    src: &'a Map<String, Value>,
    defs: Vec<(&'a str, &'a Value)>,
    referrers: Vec<Vec<usize>>,
    sizes: Vec<usize>,
}

/// [`definition_renames`] with an explicit work budget (`None`:
/// [`rename_work_budget`] of the total node count), also returning the
/// work charged.
fn definition_renames_within(
    index: &DefIndex,
    dst: &Map<String, Value>,
    src: &Map<String, Value>,
    max_work: Option<usize>,
) -> (BTreeMap<String, String>, RenameWork) {
    let defs: Vec<(&str, &Value)> = src.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let sizes: Vec<usize> = defs.iter().map(|(_, v)| node_count(v)).collect();
    let total_nodes = sizes.iter().fold(0_usize, |t, &s| t.saturating_add(s));
    let mut work = RenameWork::new(max_work.unwrap_or_else(|| rename_work_budget(total_nodes)));
    // Collisions as given: one comparison per definition, at most `T`
    // nodes in all. Should the budget run out, count it as a collision —
    // renaming is always safe, sharing needs proof.
    let collides: Vec<bool> = defs
        .iter()
        .map(|(k, v)| {
            dst.get(*k)
                .is_some_and(|e| json_eq_budgeted(e, v, &mut work) != Some(true))
        })
        .collect();
    // Without a seed collision no reference can change. Skip building
    // the reverse graph and allocating a worklist for compatible schemas.
    if !collides.iter().any(|&collision| collision) {
        return (BTreeMap::new(), work);
    }
    let cx = RenameCtx {
        index,
        dst,
        src,
        referrers: reverse_refs(&defs),
        defs,
        sizes,
    };
    let renames = match settle_renames(&cx, &collides, &mut work) {
        Some(r) => r,
        None => fresh_definition_renames(&cx, &collides, &mut work),
    };
    (renames, work)
}

/// The worklist of [`definition_renames_within`], seeded with the
/// definitions that collide as given; `None` the instant `work` runs out.
fn settle_renames(
    cx: &RenameCtx<'_>,
    collides: &[bool],
    work: &mut RenameWork,
) -> Option<BTreeMap<String, String>> {
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    let mut assigned: HashSet<String> = HashSet::new();
    let mut fresh = FreshNames::new(cx.index, cx.src);
    // The fresh name each definition was given, kept should it be
    // re-evaluated (no suffix is ever burnt twice).
    let mut own: Vec<Option<String>> = vec![None; cx.defs.len()];
    let mut queue = Worklist::new(cx.defs.len());
    for (i, _) in collides.iter().enumerate().filter(|(_, c)| **c) {
        queue.push(i);
    }
    while let Some(i) = queue.pop() {
        let (Some(&(k, v)), Some(&size)) = (cx.defs.get(i), cx.sizes.get(i)) else {
            continue;
        };
        // Rewriting clones and walks every node of the schema. (With no
        // renames yet only seeds are queued, each charged by its
        // comparison below: every dequeue costs at least one unit.)
        if !renames.is_empty() && !work.charge(size) {
            return None;
        }
        let v = rewritten(v, &renames);
        let current = renames.get(k).cloned();
        // Once renamed, always renamed (the set only grows).
        if current.is_none() {
            match cx.dst.get(k) {
                None => continue,
                Some(e) if json_eq_budgeted(e, &v, work)? => continue,
                Some(_) => {}
            }
        }
        if let Some(c) = &current {
            assigned.remove(c);
        }
        let name = if let Some(shared) = shared_name(cx, k, &v, size, &assigned, work)? {
            shared
        } else if let Some(f) = own.get(i).and_then(Option::as_ref) {
            f.clone()
        } else {
            // Charged before the allocation runs (constant work).
            if !work.charge(FRESH_NAME_WORK) {
                return None;
            }
            let f = fresh.alloc(i, k)?;
            if let Some(o) = own.get_mut(i) {
                *o = Some(f.clone());
            }
            f
        };
        assigned.insert(name.clone());
        if current.as_ref() != Some(&name) {
            renames.insert(k.to_owned(), name);
            // Only the referrers' rewritten schemas changed.
            let rs = cx.referrers.get(i).map(Vec::as_slice).unwrap_or_default();
            if !work.charge(rs.len()) {
                return None;
            }
            queue.extend(Some(rs));
        }
    }
    Some(renames)
}

/// The existing `<base>_vN` (`N ≥ 2`) of `dst` that `v` — definition `k`'s
/// rewritten schema of `size` nodes — may share: the one
/// [`DefIndex::variant`] with `v`'s fingerprint, when it is not `k`, not an
/// extension name, not assigned already, and equal to `v`. `O(size)`
/// (fingerprint plus comparison, charged to `work`), independent of how
/// many suffixes `dst` holds; `None` the instant `work` runs out.
fn shared_name(
    cx: &RenameCtx<'_>,
    k: &str,
    v: &Value,
    size: usize,
    assigned: &HashSet<String>,
    work: &mut RenameWork,
) -> Option<Option<String>> {
    if !work.charge(size) {
        return None;
    }
    // Keep the same work charge even when the index can rule out sharing
    // without hashing the rewritten schema.
    if cx.index.variants.is_empty() {
        return Some(None);
    }
    let Some(cand) = cx.index.variant(split_suffix(k).0, fingerprint(v)) else {
        return Some(None);
    };
    if cand == k || cx.src.contains_key(cand) || assigned.contains(cand) {
        return Some(None);
    }
    match cx.dst.get(cand) {
        Some(e) if json_eq_budgeted(e, v, work)? => Some(Some(cand.to_owned())),
        _ => Some(None),
    }
}

/// `a == b` (`serde_json` semantics: object key order is irrelevant),
/// charging one unit of `work` per node pair visited — at most the node
/// count of either side; `None` the instant `work` runs out.
fn json_eq_budgeted(a: &Value, b: &Value, work: &mut RenameWork) -> Option<bool> {
    if !work.charge(1) {
        return None;
    }
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            for (k, xv) in x {
                let Some(yv) = y.get(k) else {
                    return Some(false);
                };
                if !json_eq_budgeted(xv, yv, work)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        (Value::Array(x), Value::Array(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            for (xv, yv) in x.iter().zip(y) {
                if !json_eq_budgeted(xv, yv, work)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        _ => Some(a == b),
    }
}

/// The number of JSON nodes (objects, arrays, scalars) of `v`.
fn node_count(v: &Value) -> usize {
    match v {
        Value::Object(m) => m.values().fold(1, |n, c| n.saturating_add(node_count(c))),
        Value::Array(a) => a.iter().fold(1, |n, c| n.saturating_add(node_count(c))),
        _ => 1,
    }
}

/// The fallback of [`definition_renames_within`]: every definition that
/// collides as given (`collides`), and every one the document also
/// defines that (transitively) references a renamed one, gets a fresh
/// `name_vN` defined nowhere ([`FreshNames`], `O(1)` each) — never shared,
/// so no schema is rewritten or compared again: `O(N + E)`, each
/// definition renamed at most once, every dequeue, fresh name and queued
/// referrer charged to [`RenameWork::fallback`]. (A referrer is renamed
/// even should its rewritten schema happen to equal the document's —
/// renaming is always safe; a definition not renamed references only
/// unrenamed ones, so it equals the document's as given.)
fn fresh_definition_renames(
    cx: &RenameCtx<'_>,
    collides: &[bool],
    work: &mut RenameWork,
) -> BTreeMap<String, String> {
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    let mut fresh = FreshNames::new(cx.index, cx.src);
    let mut queue = Worklist::new(cx.defs.len());
    for (i, _) in collides.iter().enumerate().filter(|(_, c)| **c) {
        queue.push(i);
    }
    while let Some(i) = queue.pop() {
        work.charge_fallback(1);
        let Some(&(k, _)) = cx.defs.get(i) else {
            continue;
        };
        // Seeds are all defined in `dst`; a referrer only matters if it is.
        if renames.contains_key(k) || !cx.dst.contains_key(k) {
            continue;
        }
        work.charge_fallback(FRESH_NAME_WORK);
        let Some(name) = fresh.alloc(i, k) else {
            continue;
        };
        renames.insert(k.to_owned(), name);
        let rs = cx.referrers.get(i).map(Vec::as_slice).unwrap_or_default();
        work.charge_fallback(rs.len());
        queue.extend(Some(rs));
    }
    renames
}

/// A FIFO of definition indices, each queued at most once at a time.
struct Worklist {
    queue: VecDeque<usize>,
    queued: Vec<bool>,
}

impl Worklist {
    fn new(n: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(n),
            queued: vec![false; n],
        }
    }

    fn push(&mut self, i: usize) {
        if let Some(q) = self.queued.get_mut(i) {
            if !*q {
                *q = true;
                self.queue.push_back(i);
            }
        }
    }

    fn extend(&mut self, is: Option<&[usize]>) {
        for &i in is.unwrap_or_default() {
            self.push(i);
        }
    }

    fn pop(&mut self) -> Option<usize> {
        let i = self.queue.pop_front()?;
        if let Some(q) = self.queued.get_mut(i) {
            *q = false;
        }
        Some(i)
    }
}

/// The reverse `$ref` graph of `defs`: for each definition, the (distinct)
/// definitions of `defs` whose schema references it. `O(N + E)`.
fn reverse_refs(defs: &[(&str, &Value)]) -> Vec<Vec<usize>> {
    let index: HashMap<&str, usize> = defs.iter().enumerate().map(|(i, (k, _))| (*k, i)).collect();
    let mut referrers: Vec<Vec<usize>> = vec![Vec::new(); defs.len()];
    for (i, (_, v)) in defs.iter().enumerate() {
        for_each_ref(v, &mut |name| {
            if let Some(r) = index.get(name).and_then(|&t| referrers.get_mut(t)) {
                // Sources arrive in order. Even interleaved references to
                // the same target only need to compare against its last edge.
                if r.last() != Some(&i) {
                    r.push(i);
                }
            }
        });
    }
    referrers
}

/// Calls `f` with the target of every `{"$ref": "#/definitions/<name>"}`
/// of `v` (the same references [`rewrite_refs`] rewrites).
fn for_each_ref<'a>(v: &'a Value, f: &mut impl FnMut(&'a str)) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if k == "$ref" {
                    if let Some(name) = child
                        .as_str()
                        .and_then(|r| r.strip_prefix("#/definitions/"))
                    {
                        f(name);
                    }
                } else {
                    for_each_ref(child, f);
                }
            }
        }
        Value::Array(a) => {
            for child in a {
                for_each_ref(child, f);
            }
        }
        _ => {}
    }
}

/// `v` with its `$ref`s rewritten per `renames` (borrowed when none apply).
fn rewritten<'a>(v: &'a Value, renames: &BTreeMap<String, String>) -> Cow<'a, Value> {
    if renames.is_empty() {
        return Cow::Borrowed(v);
    }
    let mut owned = v.clone();
    rewrite_refs(&mut owned, renames);
    Cow::Owned(owned)
}

/// Rewrites every `{"$ref": "#/definitions/<old>"}` of `v` per `renames`.
fn rewrite_refs(v: &mut Value, renames: &BTreeMap<String, String>) {
    if renames.is_empty() {
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, child) in m.iter_mut() {
                if k == "$ref" {
                    if let Some(new) = child
                        .as_str()
                        .and_then(|r| r.strip_prefix("#/definitions/"))
                        .and_then(|old| renames.get(old))
                    {
                        *child = Value::String(format!("#/definitions/{new}"));
                    }
                } else {
                    rewrite_refs(child, renames);
                }
            }
        }
        Value::Array(a) => {
            for child in a {
                rewrite_refs(child, renames);
            }
        }
        _ => {}
    }
}

/// Renders every document of `snap` (fails closed on an unencodable
/// bundle). Remote (aggregated) documents are merged in; should the merged
/// documents fail to render, the local ones are served instead.
pub fn render(snap: &CatalogSnapshot) -> ApiResult<OpenApiDocs> {
    let meta = meta::load();
    let v2 = Arc::new(render_v2(snap, &meta)?);
    let v3 = Arc::new(render_v3(snap, &meta)?);
    Ok(OpenApiDocs { v2, v3 })
}

fn render_v2(snap: &CatalogSnapshot, meta: &meta::MetaMap) -> ApiResult<OpenApiV2> {
    if snap.remote().is_empty() {
        return render_v2_with(snap, false, meta);
    }
    render_v2_with(snap, true, meta).or_else(|_| render_v2_with(snap, false, meta))
}

fn render_v2_with(
    snap: &CatalogSnapshot,
    remote: bool,
    meta: &meta::MetaMap,
) -> ApiResult<OpenApiV2> {
    let mut v2 = build_v2(snap, meta);
    if remote {
        merge_remote_v2(snap, &mut v2);
    }
    let json_bytes = to_json(&v2)?;
    drop(v2);
    let json = Artifact::new_compressed(&json_bytes);
    Ok(OpenApiV2 {
        json,
        proto: OnceLock::new(),
    })
}

fn render_v3(snap: &CatalogSnapshot, meta: &meta::MetaMap) -> ApiResult<OpenApiV3> {
    if snap.remote().is_empty() {
        return render_v3_with(snap, false, meta);
    }
    render_v3_with(snap, true, meta).or_else(|_| render_v3_with(snap, false, meta))
}

/// Renders every v3 document of `snap`, serializing each GV `Value`
/// immediately and dropping it before building the next GV so no simultaneous
/// `Vec<(String, Value)>` DOM peak is ever materialized.
fn render_v3_with(
    snap: &CatalogSnapshot,
    remote: bool,
    meta: &meta::MetaMap,
) -> ApiResult<OpenApiV3> {
    let mut v3 = BTreeMap::new();
    let mut index = Map::new();
    let mut record = |key: String, doc: &Value| -> ApiResult<()> {
        let json_bytes = to_json(doc)?;
        let a = Artifact::new_compressed(&json_bytes);
        drop(json_bytes);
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
        Ok(())
    };
    for key in paths::v3_keys(snap) {
        let yielded =
            remote && v3_gv(&key).is_some_and(|(g, v)| snap.remote_version(g, v).is_some());
        if yielded {
            continue;
        }
        if let Some(doc) = build_v3(snap, &key, meta) {
            record(key, &doc)?;
            drop(doc);
        }
    }
    if remote {
        for r in snap.remote().values() {
            if let Some(d) = &r.openapi_v3 {
                record(format!("apis/{}/{}", r.group, r.version), d)?;
            }
        }
    }
    let idx_bytes = to_json(&json!({ "paths": index }))?;
    let v3_index = Artifact::new_compressed(&idx_bytes);
    Ok(OpenApiV3 { v3, v3_index })
}

static POST_RENDER_HOOK: OnceLock<fn()> = OnceLock::new();

/// Registers an optional process-wide hook invoked right after OpenAPI v2/v3
/// rendering finishes and its transient `serde_json::Value` DOM has been
/// dropped (e.g., glibc `malloc_trim(0)`). Returns `true` the first time.
pub fn set_post_render_hook(hook: fn()) -> bool {
    POST_RENDER_HOOK.set(hook).is_ok()
}

fn docs_v2(snap: &CatalogSnapshot) -> ApiResult<Arc<OpenApiV2>> {
    snap.caches
        .openapi_v2
        .get_or_init(|| {
            let res = {
                let meta = meta::load();
                render_v2(snap, &meta).map(Arc::new)
            };
            if let Some(hook) = POST_RENDER_HOOK.get() {
                hook();
            }
            res
        })
        .clone()
}

fn docs_v3(snap: &CatalogSnapshot) -> ApiResult<Arc<OpenApiV3>> {
    snap.caches
        .openapi_v3
        .get_or_init(|| {
            let res = {
                let meta = meta::load();
                render_v3(snap, &meta).map(Arc::new)
            };
            if let Some(hook) = POST_RENDER_HOOK.get() {
                hook();
            }
            res
        })
        .clone()
}

/// The cached documents of `snap`.
pub fn docs(snap: &CatalogSnapshot) -> ApiResult<Arc<OpenApiDocs>> {
    snap.caches
        .openapi
        .get_or_init(|| {
            let v2 = docs_v2(snap)?;
            let v3 = docs_v3(snap)?;
            Ok(Arc::new(OpenApiDocs { v2, v3 }))
        })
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
    let d = docs_v2(snap)?;
    let (a, ct) = if i < 2 {
        (&d.json, MIME_JSON)
    } else {
        (d.proto()?, MIME_V2_PROTOBUF)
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
        let d = docs_v3(snap)?;
        return Ok(httpcache::serve(
            &d.v3_index,
            req,
            serve_opts(MIME_JSON, None),
        ));
    }
    let Some(choice) = httpcache::negotiate(req.accept, &V3_OFFERS) else {
        return Err(not_acceptable(&format!("{MIME_JSON}, {MIME_V3_PROTOBUF}")));
    };
    let d = docs_v3(snap)?;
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
    use crate::catalog::{ApiCatalog, RemoteVersion, RemoteVersions};

    fn ext(group: &str, defs: &Value) -> ((String, String), Arc<RemoteVersion>) {
        ext_ref(group, defs, "com.example.Widget")
    }

    /// An extension whose `/apis/<group>/v1/widgets` answers `$ref` `def`.
    fn ext_ref(group: &str, defs: &Value, def: &str) -> ((String, String), Arc<RemoteVersion>) {
        let path = format!("/apis/{group}/v1/widgets");
        let c = json!({
            "paths": {path: {"get": {"responses": {"200": {"description": "OK",
                "schema": {"$ref": format!("#/definitions/{def}")}}}}}},
            "definitions": defs,
        });
        (
            (group.to_owned(), "v1".to_owned()),
            Arc::new(RemoteVersion {
                group: group.to_owned(),
                version: "v1".to_owned(),
                group_priority_minimum: 1000,
                version_priority: 15,
                resources: Vec::new(),
                stale: false,
                openapi_v2: Some(Arc::new(c)),
                openapi_v3: None,
            }),
        )
    }

    /// [`definition_renames`] against a freshly indexed `dst`.
    fn renames(dst: &Map<String, Value>, src: &Map<String, Value>) -> BTreeMap<String, String> {
        definition_renames(&DefIndex::new(dst), dst, src)
    }

    /// [`definition_renames_within`] against a freshly indexed `dst`.
    fn renames_within(
        dst: &Map<String, Value>,
        src: &Map<String, Value>,
        max_work: Option<usize>,
    ) -> (BTreeMap<String, String>, RenameWork) {
        definition_renames_within(&DefIndex::new(dst), dst, src, max_work)
    }

    #[test]
    fn colliding_extension_definitions_are_renamed_per_extension() {
        let a_widget = json!({"type": "object", "properties": {"a": {"type": "string"}}});
        let b_widget = json!({"type": "object", "properties": {"b": {"type": "integer"}}});
        let pod = json!({"type": "object", "description": "built-in"});
        let cat = ApiCatalog::builtin();
        let remote: RemoteVersions = [
            ext("a.io", &json!({"com.example.Widget": a_widget})),
            ext(
                "b.io",
                &json!({
                    "com.example.Widget": b_widget,
                    "com.example.WidgetList": {"type": "object", "properties": {"items":
                        {"type": "array", "items": {"$ref": "#/definitions/com.example.Widget"}}}},
                    // Collides with a built-in definition.
                    "io.k8s.api.core.v1.Pod": {"type": "string"},
                }),
            ),
            // Shares A's schema verbatim: no rename.
            ext("c.io", &json!({"com.example.Widget": a_widget})),
        ]
        .into_iter()
        .collect();
        assert!(cat.set_remote(remote));
        let snap = cat.snapshot();
        let mut doc = json!({"paths": {}, "definitions": {"io.k8s.api.core.v1.Pod": pod}});
        merge_remote_v2(&snap, &mut doc);
        let defs = &doc["definitions"];
        let r = |g: &str| {
            doc["paths"][format!("/apis/{g}/v1/widgets")]["get"]["responses"]["200"]["schema"]
                ["$ref"]
                .clone()
        };
        assert_eq!(defs["io.k8s.api.core.v1.Pod"], pod);
        assert_eq!(defs["io.k8s.api.core.v1.Pod_v2"], json!({"type": "string"}));
        assert_eq!(defs["com.example.Widget"], a_widget);
        assert_eq!(defs["com.example.Widget_v2"], b_widget);
        assert_eq!(r("a.io"), "#/definitions/com.example.Widget");
        assert_eq!(r("b.io"), "#/definitions/com.example.Widget_v2");
        assert_eq!(r("c.io"), "#/definitions/com.example.Widget");
        assert_eq!(
            defs["com.example.WidgetList"]["properties"]["items"]["items"]["$ref"],
            "#/definitions/com.example.Widget_v2"
        );
        assert!(defs.get("com.example.Widget_v3").is_none());
    }

    /// P1-8: renames propagate through `$ref` chains — identical
    /// `WidgetList` wrappers referencing different `Widget`s are not shared:
    /// each extension's list path resolves, transitively, to its own
    /// `Widget`.
    #[test]
    fn transitive_definition_collisions_are_renamed() {
        let list = json!({"type": "object", "properties": {"items":
            {"type": "array", "items": {"$ref": "#/definitions/com.example.Widget"}}}});
        let a_widget = json!({"type": "object", "properties": {"a": {"type": "string"}}});
        let b_widget = json!({"type": "object", "properties": {"b": {"type": "integer"}}});
        let defs = |w: &Value| json!({"com.example.Widget": w, "com.example.WidgetList": list});
        let cat = ApiCatalog::builtin();
        let remote: RemoteVersions = [
            ext_ref("a.io", &defs(&a_widget), "com.example.WidgetList"),
            ext_ref("b.io", &defs(&b_widget), "com.example.WidgetList"),
            // Identical to B after renaming: shares B's renamed schemas.
            ext_ref("c.io", &defs(&b_widget), "com.example.WidgetList"),
        ]
        .into_iter()
        .collect();
        assert!(cat.set_remote(remote));
        let snap = cat.snapshot();
        let mut doc = json!({"paths": {}, "definitions": {}});
        merge_remote_v2(&snap, &mut doc);
        let defs = &doc["definitions"];
        let def_of = |r: &Value| {
            let name = r
                .as_str()
                .and_then(|r| r.strip_prefix("#/definitions/"))
                .unwrap_or_else(|| panic!("not a definition ref: {r}"));
            defs.get(name)
                .unwrap_or_else(|| panic!("dangling ref {name}"))
                .clone()
        };
        // Path → list schema → items → the extension's own `Widget`.
        let widget_of = |g: &str| {
            let list_ref = &doc["paths"][format!("/apis/{g}/v1/widgets")]["get"]["responses"]["200"]
                ["schema"]["$ref"];
            let list = def_of(list_ref);
            (
                list_ref.clone(),
                def_of(&list["properties"]["items"]["items"]["$ref"]),
            )
        };
        let (a_list, a) = widget_of("a.io");
        let (b_list, b) = widget_of("b.io");
        let (c_list, c) = widget_of("c.io");
        assert_eq!(a, a_widget);
        assert_eq!(b, b_widget);
        assert_eq!(c, b_widget);
        assert_eq!(a_list, "#/definitions/com.example.WidgetList");
        assert_eq!(b_list, "#/definitions/com.example.WidgetList_v2");
        assert_eq!(c_list, b_list);
        assert!(defs.get("com.example.WidgetList_v3").is_none());
        assert!(defs.get("com.example.Widget_v3").is_none());
        // The first extension's schemas are untouched.
        assert_eq!(defs["com.example.WidgetList"], list);
    }

    #[test]
    fn mutually_recursive_collisions_settle() {
        // `Node` <-> `Edge` reference each other; both collide.
        let node = |t: &str| {
            json!({"type": "object", "properties": {"t": {"type": t},
            "edge": {"$ref": "#/definitions/Edge"}}})
        };
        let edge = json!({"type": "object", "properties": {"to": {"$ref": "#/definitions/Node"}}});
        let mut dst = Map::new();
        dst.insert("Node".into(), node("string"));
        dst.insert("Edge".into(), edge.clone());
        let mut src = Map::new();
        src.insert("Node".into(), node("integer"));
        src.insert("Edge".into(), edge);
        let r = renames(&dst, &src);
        assert_eq!(r.get("Node").map(String::as_str), Some("Node_v2"));
        assert_eq!(r.get("Edge").map(String::as_str), Some("Edge_v2"));
    }

    #[test]
    fn reverse_refs_deduplicate_interleaved_targets_per_source() {
        let a = json!({"$ref": "#/definitions/A"});
        let b = json!({"$ref": "#/definitions/B"});
        let mixed = json!([a, b, a, {"$ref": "#/definitions/Other"}, b]);
        let defs = [("A", &mixed), ("B", &a), ("C", &mixed)];
        assert_eq!(reverse_refs(&defs), vec![vec![0, 1, 2], vec![0, 2], vec![]]);
    }

    /// Definitions `com.example.W000` (a leaf with property `leaf`) …
    /// `W{n-1}`, each `W{i}` wrapping `W{i-1}`.
    fn chain(n: usize, leaf: &str) -> Value {
        let mut defs = Map::new();
        for i in 0..n {
            let v = if i == 0 {
                json!({"type": "object", "properties": {leaf: {"type": "string"}}})
            } else {
                json!({"type": "object", "properties": {"inner":
                    {"$ref": format!("#/definitions/com.example.W{:03}", i - 1)}}})
            };
            defs.insert(format!("com.example.W{i:03}"), v);
        }
        Value::Object(defs)
    }

    /// R4 P1-8: a deep chain of 200 wrappers differing only at the leaf is
    /// renamed level by level through the reverse-`$ref` worklist — fast
    /// (no cubic rescans) and every level of each extension resolves to its
    /// own leaf.
    #[test]
    fn deep_transitive_chains_rename_in_linear_time() {
        const DEPTH: usize = 200;
        let top = format!("com.example.W{:03}", DEPTH - 1);
        let (a, b) = (chain(DEPTH, "a"), chain(DEPTH, "b"));
        let (Some(dst), Some(src)) = (a.as_object(), b.as_object()) else {
            panic!("chains are objects");
        };
        let t0 = std::time::Instant::now();
        let (r, work) = renames_within(dst, src, None);
        let took = t0.elapsed();
        assert!(took < Duration::from_millis(50), "took {took:?}");
        // Settled within the linear budget: no fallback needed.
        assert!(!work.exhausted && work.used <= work.max, "{work:?}");
        assert_eq!(r.len(), DEPTH, "{r:?}");
        for (k, v) in &r {
            assert_eq!(*v, format!("{k}_v2"));
        }
        // Through the merge: each extension's path walks down its own chain.
        let cat = ApiCatalog::builtin();
        let remote: RemoteVersions = [ext_ref("a.io", &a, &top), ext_ref("b.io", &b, &top)]
            .into_iter()
            .collect();
        assert!(cat.set_remote(remote));
        let snap = cat.snapshot();
        let mut doc = json!({"paths": {}, "definitions": {}});
        merge_remote_v2(&snap, &mut doc);
        let defs = &doc["definitions"];
        for (g, leaf, suffix) in [("a.io", "a", ""), ("b.io", "b", "_v2")] {
            let mut r =
                doc["paths"][format!("/apis/{g}/v1/widgets")]["get"]["responses"]["200"]["schema"]
                    ["$ref"]
                    .clone();
            for level in (0..DEPTH).rev() {
                let name = r
                    .as_str()
                    .and_then(|r| r.strip_prefix("#/definitions/"))
                    .unwrap_or_else(|| panic!("{g}: not a definition ref: {r}"))
                    .to_owned();
                assert_eq!(name, format!("com.example.W{level:03}{suffix}"), "{g}");
                let def = &defs[&name];
                if level == 0 {
                    assert!(def["properties"][leaf].is_object(), "{g}: {def}");
                    assert_eq!(def["properties"].as_object().map(Map::len), Some(1));
                } else {
                    r = def["properties"]["inner"]["$ref"].clone();
                }
            }
        }
        assert!(defs.get("com.example.W000_v3").is_none());
    }

    /// R4 P1-8: an exhausted evaluation budget falls back to fresh names
    /// that are never shared, still propagated through every referrer.
    #[test]
    fn exhausted_rename_budget_falls_back_to_fresh_names() {
        let (a, b) = (chain(5, "a"), chain(5, "b"));
        let (Some(dst), Some(src)) = (a.as_object(), b.as_object()) else {
            panic!("chains are objects");
        };
        // An existing `W002_v2` equal to B's `W002` after rewriting would be
        // shared normally — never on the fallback.
        let mut dst = dst.clone();
        dst.insert(
            "com.example.W002_v2".into(),
            json!({"type": "object", "properties": {"inner":
                {"$ref": "#/definitions/com.example.W001_v2"}}}),
        );
        assert_eq!(
            renames(&dst, src)
                .get("com.example.W002")
                .map(String::as_str),
            Some("com.example.W002_v2")
        );
        for budget in [0, 1, 3, 40] {
            let (r, work) = renames_within(&dst, src, Some(budget));
            assert!(work.exhausted && work.used <= budget, "{budget}: {work:?}");
            assert_eq!(r.len(), 5, "{budget}: {r:?}");
            assert_eq!(r["com.example.W002"], "com.example.W002_v3", "{budget}");
            for (k, v) in &r {
                assert!(!dst.contains_key(v) && !src.contains_key(v), "{k} -> {v}");
            }
        }
    }

    /// [`chain`] plus a `com.example.Summary` referencing every link.
    fn chain_with_summary(n: usize, leaf: &str) -> Value {
        let mut defs = chain(n, leaf);
        let links: Map<String, Value> = (0..n)
            .map(|i| {
                (
                    format!("l{i:03}"),
                    json!({"$ref": format!("#/definitions/com.example.W{i:03}")}),
                )
            })
            .collect();
        if let Some(d) = defs.as_object_mut() {
            d.insert(
                "com.example.Summary".into(),
                json!({"type": "object", "properties": links}),
            );
        }
        defs
    }

    /// `(work, budget)` of renaming B's [`chain_with_summary`] of `n` links
    /// against A's, with the default budget (`None`) or `max_work`.
    fn summary_rename_work(n: usize, max_work: Option<usize>) -> (RenameWork, usize) {
        let (a, b) = (chain_with_summary(n, "a"), chain_with_summary(n, "b"));
        let (Some(dst), Some(src)) = (a.as_object(), b.as_object()) else {
            panic!("chains are objects");
        };
        let total_nodes: usize = src.values().map(node_count).sum();
        let (r, work) = renames_within(dst, src, max_work);
        // Every link and the summary is renamed, never onto A's names.
        assert_eq!(r.len(), n + 1, "{r:?}");
        for (k, v) in &r {
            assert!(!dst.contains_key(v) && !src.contains_key(v), "{k} -> {v}");
        }
        (work, rename_work_budget(total_nodes))
    }

    /// R5 P1-8 (Astra 6.2 R4): a chain of `N = 200` definitions differing
    /// at the leaf plus a `Summary` referencing every link. Charging only
    /// dequeues, the summary is re-queued after each link's rename and
    /// re-read in full every time — `Θ(N²)` node visits under the dequeue
    /// cap. Charged per node, the work stays within `8·T` (`T` = total
    /// nodes; deterministic, linear), the fresh-name fallback takes over,
    /// and every link and the summary of each extension still resolve to
    /// that extension's own leaf.
    #[test]
    fn chain_with_summary_renames_within_linear_work() {
        const N: usize = 200;
        // Bounded: never above the linear budget, which runs out here.
        let (work, max_work) = summary_rename_work(N, None);
        assert_eq!(work.max, max_work);
        assert!(work.exhausted && work.used <= work.max, "{work:?}");
        let (work2, max_work2) = summary_rename_work(2 * N, None);
        assert!(work2.used <= max_work2, "{work2:?}");
        assert!(
            max_work2 <= 2 * max_work + RENAME_WORK_MIN,
            "{max_work} -> {max_work2}"
        );
        // The same graph unbounded: settles, but quadratically — doubling N
        // more than triples the work, over 5x the linear budget.
        let (free, _) = summary_rename_work(N, Some(usize::MAX));
        let (free2, _) = summary_rename_work(2 * N, Some(usize::MAX));
        assert!(!free.exhausted && !free2.exhausted);
        assert!(free.used > 5 * max_work, "{free:?} vs {max_work}");
        assert!(free2.used > 3 * free.used, "{free:?} -> {free2:?}");

        // Through the merge: every link of each extension's summary walks
        // down that extension's own chain to its own leaf.
        let (a, b) = (chain_with_summary(N, "a"), chain_with_summary(N, "b"));
        let summary = "com.example.Summary";
        let cat = ApiCatalog::builtin();
        let remote: RemoteVersions = [ext_ref("a.io", &a, summary), ext_ref("b.io", &b, summary)]
            .into_iter()
            .collect();
        assert!(cat.set_remote(remote));
        let snap = cat.snapshot();
        let mut doc = json!({"paths": {}, "definitions": {}});
        merge_remote_v2(&snap, &mut doc);
        let defs = &doc["definitions"];
        let target = |r: &Value, g: &str| -> String {
            r.as_str()
                .and_then(|r| r.strip_prefix("#/definitions/"))
                .unwrap_or_else(|| panic!("{g}: not a definition ref: {r}"))
                .to_owned()
        };
        for (g, leaf, other, suffix) in [("a.io", "a", "b", ""), ("b.io", "b", "a", "_v2")] {
            let path_ref = &doc["paths"][format!("/apis/{g}/v1/widgets")]["get"]["responses"]["200"]
                ["schema"]["$ref"];
            let name = target(path_ref, g);
            assert_eq!(name, format!("{summary}{suffix}"), "{g}");
            let links = &defs[&name]["properties"];
            assert_eq!(links.as_object().map(Map::len), Some(N), "{g}");
            for link in 0..N {
                let mut r = links[format!("l{link:03}")]["$ref"].clone();
                for level in (0..=link).rev() {
                    let name = target(&r, g);
                    assert_eq!(name, format!("com.example.W{level:03}{suffix}"), "{g}");
                    let def = &defs[&name];
                    assert!(def.is_object(), "{g}: dangling {name}");
                    if level == 0 {
                        assert!(def["properties"][leaf].is_object(), "{g}: {def}");
                        assert!(def["properties"].get(other).is_none(), "{g}: {def}");
                    } else {
                        r = def["properties"]["inner"]["$ref"].clone();
                    }
                }
            }
        }
        assert!(defs.get("com.example.W000_v3").is_none());
        assert!(defs.get("com.example.Summary_v3").is_none());
    }

    /// Occupied suffixes of the R6 P1-8 regression: `Foo_v2 … Foo_v1001`.
    const OCCUPIED: usize = 1000;
    /// The `O(1)` work bound of renaming one definition (`N = 1, E = 0`).
    const FRESH_MAX_WORK: usize = 20;

    /// The distinct schema of the occupied `Foo_v{n}`.
    fn variant(n: usize) -> Value {
        json!({"type": "object", "description": format!("v{n}")})
    }

    /// `Foo` plus the [`OCCUPIED`] suffixes `Foo_v2 … Foo_v1001`.
    fn occupied_foo() -> Map<String, Value> {
        let mut dst = Map::new();
        dst.insert("Foo".into(), json!({"type": "string"}));
        for n in 2..=OCCUPIED + 1 {
            dst.insert(format!("Foo_v{n}"), variant(n));
        }
        dst
    }

    /// One extension definition `Foo` (`N = 1, E = 0`) of schema `v`.
    fn one_foo(v: Value) -> Map<String, Value> {
        let mut src = Map::new();
        src.insert("Foo".into(), v);
        src
    }

    /// The renames of `src` against an already-seeded `index` of `dst`
    /// with budget `budget`, asserting the `O(1)` work bound (fallback
    /// included) and that the fallback ran exactly when the budget is `0`.
    fn renames_in_constant_work(
        index: &DefIndex,
        dst: &Map<String, Value>,
        src: &Map<String, Value>,
        budget: Option<usize>,
    ) -> BTreeMap<String, String> {
        let (r, work) = definition_renames_within(index, dst, src, budget);
        assert_eq!(work.exhausted, budget == Some(0), "{budget:?}: {work:?}");
        assert_eq!(work.fallback > 0, budget == Some(0), "{budget:?}: {work:?}");
        assert!(work.total() <= FRESH_MAX_WORK, "{budget:?}: {work:?}");
        r
    }

    /// R6 P1-8 (Astra 6.2 R5): picking a fresh `_vN` name never probes the
    /// suffixes the document already holds. With `Foo` plus 1,000 occupied
    /// `Foo_v2 … Foo_v1001`, a single colliding `Foo` (`N = 1, E = 0`) is
    /// renamed to `Foo_v1002` in `O(1)` work — with the default budget and
    /// with budget `0` (the fresh-name fallback, whose work counts too).
    #[test]
    fn fresh_names_skip_occupied_suffixes_in_constant_work() {
        let dst = occupied_foo();
        let src = one_foo(json!({"type": "integer"}));
        // Seeded once per merge, outside any extension's `RenameWork`.
        let index = DefIndex::new(&dst);
        for budget in [None, Some(0)] {
            let r = renames_in_constant_work(&index, &dst, &src, budget);
            assert_eq!(r.len(), 1, "{budget:?}: {r:?}");
            assert_eq!(r["Foo"], "Foo_v1002", "{budget:?}");
            assert!(!dst.contains_key("Foo_v1002"));
        }
        // The extension's own names are never handed out either.
        let mut own = src;
        own.insert("Foo_v1002".into(), json!({"type": "boolean"}));
        for budget in [None, Some(0)] {
            let r = renames_in_constant_work(&index, &dst, &own, budget);
            assert_eq!(r.len(), 1, "{budget:?}: {r:?}");
            assert_eq!(r["Foo"], "Foo_v1003", "{budget:?}");
        }
        // An identical variant deep among them is still shared, in O(1).
        let same = one_foo(variant(500));
        let r = renames_in_constant_work(&index, &dst, &same, None);
        assert_eq!(r["Foo"], "Foo_v500");
    }

    /// R6/R7/R8 P1-8: sparse huge, saturated (`u64::MAX`) and over-long
    /// suffixes still yield an unused, short name in `O(1)` work: a suffix
    /// outside the free interval is never reached, and one of more than 20
    /// digits is a base of its own, so it can neither collide with nor be
    /// copied into a fresh name.
    #[test]
    fn fresh_names_after_sparse_and_saturated_suffixes() {
        let mut dst = occupied_foo();
        let src = one_foo(json!({"type": "integer"}));
        dst.insert("Foo_v999999".into(), variant(999_999));
        let index = DefIndex::new(&dst);
        for budget in [None, Some(0)] {
            let r = renames_in_constant_work(&index, &dst, &src, budget);
            assert_eq!(r["Foo"], "Foo_v1000000", "{budget:?}");
        }
        dst.insert(format!("Foo_v{}", u64::MAX), variant(0));
        dst.insert("Foo_v18446744073709551616".into(), variant(1));
        dst.insert("Foo_v99999999999999999999".into(), variant(2));
        let index = DefIndex::new(&dst);
        assert_eq!(index.free("Foo"), (1_000_000, u64::MAX));
        for budget in [None, Some(0)] {
            let r = renames_in_constant_work(&index, &dst, &src, budget);
            assert_eq!(r["Foo"], "Foo_v1000000", "{budget:?}");
            assert!(!dst.contains_key(&r["Foo"]));
        }
        // Only `Foo` and `Foo_v<u64::MAX>`: the larger side is below it.
        let mut dst = one_foo(json!({"type": "string"}));
        dst.insert(format!("Foo_v{}", u64::MAX), variant(0));
        let index = DefIndex::new(&dst);
        assert_eq!(index.free("Foo"), (2, u64::MAX));
        for budget in [None, Some(0)] {
            let r = renames_in_constant_work(&index, &dst, &src, budget);
            assert_eq!(r["Foo"], "Foo_v2", "{budget:?}");
        }
    }

    /// The renames of `src` against `dst` (indexed by `index`) with budget
    /// `budget`, asserting the strictly constant (`<= 10` units, fallback
    /// included) work of renaming one definition.
    fn renames_in_ten_units(
        index: &DefIndex,
        dst: &Map<String, Value>,
        src: &Map<String, Value>,
        budget: Option<usize>,
    ) -> (BTreeMap<String, String>, RenameWork) {
        let (r, work) = definition_renames_within(index, dst, src, budget);
        assert!(work.total() <= 10, "{budget:?}: {work:?}");
        assert!(work.used <= work.max, "{budget:?}: {work:?}");
        (r, work)
    }

    /// R7/R8 P1-8 (Astra 6.2 R6): `dst` holds `d = 50` nested saturated
    /// levels `Foo_v<MAX>`, `Foo_v<MAX>_v<MAX>`, … — a fresh name used to
    /// walk them (`d + 1` steps, charged after the walk). `u64::MAX` lies
    /// outside every free interval, so both the settling pass and the
    /// fallback allocate a guaranteed-unused short name with **no walk at
    /// all**, in at most 10 work units identical for every `d`, the
    /// allocation charged before it runs (a budget one unit short of it
    /// takes the fallback).
    #[test]
    fn fresh_names_skip_deeply_nested_saturated_suffixes_in_constant_work() {
        let max = u64::MAX;
        let nested = |d: usize| -> Map<String, Value> {
            let mut dst = Map::new();
            dst.insert("Foo".into(), json!({"type": "string"}));
            let mut name = "Foo".to_owned();
            for level in 0..d {
                name = format!("{name}_v{max}");
                dst.insert(name.clone(), variant(level));
            }
            dst
        };
        let src = one_foo(json!({"type": "integer"}));
        let fresh = "Foo_v2";
        let mut works: Vec<(Option<usize>, RenameWork)> = Vec::new();
        for d in [1, 50] {
            let dst = nested(d);
            assert_eq!(dst.len(), d + 1);
            let index = DefIndex::new(&dst);
            for budget in [None, Some(0)] {
                let (r, work) = renames_in_ten_units(&index, &dst, &src, budget);
                assert_eq!(
                    work.exhausted,
                    budget == Some(0),
                    "{d} {budget:?}: {work:?}"
                );
                assert_eq!(r.len(), 1, "{d} {budget:?}: {r:?}");
                assert_eq!(r["Foo"], fresh, "{d} {budget:?}");
                assert!(!dst.contains_key(fresh) && !src.contains_key(fresh));
                works.push((budget, work));
            }
            // A budget one unit short of the settling pass's allocation:
            // the allocation's charge is refused (before any lookup) and
            // the fallback — charged too — yields the same unused name.
            let (_, full) = renames_in_ten_units(&index, &dst, &src, None);
            let short = full.used - FRESH_NAME_WORK;
            let (r, work) = renames_in_ten_units(&index, &dst, &src, Some(short));
            assert!(work.exhausted && work.used == short, "{d}: {work:?}");
            assert!(work.fallback > FRESH_NAME_WORK, "{d}: {work:?}");
            assert_eq!(r["Foo"], fresh, "{d}");
            works.push((Some(short), work));

            // Directly: every level's own base allocates a short name below
            // `u64::MAX`, each in one step.
            let mut names = FreshNames::new(&index, &src);
            assert_eq!(names.alloc(0, "Foo").as_deref(), Some(fresh));
            assert_eq!(names.alloc(0, "Foo").as_deref(), Some("Foo_v3"));
            let deepest = ["Foo", &format!("_v{max}").repeat(d)].concat();
            assert!(dst.contains_key(&deepest), "{d}");
            let (base, _) = split_suffix(&deepest);
            let deep_src: Map<String, Value> = [(deepest.clone(), json!({}))].into_iter().collect();
            let deep = FreshNames::new(&index, &deep_src)
                .alloc(0, &deepest)
                .expect("definition 0");
            assert_eq!(deep, format!("{base}_v2"), "{d}");
            assert!(!dst.contains_key(&deep) && !src.contains_key(&deep));
        }
        // Independent of `d`: the same work at depth 1 and depth 50.
        let (shallow, deep) = works.split_at(works.len() / 2);
        for ((b1, w1), (b2, w2)) in shallow.iter().zip(deep) {
            assert_eq!(b1.is_none(), b2.is_none());
            assert_eq!(
                (w1.used, w1.fallback),
                (w2.used, w2.fallback),
                "{w1:?} vs {w2:?}"
            );
        }
    }

    /// R8 P1-8 (Astra 6.2 R7): `dst` holds `Foo`, `Foo_v2 … Foo_v100` and a
    /// `D = 50,000`-digit `Foo_v99…9`; an extension redefines all `R = 100`
    /// short names differently. Each fresh name used to copy the `D`-digit
    /// maximum (`Θ(R·D)` bytes); that name is now a base of its own, so
    /// every fresh name is at most 22 bytes past `Foo` (`O(R)` bytes in
    /// all), unused, distinct and allocated in `O(1)` work — with the
    /// default budget, with the fallback (budget `0`) and through the merge.
    #[test]
    fn fresh_names_never_copy_long_decimal_suffixes() {
        const D: usize = 50_000;
        const R: usize = 100;
        let max_name = "Foo".len() + FRESH_SUFFIX_MAX_BYTES;
        let long = format!("Foo_v{}", "9".repeat(D));
        let mut dst = one_foo(json!({"type": "string"}));
        let mut src = one_foo(json!({"type": "integer"}));
        for n in 2..=R {
            dst.insert(format!("Foo_v{n}"), variant(n));
            src.insert(
                format!("Foo_v{n}"),
                json!({"type": "integer", "format": format!("i{n}")}),
            );
        }
        dst.insert(long.clone(), variant(0));
        assert_eq!((dst.len(), src.len()), (R + 1, R));
        assert_eq!(split_suffix(&long), (long.as_str(), None));
        let index = DefIndex::new(&dst);
        assert_eq!(index.free("Foo"), (101, u64::MAX));
        for budget in [None, Some(0)] {
            let (r, work) = definition_renames_within(&index, &dst, &src, budget);
            assert_eq!(work.exhausted, budget == Some(0), "{budget:?}: {work:?}");
            // Constant work per definition, fresh names included.
            assert!(work.total() <= 16 * R, "{budget:?}: {work:?}");
            assert_eq!(r.len(), R, "{budget:?}: {r:?}");
            let distinct: HashSet<&String> = r.values().collect();
            assert_eq!(distinct.len(), R, "{budget:?}");
            let mut bytes = 0_usize;
            for (k, name) in &r {
                assert!(name.len() <= max_name, "{budget:?}: {k} -> {name}");
                assert!(!dst.contains_key(name) && !src.contains_key(name));
                assert_eq!(split_suffix(name).0, "Foo");
                bytes += name.len();
            }
            assert!(bytes <= R * max_name, "{budget:?}: {bytes}");
        }
        // Directly: `R` allocations, one step and `<= 22` bytes past the
        // base each.
        let mut names = FreshNames::new(&index, &src);
        let foo = src.keys().position(|k| k == "Foo").expect("Foo");
        let fresh: Vec<String> = (0..R).filter_map(|_| names.alloc(foo, "Foo")).collect();
        assert_eq!(fresh.first().map(String::as_str), Some("Foo_v101"));
        assert_eq!(fresh.last().map(String::as_str), Some("Foo_v200"));
        // Through the merge: the extension's path resolves to a short name.
        let cat = ApiCatalog::builtin();
        let remote: RemoteVersions = [ext_ref("a.io", &Value::Object(src), "Foo")]
            .into_iter()
            .collect();
        assert!(cat.set_remote(remote));
        let snap = cat.snapshot();
        let mut doc = json!({"paths": {}, "definitions": dst.clone()});
        merge_remote_v2(&snap, &mut doc);
        let defs = doc["definitions"].as_object().expect("definitions");
        assert_eq!(defs.len(), dst.len() + R);
        for k in defs.keys().filter(|k| !dst.contains_key(*k)) {
            assert!(k.len() <= max_name, "{k}");
        }
        let target =
            doc["paths"]["/apis/a.io/v1/widgets"]["get"]["responses"]["200"]["schema"]["$ref"]
                .as_str()
                .expect("$ref");
        let name = target.trim_start_matches("#/definitions/");
        assert_eq!(defs[name], json!({"type": "integer"}));
        assert!(name.len() <= max_name, "{name}");
    }

    /// R8 P1-8: 64 suffixes crafted to bisect `Foo`'s free interval each
    /// time (always at its midpoint) shrink it below `2^32` after ~32
    /// inserts; it is then refilled with a whole unoccupied block, so it
    /// never narrows below `2^32`, holds none of the suffixes, and fresh
    /// names stay unused, short and `O(1)` — skipping the extension's own
    /// suffixes inside it with no probe.
    #[test]
    fn fresh_names_survive_adversarial_bisection() {
        let mut dst = one_foo(json!({"type": "string"}));
        let mut index = DefIndex::new(&dst);
        for i in 0..64 {
            let (lo, hi) = index.free("Foo");
            assert!(hi - lo >= SUFFIX_BLOCK, "{i}: [{lo}, {hi})");
            let k = format!("Foo_v{}", lo + (hi - lo) / 2);
            let v = variant(i);
            index.insert(&k, &v);
            dst.insert(k, v);
        }
        assert_eq!(dst.len(), 65);
        assert!(index.free_by_base["Foo"].cursor > 0, "refilled");
        let rebuilt = DefIndex::new(&dst);
        for idx in [&index, &rebuilt] {
            let (lo, hi) = idx.free("Foo");
            assert!(hi - lo >= SUFFIX_BLOCK, "[{lo}, {hi})");
            for k in dst.keys() {
                if let (_, Some(n)) = split_suffix(k) {
                    assert!(!(lo..hi).contains(&n), "{k} in [{lo}, {hi})");
                }
            }
        }
        let src = one_foo(json!({"type": "integer"}));
        for budget in [None, Some(0)] {
            let r = renames_in_constant_work(&rebuilt, &dst, &src, budget);
            let name = &r["Foo"];
            assert!(!dst.contains_key(name), "{budget:?}: {name}");
            assert!(name.len() <= "Foo".len() + FRESH_SUFFIX_MAX_BYTES);
        }
        // The extension's own suffixes inside the interval are skipped.
        let (lo, _) = rebuilt.free("Foo");
        let mut own = src;
        for n in [lo, lo + 1, lo + 3] {
            own.insert(format!("Foo_v{n}"), json!({"type": "boolean"}));
        }
        let mut names = FreshNames::new(&rebuilt, &own);
        let foo = own.keys().position(|k| k == "Foo").expect("Foo");
        for n in [lo + 2, lo + 4, lo + 5] {
            assert_eq!(names.alloc(foo, "Foo"), Some(format!("Foo_v{n}")));
        }
    }

    /// R9 (Astra 6.2 R8): [`FreshNames`] holds no map — every base's run
    /// and each definition's run index are built by [`FreshNames::new`],
    /// so [`FreshNames::alloc`] never inserts, grows or rehashes: `runs`
    /// and `run_for_def` keep their length and capacity across any number
    /// of allocations, and definitions sharing a base share one run.
    #[test]
    fn fresh_names_alloc_never_grows_its_runs() {
        let mut src = one_foo(json!({"type": "integer"}));
        src.insert("Foo_v2".into(), json!({"type": "boolean"}));
        src.insert("Bar".into(), json!({"type": "string"}));
        src.insert("Baz_v7".into(), json!({"type": "number"}));
        let index = DefIndex::new(&Map::new());
        let mut names = FreshNames::new(&index, &src);
        assert_eq!(names.runs.len(), 3, "Foo, Bar, Baz");
        assert_eq!(names.run_for_def.len(), src.len());
        let pos = |k: &str| src.keys().position(|x| x == k).expect(k);
        let (foo, foo2) = (pos("Foo"), pos("Foo_v2"));
        assert_eq!(names.run_for_def.get(foo), names.run_for_def.get(foo2));
        let shape = |n: &FreshNames| {
            (
                n.runs.len(),
                n.runs.capacity(),
                n.run_for_def.len(),
                n.run_for_def.capacity(),
            )
        };
        let before = shape(&names);
        let defs: Vec<(usize, String)> = src.keys().cloned().enumerate().collect();
        for round in 0..1_000 {
            for (i, k) in &defs {
                let name = names.alloc(*i, k).expect("in range");
                assert!(!src.contains_key(&name), "{round}: {name}");
            }
            assert_eq!(shape(&names), before, "{round}");
        }
        // `Foo` and `Foo_v2` draw from one run (skipping the taken `2`).
        let mut one = FreshNames::new(&index, &src);
        assert_eq!(one.alloc(foo, "Foo").as_deref(), Some("Foo_v3"));
        assert_eq!(one.alloc(foo2, "Foo_v2").as_deref(), Some("Foo_v4"));
        assert_eq!(one.alloc(src.len(), "Foo"), None, "out of range");
    }

    /// R6 P1-8 through the merge: the index is seeded from the document's
    /// definitions, so the extension's path resolves to `Foo_v1002`.
    #[test]
    fn merge_seeds_fresh_names_from_occupied_suffixes() {
        let cat = ApiCatalog::builtin();
        let src = Value::Object(one_foo(json!({"type": "integer"})));
        let remote: RemoteVersions = [ext_ref("a.io", &src, "Foo")].into_iter().collect();
        assert!(cat.set_remote(remote));
        let snap = cat.snapshot();
        let mut doc = json!({"paths": {}, "definitions": occupied_foo()});
        merge_remote_v2(&snap, &mut doc);
        assert_eq!(
            doc["paths"]["/apis/a.io/v1/widgets"]["get"]["responses"]["200"]["schema"]["$ref"],
            "#/definitions/Foo_v1002"
        );
        let defs = &doc["definitions"];
        assert_eq!(defs["Foo_v1002"], json!({"type": "integer"}));
        assert_eq!(defs["Foo"], json!({"type": "string"}));
        assert_eq!(defs["Foo_v1001"], variant(1001));
        assert!(defs.get("Foo_v1003").is_none());
    }

    #[test]
    fn suffixes_split_into_base_and_number() {
        assert_eq!(split_suffix("Foo"), ("Foo", None));
        assert_eq!(split_suffix("Foo_v12"), ("Foo", Some(12)));
        assert_eq!(split_suffix("Foo_v2"), ("Foo", Some(2)));
        assert_eq!(split_suffix("Foo_v2_v3"), ("Foo_v2", Some(3)));
        // Not a suffix (below 2, leading zero, no digits, sign): own base.
        for k in ["Foo_v0", "Foo_v1", "Foo_v007", "Foo_v", "Foo_v+5", "Foo_vx"] {
            assert_eq!(split_suffix(k), (k, None), "{k}");
        }
        let max = format!("Foo_v{}", u64::MAX);
        assert_eq!(split_suffix(&max), ("Foo", Some(u64::MAX)));
        // Beyond `u64::MAX` (more than 20 digits, or 20 too large): own
        // base — never a suffix, never copied into a fresh name.
        for k in [
            "Foo_v18446744073709551616",
            "Foo_v99999999999999999999",
            "Foo_v99999999999999999999999999",
        ] {
            assert_eq!(split_suffix(k), (k, None), "{k}");
        }
        // Every fresh name splits back into its base and suffix, and is at
        // most 22 bytes longer than the base.
        for n in [2, 3, 1_000_000, u64::MAX - 1, u64::MAX] {
            let name = format!("Foo_v{n}");
            assert_eq!(split_suffix(&name), ("Foo", Some(n)));
            assert!(name.len() <= "Foo".len() + FRESH_SUFFIX_MAX_BYTES);
        }
        assert_eq!(format!("_v{}", u64::MAX).len(), FRESH_SUFFIX_MAX_BYTES);
        // Equal schemas fingerprint equally, whatever the key order.
        let a: Value = serde_json::from_str(r#"{"a": 1, "b": [true, null, "x"]}"#).expect("json");
        let b: Value = serde_json::from_str(r#"{"b": [true, null, "x"], "a": 1}"#).expect("json");
        assert_eq!(fingerprint(&a), fingerprint(&b));
        assert_ne!(
            fingerprint(&a),
            fingerprint(&json!({"a": 2, "b": [true, null, "x"]}))
        );
    }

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
        let v2: Value = serde_json::from_slice(&d.v2_json()).unwrap();
        assert_eq!(v2["swagger"], "2.0");
        assert!(!d.v2_protobuf().is_empty());
        let idx: Value = serde_json::from_slice(&d.v3.v3_index.body()).unwrap();
        let pb = d.v3_protobuf("apis/apps/v1").unwrap().unwrap();
        assert_eq!(
            pb,
            gnostic_v3::encode_document(
                &serde_json::from_slice::<Value>(&d.v3("apis/apps/v1").unwrap()).unwrap()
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
        // Served GA `storagemigration.k8s.io/v1` renders; its unserved beta
        // does not.
        assert!(d.v3("apis/storagemigration.k8s.io/v1").is_some());
        assert!(d.v3("apis/storagemigration.k8s.io/v1beta1").is_none());
        // Cached per snapshot.
        assert!(Arc::ptr_eq(&d, &docs(&snap).unwrap()));
    }
}
