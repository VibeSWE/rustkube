//! JSON bundle reader: one or more concatenated JSON documents, each an object, an
//! array of objects or a `List` (`kubectl get <types> -A -o json`). Every item is
//! mapped to the upstream etcd storage key it would have had (built-in resources via
//! the served registry, custom resources via the bundle's own
//! CustomResourceDefinitions), so bundles run through the same planner as snapshots.
//!
//! A bundle carries no MVCC history: an item's `metadata.resourceVersion` becomes
//! both its create and mod revision (version `1`); items without one get fresh
//! revisions above the bundle's head (the highest item or `List` collection
//! revision), in input order. A malformed revision, an unfinished `List` page or an
//! empty stream is refused, never imported as a complete keyspace.
//!
//! RC16FA-04-A: documents are parsed with [`Strict`], which refuses a duplicate key
//! anywhere (a second `continue` or `resourceVersion` must not silently replace the
//! first), and a `List` envelope is validated before its `items` are looked at.
//! RC16FA-04-C/D: a document is a `List` envelope only when its group and kind name a
//! list ([`Kinds`]: `List`, a built-in list kind or a bundled CRD's `listKind`), and a
//! sharded list (`metadata.shardInfo`) is refused like an unfinished page.

use std::collections::{BTreeMap, BTreeSet};

use rk_apiserver::registry::{self, ResourceDef};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::source::{Format, Source, SourceKv, SourceReject};
use super::{Error, ErrorKind};

fn str_at<'v>(v: &'v Value, path: &[&str]) -> &'v str {
    let mut cur = v;
    for p in path {
        match cur.get(p) {
            Some(n) => cur = n,
            None => return "",
        }
    }
    cur.as_str().unwrap_or_default()
}

fn split_api_version(av: &str) -> (&str, &str) {
    av.rsplit_once('/').unwrap_or(("", av))
}

#[cold]
#[inline(never)]
fn incomplete(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, format!("JSON bundle: {}", msg.into()))
}

/// A supplied `resourceVersion`: `Ok(None)` when absent or empty, `Ok(Some(rv))` for a
/// canonical positive decimal, an error for anything else (RC16FA-04: a malformed
/// revision is never silently replaced by a fresh one).
fn parse_rv(v: &Value, what: &dyn Fn() -> String) -> Result<Option<u64>, Error> {
    let raw = match v.get("metadata").and_then(|m| m.get("resourceVersion")) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.is_empty() => return Ok(None),
        Some(Value::String(s)) => s.as_str(),
        Some(other) => {
            return Err(incomplete(format!(
                "{}: metadata.resourceVersion {other} is not a string",
                what()
            )));
        }
    };
    let canonical = raw.bytes().all(|b| b.is_ascii_digit()) && !raw.starts_with('0');
    match raw.parse::<u64>() {
        Ok(rv) if canonical && rv > 0 => Ok(Some(rv)),
        _ => Err(incomplete(format!(
            "{}: malformed metadata.resourceVersion `{raw}`",
            what()
        ))),
    }
}

/// Describes an item for error messages.
fn describe(v: &Value) -> String {
    format!(
        "{} {} {}/{}",
        str_at(v, &["apiVersion"]),
        str_at(v, &["kind"]),
        str_at(v, &["metadata", "namespace"]),
        str_at(v, &["metadata", "name"])
    )
}

/// The flattened items plus the highest collection revision of any `List`.
struct Items {
    items: Vec<Value>,
    collection_rv: u64,
}

/// Flattens every document into its items. Fails closed (RC16FA-04) on a stream
/// without any document or object, on an unfinished `List` page (non-empty
/// `metadata.continue` or a positive `metadata.remainingItemCount`), on a malformed
/// list or item `resourceVersion`, and on an item newer than its `List`'s snapshot.
/// A JSON value parsed like [`Value`], except that an object with a repeated key is an
/// error instead of keeping the last occurrence.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(Value::Bool(v)))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(Value::Number(v.into())))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(Value::Number(v.into())))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
        Number::from_f64(v)
            .map(|n| Strict(Value::Number(n)))
            .ok_or_else(|| E::custom("a non-finite number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(Value::String(v.to_owned())))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
        Ok(Strict(Value::String(v)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }

    fn visit_none<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut v = Vec::new();
        while let Some(Strict(x)) = seq.next_element()? {
            v.push(x);
        }
        Ok(Strict(Value::Array(v)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut m = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if m.contains_key(&k) {
                return Err(de::Error::custom(format!(
                    "duplicate key `{k}` in one object (refused: one of the values would \
                     be silently dropped)"
                )));
            }
            let Strict(v) = map.next_value()?;
            m.insert(k, v);
        }
        Ok(Strict(Value::Object(m)))
    }
}

/// The flattened items and the bundle's [`Kinds`] (which also key its custom resources).
fn items(data: &[u8]) -> Result<(Items, Kinds), Error> {
    let mut out = Items {
        items: Vec::new(),
        collection_rv: 0,
    };
    let mut docs = Vec::new();
    for doc in serde_json::Deserializer::from_slice(data).into_iter::<Strict>() {
        let Strict(doc) =
            doc.map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
        docs.push(doc);
    }
    if docs.is_empty() {
        return Err(incomplete(
            "no JSON document (an empty or truncated export): nothing to import",
        ));
    }
    // Two passes (RC16FA-04-C): every bundled CRD's kinds are known before any
    // document is classified.
    let kinds = Kinds::collect(&docs)?;
    for doc in docs {
        flatten(doc, &kinds, &mut out, 0)?;
    }
    if out.items.is_empty() {
        return Err(incomplete(
            "no objects in any document (an empty or truncated export): nothing to import",
        ));
    }
    Ok((out, kinds))
}

/// Checks one `List`'s metadata; returns its collection revision. Fail-closed
/// (RC16FA-04-A): `metadata` must be an object (or absent), `continue` absent, null or
/// the empty string, `remainingItemCount` absent, null or the integer 0, and
/// `shardInfo` absent or null (RC16FA-04-D). Any other value, of any type, may mark one
/// page or one shard of the list and is refused rather than read as a complete
/// collection.
fn check_list(o: &serde_json::Map<String, Value>) -> Result<Option<u64>, Error> {
    let kind = o.get("kind").and_then(Value::as_str).unwrap_or_default();
    let meta = match o.get("metadata") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m),
        Some(other) => {
            return Err(incomplete(format!(
                "a {kind} has metadata {other}, not an object: its pagination state is unknown"
            )));
        }
    };
    match meta.and_then(|m| m.get("continue")) {
        None | Some(Value::Null) => {}
        Some(Value::String(c)) if c.is_empty() => {}
        Some(other) => {
            return Err(incomplete(format!(
                "a {kind} has metadata.continue {other}: it is one page of a paginated list, \
                 not the whole collection (export without --chunk-size limits, e.g. \
                 `kubectl get ... -o json --chunk-size=0`)"
            )));
        }
    }
    match meta.and_then(|m| m.get("remainingItemCount")) {
        None | Some(Value::Null) => {}
        Some(n) if n.as_u64() == Some(0) => {}
        Some(other) => {
            return Err(incomplete(format!(
                "a {kind} has metadata.remainingItemCount {other}: it is not the whole \
                 collection"
            )));
        }
    }
    // RC16FA-04-D: a sharded list (`ShardedListAndWatch`) marks an explicit subset of
    // the collection, whatever its pagination says.
    match meta.and_then(|m| m.get("shardInfo")) {
        None | Some(Value::Null) => {}
        Some(other) => {
            return Err(incomplete(format!(
                "a {kind} has metadata.shardInfo {other}: it holds one shard of the \
                 collection, not the whole collection (export without sharding)"
            )));
        }
    }
    let wrapped = Value::Object(o.clone());
    parse_rv(&wrapped, &|| format!("{kind} metadata"))
}

/// RC16FA-06-A / RC16FA-04-C / RC16FA-04-E: the built-in resources a migration
/// carries — one set for bundle keying, `List` classification and the planner's
/// fidelity checks: every served resource (`registry::ALL`) and every opt-in resource
/// outside it: CustomResourceDefinitions, the aggregation `APIService` and the
/// `resource.k8s.io/v1` (DRA) kinds. A DRA object is keyed only so the planner's DRA
/// gate rejects it (mandatory); its typed List is a List, so its pagination and shard
/// markers are checked. A bundle's own CRDs add to the set ([`Kinds`]).
pub fn migration_resources() -> impl Iterator<Item = &'static ResourceDef> + Clone {
    registry::ALL.iter().copied().chain([
        &registry::CUSTOMRESOURCEDEFINITIONS,
        &registry::APISERVICES,
        &registry::DEVICECLASSES,
        &registry::RESOURCECLAIMS,
        &registry::RESOURCECLAIMTEMPLATES,
        &registry::RESOURCESLICES,
        &registry::DEVICETAINTRULES,
    ])
}

/// The API group of the DRA resources: an item in it the bundle cannot key is a
/// mandatory reject (RC16FA-04-E), never one `--skip-rejects` drops.
const DRA_GROUP: &str = "resource.k8s.io";

/// RC16FA-06-B: why an item the bundle cannot key is a mandatory reject: a DRA item,
/// an identifiable APIService (its group, or kind `APIService` without an
/// apiVersion) — a registration is never dropped by `--skip-rejects` — or (F-329) a
/// CustomResourceDefinition in any `apiextensions.k8s.io` version.
fn mandatory_unkeyed(item: &Value) -> Option<&'static str> {
    let av = str_at(item, &["apiVersion"]);
    let group = split_api_version(av).0;
    if group == DRA_GROUP {
        return Some(super::dra::DRA_REJECT_MSG);
    }
    // F-329: a CustomResourceDefinition (its TypeMeta inherited from a typed list)
    // is never dropped unread: skipping it would drop all of its objects.
    if is_crd_item(item) {
        return Some(if av == rk_crd::API_VERSION {
            CRD_UNKEYED_REASON
        } else {
            CRD_VERSION_REASON
        });
    }
    let api_service = group == registry::APISERVICES.group
        || (av.is_empty() && str_at(item, &["kind"]) == registry::APISERVICES.kind);
    api_service.then_some(
        "an APIService registration that cannot be keyed is never dropped: fix its \
         metadata (a name, no namespace) in the source",
    )
}

/// Whether `item` claims to be a CustomResourceDefinition (any
/// `apiextensions.k8s.io` version).
fn is_crd_item(item: &Value) -> bool {
    item.get("kind").and_then(Value::as_str) == Some("CustomResourceDefinition")
        && item
            .get("apiVersion")
            .and_then(Value::as_str)
            .is_some_and(|av| av.starts_with("apiextensions.k8s.io/"))
}

/// Why an `apiextensions.k8s.io/v1` CustomResourceDefinition item that cannot be
/// keyed is a mandatory reject.
const CRD_UNKEYED_REASON: &str = "a CustomResourceDefinition that cannot be keyed is \
    never dropped (it would drop all of its objects): fix its metadata (a name, no \
    namespace) in the source";

/// Why a CustomResourceDefinition item in another version than
/// `apiextensions.k8s.io/v1` is refused. Upstream v1.37 serves CRDs only as `v1`
/// (`apiextensions-apiserver/pkg/apiserver/apiserver.go:150-159`), so
/// `kubectl get -o json` never prints another version and `kubectl apply` cannot
/// create one.
const CRD_VERSION_REASON: &str = "CustomResourceDefinition bundle items must be \
    apiextensions.k8s.io/v1, as upstream serves them; re-export the bundle with \
    `kubectl get customresourcedefinitions -o json`";

/// The `(group, kind)` of `o`.
fn group_kind(o: &Map<String, Value>) -> (&str, &str) {
    let av = o
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let kind = o.get("kind").and_then(Value::as_str).unwrap_or_default();
    (split_api_version(av).0, kind)
}

/// RC16FA-04-C: which `(group, kind)`s name a list and which an object, so a named
/// custom resource is never read as a `List` envelope because of its kind's name or an
/// `items` field. Lists are the generic `v1` `List`, the built-in registry's list kinds
/// and the collection (`listKind`) of every CustomResourceDefinition in the bundle
/// (collected first, from any document order); objects are the built-in kinds and the
/// bundled CRDs' kinds ([`migration_resources`] plus the bundle's CRDs, which also key
/// its custom resources).
///
/// RC16FA-04-I/J: ONE mapping, from each bundled collection `(group, listKind)` to the
/// resource its definition owns (kind, plural, scope), serves recognition, item typing
/// and keying. A collection whose definition resolves no resource is refused when a
/// document uses it; two definitions giving one collection, or one `(group, kind)`,
/// different resources are refused outright (no definition is picked over another).
#[derive(Default)]
struct Kinds {
    /// `(group, listKind)` → the owning resource of a bundled CRD.
    collections: BTreeMap<(String, String), Collection>,
    /// The first conflict between definitions.
    conflict: Option<String>,
}

/// The resource a bundled CustomResourceDefinition defines.
#[derive(Clone, PartialEq, Eq)]
struct CrdResource {
    kind: String,
    plural: String,
    namespaced: bool,
}

/// A bundled CRD's collection: the resource it holds, or why its definition resolves
/// none (no usable `spec.names.kind`, `spec.names.plural` or `spec.scope`).
#[derive(Clone, PartialEq, Eq)]
enum Collection {
    Resolved(CrdResource),
    Unresolved { kind: Option<String>, why: String },
}

impl Kinds {
    /// The collections of every bundled CRD; refused on a conflict between definitions.
    fn collect(docs: &[Value]) -> Result<Self, Error> {
        let mut k = Self::default();
        for d in docs {
            k.scan(d, 0, None);
        }
        if k.conflict.is_none() {
            k.conflict = k.destination_conflict();
        }
        match k.conflict.take() {
            Some(m) => Err(incomplete(m)),
            None => Ok(k),
        }
    }

    fn set_conflict(&mut self, m: String) {
        if self.conflict.is_none() {
            self.conflict = Some(m);
        }
    }

    /// Records the collection of the CustomResourceDefinition `v`. Its `listKind`
    /// defaults to `<kind>List`; without a usable kind or list kind no document can
    /// name its collection, except through a non-string list kind (refused as one that
    /// resolves nothing).
    fn define(&mut self, v: &Value) {
        let group = str_at(v, &["spec", "group"]);
        let names = v.get("spec").and_then(|s| s.get("names"));
        let field = |f: &str| {
            names
                .and_then(|n| n.get(f))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        let kind = field("kind");
        let explicit = names.and_then(|n| n.get("listKind"));
        let list = match explicit {
            Some(Value::String(l)) if !l.is_empty() => Some(l.clone()),
            _ => kind.map(|k| format!("{k}List")),
        };
        let Some(list) = list else {
            return;
        };
        let namespaced = match str_at(v, &["spec", "scope"]) {
            "Namespaced" => Some(true),
            "Cluster" => Some(false),
            _ => None,
        };
        let usable_list = matches!(explicit, None | Some(Value::Null | Value::String(_)));
        let entry = match (kind, field("plural"), namespaced, usable_list) {
            (Some(k), Some(p), Some(n), true) => Collection::Resolved(CrdResource {
                kind: k.to_owned(),
                plural: p.to_owned(),
                namespaced: n,
            }),
            _ => Collection::Unresolved {
                kind: kind.map(str::to_owned),
                why: format!(
                    "CustomResourceDefinition `{}` has no usable spec.names.kind, \
                     spec.names.plural, spec.names.listKind or spec.scope",
                    str_at(v, &["metadata", "name"])
                ),
            },
        };
        self.add(group, list, entry);
    }

    /// Adds collection `(group, list)`; refused when it is a built-in list kind or
    /// another definition gave it a different resource.
    fn add(&mut self, group: &str, list: String, entry: Collection) {
        if let Some(d) = migration_resources().find(|d| d.group == group && d.list_kind == list) {
            return self.set_conflict(format!(
                "collection kind `{list}` of group `{group}` is the built-in {} list, but a \
                 bundled CustomResourceDefinition also defines it: refusing to guess its \
                 item type",
                d.kind
            ));
        }
        let key = (group.to_owned(), list);
        match self.collections.get(&key) {
            Some(old) if *old != entry => {
                let m = format!(
                    "collection kind `{}` of group `{group}` is defined twice with different \
                     resources (bundled CustomResourceDefinitions): refusing to guess its \
                     item type",
                    key.1
                );
                self.set_conflict(m);
            }
            _ => {
                self.collections.insert(key, entry);
            }
        }
    }

    /// Two definitions giving one `(group, kind)` different destinations (plural or
    /// scope), whatever their list kinds or order — including a definition that
    /// resolves no destination at all.
    fn destination_conflict(&self) -> Option<String> {
        let mut seen: BTreeMap<(&str, &str), Option<&CrdResource>> = BTreeMap::new();
        for ((g, _), c) in &self.collections {
            let (kind, res) = match c {
                Collection::Resolved(r) => (r.kind.as_str(), Some(r)),
                Collection::Unresolved { kind: Some(k), .. } => (k.as_str(), None),
                Collection::Unresolved { kind: None, .. } => continue,
            };
            match seen.insert((g.as_str(), kind), res) {
                Some(old) if old != res => {
                    return Some(format!(
                        "kind `{kind}` of group `{g}` is defined by two bundled \
                         CustomResourceDefinitions with different plurals or scopes (one \
                         may be pending): refusing to guess where its objects belong"
                    ));
                }
                _ => {}
            }
        }
        None
    }

    /// The resource a bundled CRD defines for `(group, kind)`.
    fn resource(&self, group: &str, kind: &str) -> Option<&CrdResource> {
        self.collections.iter().find_map(|((g, _), c)| match c {
            Collection::Resolved(r) if g == group && r.kind == kind => Some(r),
            _ => None,
        })
    }

    /// RC16FA-04-F/G/I/J: the item type of the list envelope `o` — its `apiVersion` and
    /// the item kind of a built-in or opt-in list kind ([`typed_item`]) or of a bundled
    /// collection; `None` only for the generic `v1` `List` (heterogeneous). A
    /// collection whose definition resolves no resource is refused before its items
    /// are read.
    fn item_type(&self, o: &Map<String, Value>) -> Result<Option<(String, String)>, Error> {
        if let Some((av, kind)) = typed_item(o) {
            return Ok(Some((av.to_owned(), kind.to_owned())));
        }
        let (g, k) = group_kind(o);
        match self.collections.get(&(g.to_owned(), k.to_owned())) {
            Some(Collection::Resolved(r)) => {
                let av = o
                    .get("apiVersion")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                Ok(Some((av.to_owned(), r.kind.clone())))
            }
            Some(Collection::Unresolved { why, .. }) => Err(incomplete(format!(
                "a {k} of group `{g}` is the collection of a definition that resolves no \
                 resource ({why}): refusing the list"
            ))),
            None if g.is_empty() && k == "List" => Ok(None),
            None => Err(incomplete(format!(
                "a {k} of group `{g}` is not a list kind this bundle resolves: refusing it"
            ))),
        }
    }

    /// Records the CRDs in `v`, descending into arrays and built-in `List`s (the only
    /// envelopes a CRD can be listed in); `inherited` is the item type of the typed
    /// list `v` is an item of (RC16FA-04-F: its items may omit their TypeMeta).
    fn scan(&mut self, v: &Value, depth: usize, inherited: Option<(&str, &str)>) {
        if depth > MAX_NESTING {
            return;
        }
        match v {
            Value::Array(a) => a.iter().for_each(|d| self.scan(d, depth + 1, None)),
            Value::Object(o) => {
                let av = match (str_at(v, &["apiVersion"]), inherited) {
                    ("", Some((a, _))) => a,
                    (got, _) => got,
                };
                let kind = match (str_at(v, &["kind"]), inherited) {
                    ("", Some((_, k))) => k,
                    (got, _) => got,
                };
                if kind == "CustomResourceDefinition" && av == "apiextensions.k8s.io/v1" {
                    self.define(v);
                }
                let typed = typed_item(o);
                let builtin_list = group_kind(o).1 == "List" || typed.is_some();
                if let (true, Some(Value::Array(a))) = (builtin_list, o.get("items")) {
                    a.iter().for_each(|d| self.scan(d, depth + 1, typed));
                }
            }
            _ => {}
        }
    }

    /// Whether `o` is a list envelope; a `(group, kind)` that names both a list and an
    /// object is refused (no guess), and so is a `List` outside the core group (only
    /// the generic `v1` `List` is heterogeneous).
    fn is_list(&self, o: &Map<String, Value>) -> Result<bool, Error> {
        let (g, k) = group_kind(o);
        let collection = self.collections.contains_key(&(g.to_owned(), k.to_owned()));
        if k == "List" && !g.is_empty() && !collection {
            return Err(incomplete(format!(
                "a List of group `{g}` is not the generic v1 List: refusing to guess its \
                 item types"
            )));
        }
        let list = k == "List"
            || migration_resources().any(|d| d.group == g && d.list_kind == k)
            || collection;
        let object = migration_resources().any(|d| d.group == g && d.kind == k)
            || self.resource(g, k).is_some();
        if list && object {
            return Err(incomplete(format!(
                "kind `{k}` of group `{g}` names both a list and an object kind (built-in or \
                 bundled CustomResourceDefinitions): refusing to guess which this document is"
            )));
        }
        Ok(list)
    }
}

/// RC16FA-04-F: the item type of a typed list the migration resource set resolves —
/// the list's `apiVersion` and its resource's kind; `None` for a generic `List`
/// (heterogeneous) and anything else.
fn typed_item(o: &Map<String, Value>) -> Option<(&str, &'static str)> {
    let (g, k) = group_kind(o);
    if k == "List" {
        return None;
    }
    let av = o
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    migration_resources()
        .find(|d| d.group == g && d.list_kind == k)
        .map(|d| (av, d.kind))
}

/// RC16FA-04-F: an item of a typed list carries the list's item type. Kubernetes
/// lets a typed list's items omit `apiVersion` and `kind`; an omitted (absent, null
/// or empty) field is filled from the list, and a conflicting one is refused.
/// RC16FA-04-H: every item of a typed list is an object (upstream decodes each entry
/// as one); anything else, an array included, is refused before any defaulting.
fn with_item_type(mut d: Value, list_kind: &str, av: &str, kind: &str) -> Result<Value, Error> {
    let m = match &mut d {
        Value::Object(m) => m,
        other => {
            let what = match other {
                Value::Array(_) => "an array",
                Value::Null => "null",
                _ => "a scalar",
            };
            return Err(incomplete(format!(
                "an item of a {list_kind} is {what}, not an object: refusing the list"
            )));
        }
    };
    for (field, want) in [("apiVersion", av), ("kind", kind)] {
        let got = m.get(field);
        let omitted = match got {
            None | Some(Value::Null) => true,
            Some(Value::String(g)) => g.is_empty(),
            Some(_) => false,
        };
        if omitted {
            m.insert(field.to_owned(), Value::String(want.to_owned()));
        } else if got.and_then(Value::as_str) != Some(want) {
            return Err(incomplete(format!(
                "an item of a {list_kind} has {field} {}, but the list holds `{want}`: \
                 refusing to guess its type",
                got.map_or_else(String::new, Value::to_string)
            )));
        }
    }
    Ok(d)
}

/// The deepest nesting of arrays and Lists a bundle may use.
const MAX_NESTING: usize = 4;

fn flatten(doc: Value, kinds: &Kinds, out: &mut Items, depth: usize) -> Result<(), Error> {
    if depth > MAX_NESTING {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "JSON bundle: lists nested too deeply",
        ));
    }
    match doc {
        Value::Array(a) => {
            for d in a {
                flatten(d, kinds, out, depth + 1)?;
            }
        }
        Value::Object(o) if !kinds.is_list(&o)? => {
            // RC16FA-04-E: an unnamed document of a kind the bundle does not resolve may
            // be a list envelope (an unbundled CRD's or a newer opt-in's list kind): its
            // pagination and shard markers are refused like a List's, before it becomes
            // one source reject that `--skip-rejects` could drop.
            let named = o
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|n| !n.is_empty());
            if !named {
                check_list(&o)?;
            }
            out.items.push(Value::Object(o));
        }
        Value::Object(mut o) => {
            // The envelope's metadata first, whatever `items` holds (RC16FA-04-A).
            let list_rv = check_list(&o)?;
            let typed = kinds.item_type(&o)?;
            let list_kind = group_kind(&o).1.to_owned();
            let a = match o.remove("items") {
                Some(Value::Array(a)) => a,
                // A nullable field (ListMeta's `items`): an empty, complete page.
                Some(Value::Null) => Vec::new(),
                other => {
                    return Err(incomplete(format!(
                        "a {} envelope has {} instead of an `items` array",
                        o.get("kind").and_then(Value::as_str).unwrap_or_default(),
                        other.map_or_else(|| "no items".to_owned(), |v| format!("items {v}"))
                    )));
                }
            };
            if let Some(l) = list_rv {
                out.collection_rv = out.collection_rv.max(l);
            }
            for d in a {
                let d = match &typed {
                    Some((av, kind)) => with_item_type(d, &list_kind, av, kind)?,
                    None => d,
                };
                if let Some(l) = list_rv {
                    let item_rv = parse_rv(&d, &|| describe(&d))?;
                    if item_rv.is_some_and(|r| r > l) {
                        return Err(incomplete(format!(
                            "{}: resourceVersion is above its list's collection \
                             resourceVersion {l} (inconsistent export)",
                            describe(&d)
                        )));
                    }
                }
                flatten(d, kinds, out, depth + 1)?;
            }
        }
        _ => {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "JSON bundle: top-level values must be objects or arrays",
            ));
        }
    }
    Ok(())
}

fn builtin(api_version: &str, kind: &str) -> Option<&'static ResourceDef> {
    // `kubectl get hpa -o json` prints upstream's `autoscaling/v2` (its storage and
    // preferred version); the planner converts it to the served `autoscaling/v1`.
    if api_version == rk_api_autoscaling::API_VERSION_V2
        && kind == registry::HORIZONTALPODAUTOSCALERS.kind
    {
        return Some(&registry::HORIZONTALPODAUTOSCALERS);
    }
    // Upstream v1.37 stores ClusterTrustBundle as `certificates.k8s.io/v1beta1`;
    // the planner converts it to the served `certificates.k8s.io/v1`.
    if api_version == super::ctb::API_VERSION_V1BETA1 && kind == registry::CLUSTERTRUSTBUNDLES.kind
    {
        return Some(&registry::CLUSTERTRUSTBUNDLES);
    }
    migration_resources().find(|d| d.kind == kind && d.api_version() == api_version)
}

/// The upstream storage key of `item`.
fn key_of(item: &Value, kinds: &Kinds) -> Result<String, String> {
    let av = str_at(item, &["apiVersion"]);
    let kind = str_at(item, &["kind"]);
    let name = str_at(item, &["metadata", "name"]);
    let ns = str_at(item, &["metadata", "namespace"]);
    if name.is_empty() || kind.is_empty() || av.is_empty() {
        return Err("item without apiVersion, kind or metadata.name".to_owned());
    }
    if let Some(def) = builtin(av, kind) {
        if def.namespaced == ns.is_empty() {
            return Err(format!(
                "{kind} `{name}`: metadata.namespace does not match the resource scope"
            ));
        }
        return Ok(def.key(ns, name));
    }
    let (group, _) = split_api_version(av);
    let Some(CrdResource {
        plural, namespaced, ..
    }) = kinds.resource(group, kind)
    else {
        return Err(format!(
            "no served built-in resource or bundled CustomResourceDefinition for {av} {kind}"
        ));
    };
    if *namespaced == ns.is_empty() {
        return Err(format!(
            "{kind} `{name}`: metadata.namespace does not match the CRD scope"
        ));
    }
    Ok(if *namespaced {
        format!("/registry/{group}/{plural}/{ns}/{name}")
    } else {
        format!("/registry/{group}/{plural}/{name}")
    })
}

/// Reads a JSON bundle into upstream-keyed source entries.
pub fn read_bundle(data: &[u8]) -> Result<Source, Error> {
    let (
        Items {
            items,
            collection_rv,
        },
        kinds,
    ) = items(data)?;
    let mut kvs: BTreeMap<String, SourceKv> = BTreeMap::new();
    let mut conflicting: BTreeSet<String> = BTreeSet::new();
    let mut rejects = Vec::new();
    let mut unversioned = Vec::new();
    let mut head: u64 = 0;
    for mut item in items {
        let key = match key_of(&item, &kinds) {
            Ok(k) => k,
            Err(reason) => {
                let why = mandatory_unkeyed(&item);
                rejects.push(SourceReject {
                    key: describe(&item),
                    reason: match why {
                        Some(w) => format!("{reason}: {w}"),
                        None => reason,
                    },
                    mandatory: why.is_some(),
                });
                continue;
            }
        };
        let rv = parse_rv(&item, &|| describe(&item))?;
        if let Some(m) = item.get_mut("metadata").and_then(Value::as_object_mut) {
            m.remove("resourceVersion");
        }
        let value = serde_json::to_vec(&item)
            .map_err(|e| Error::new(ErrorKind::Io, format!("encode bundle item: {e}")))?;
        // RC16FA-06-B: two different values for one APIService key (a managed local
        // registration and a remote takeover of its name) are a mandatory reject, and
        // neither value is kept, so no document order skips the remote one.
        let api_service = key.starts_with(registry::APISERVICES.prefix);
        let conflict = conflicting.contains(&key)
            || (api_service && kvs.get(&key).is_some_and(|first| first.value != value));
        if conflict {
            kvs.remove(&key);
            conflicting.insert(key.clone());
            rejects.push(SourceReject {
                key,
                reason: "conflicting APIService documents for one name (e.g. a managed local \
                         registration and a remote one): neither is imported or skipped; keep \
                         only the intended registration in the source"
                    .to_owned(),
                mandatory: true,
            });
            continue;
        }
        if kvs.contains_key(&key) {
            // F-329: a duplicate CRD is never dropped unread either.
            let mandatory = key.starts_with(rk_crd::CRD_PREFIX);
            rejects.push(SourceReject {
                key,
                reason: "duplicate object in the bundle".to_owned(),
                mandatory,
            });
            continue;
        }
        let rev = rv.unwrap_or(0);
        head = head.max(rev);
        if rv.is_none() {
            unversioned.push(key.clone());
        }
        kvs.insert(
            key.clone(),
            SourceKv {
                key: key.into_bytes(),
                value,
                create_rev: rev,
                mod_rev: rev,
                version: 1,
                lease: 0,
            },
        );
    }
    // The collection revision of a complete List is its snapshot's head, which can be
    // above every surviving item (deletions after the newest write).
    head = head.max(collection_rv);
    for key in unversioned {
        head = head.checked_add(1).ok_or_else(|| {
            incomplete(
                "JSON bundle: no revision is left for an object without metadata.resourceVersion \
                 (the collection resourceVersion is at the end of the revision space)",
            )
        })?;
        if let Some(kv) = kvs.get_mut(&key) {
            kv.create_rev = head;
            kv.mod_rev = head;
        }
    }
    Ok(Source {
        format: Format::Bundle,
        kvs: kvs.into_values().collect(),
        head_rev: head,
        compacted_rev: 0,
        rejects,
        notes: Vec::new(),
    })
}
