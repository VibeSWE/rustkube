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

/// `(group, kind)` → `(plural, namespaced)` of the bundle's CRDs.
type CrdKinds = BTreeMap<(String, String), (String, bool)>;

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
    // RC16FA-06-A: typed built-in lists first give their items the TypeMeta
    // upstream omits there, so the passes below see every item's kind.
    for d in &mut docs {
        fill_list_items_type_meta(d, 0)?;
    }
    // Two passes (RC16FA-04-C): every bundled CRD's kinds are known before any
    // document is classified.
    let kinds = Kinds::collect(&docs);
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

/// `(group, kind)` pairs.
type GroupKinds = BTreeSet<(String, String)>;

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
/// `items` field. Lists are `List`, the built-in registry's list kinds and the
/// `listKind` of every CustomResourceDefinition in the bundle (collected first, from
/// any document order); objects are the built-in kinds and the bundled CRDs' kinds
/// ([`migration_resources`] plus the bundle's CRDs, which also key its custom
/// resources).
#[derive(Default)]
struct Kinds {
    crds: CrdKinds,
    crd_lists: GroupKinds,
}

impl Kinds {
    fn collect(docs: &[Value]) -> Self {
        let mut k = Self::default();
        for d in docs {
            k.scan(d, 0);
        }
        k
    }

    /// Records the CRDs in `v`, descending into arrays and built-in `List`s (the only
    /// envelopes a CRD can be listed in).
    fn scan(&mut self, v: &Value, depth: usize) {
        if depth > MAX_NESTING {
            return;
        }
        match v {
            Value::Array(a) => a.iter().for_each(|d| self.scan(d, depth + 1)),
            Value::Object(o) => {
                if str_at(v, &["kind"]) == "CustomResourceDefinition"
                    && str_at(v, &["apiVersion"]) == "apiextensions.k8s.io/v1"
                {
                    let group = str_at(v, &["spec", "group"]).to_owned();
                    let kind = str_at(v, &["spec", "names", "kind"]).to_owned();
                    let list = match str_at(v, &["spec", "names", "listKind"]) {
                        "" => format!("{kind}List"),
                        l => l.to_owned(),
                    };
                    let plural = str_at(v, &["spec", "names", "plural"]).to_owned();
                    let namespaced = str_at(v, &["spec", "scope"]) == "Namespaced";
                    self.crd_lists.insert((group.clone(), list));
                    self.crds.insert((group, kind), (plural, namespaced));
                }
                let (g, k) = group_kind(o);
                let builtin_list =
                    k == "List" || migration_resources().any(|d| d.group == g && d.list_kind == k);
                if let (true, Some(Value::Array(a))) = (builtin_list, o.get("items")) {
                    a.iter().for_each(|d| self.scan(d, depth + 1));
                }
            }
            _ => {}
        }
    }

    /// Whether `o` is a list envelope; a `(group, kind)` that names both a list and an
    /// object is refused (no guess).
    fn is_list(&self, o: &Map<String, Value>) -> Result<bool, Error> {
        let (g, k) = group_kind(o);
        let key = (g.to_owned(), k.to_owned());
        let list = k == "List"
            || migration_resources().any(|d| d.group == g && d.list_kind == k)
            || self.crd_lists.contains(&key);
        let object = migration_resources().any(|d| d.group == g && d.kind == k)
            || self.crds.contains_key(&key);
        if list && object {
            return Err(incomplete(format!(
                "kind `{k}` of group `{g}` names both a list and an object kind (built-in or \
                 bundled CustomResourceDefinitions): refusing to guess which this document is"
            )));
        }
        Ok(list)
    }
}

/// The deepest nesting of arrays and Lists a bundle may use.
const MAX_NESTING: usize = 4;

/// RC16FA-06-A: upstream serializes a typed list (`APIServiceList`,
/// `PodList`, ...) without `apiVersion` / `kind` on its items. When the
/// envelope names exactly one built-in kind ([`migration_resources`]), each
/// item without them takes the envelope's `apiVersion` and that kind; an
/// item whose own `apiVersion` or `kind` contradicts its list is refused
/// (never guessed). Generic `List`s and arrays are descended into; a list
/// kind several built-ins share is left as is.
fn fill_list_items_type_meta(doc: &mut Value, depth: usize) -> Result<(), Error> {
    if depth > MAX_NESTING {
        return Ok(()); // `flatten` refuses the nesting.
    }
    let o = match doc {
        Value::Object(o) => o,
        Value::Array(a) => {
            for d in a {
                fill_list_items_type_meta(d, depth + 1)?;
            }
            return Ok(());
        }
        _ => return Ok(()),
    };
    let av = o
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let (g, k) = group_kind(o);
    let (g, k) = (g.to_owned(), k.to_owned());
    let Some(Value::Array(items)) = o.get_mut("items") else {
        return Ok(());
    };
    if k == "List" {
        for d in items {
            fill_list_items_type_meta(d, depth + 1)?;
        }
        return Ok(());
    }
    let mut defs = migration_resources().filter(|d| d.group == g && d.list_kind == k);
    let (Some(def), None) = (defs.next(), defs.next()) else {
        return Ok(());
    };
    for item in items.iter_mut().filter_map(Value::as_object_mut) {
        for (field, want) in [("apiVersion", av.as_str()), ("kind", def.kind)] {
            let have = item.get(field);
            if have.is_none_or(|h| h.as_str() == Some("")) {
                item.insert(field.to_owned(), Value::String(want.to_owned()));
            } else if let Some(have) = have.filter(|h| h.as_str() != Some(want)) {
                let name = item
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                return Err(incomplete(format!(
                    "item `{name}` of a {av} {k} has {field} {have}, not its list's {want:?}: \
                     refusing to guess its type"
                )));
            }
        }
    }
    Ok(())
}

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
    let Some((plural, namespaced)) = kinds.crds.get(&(group.to_owned(), kind.to_owned())) else {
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
    let mut rejects = Vec::new();
    let mut unversioned = Vec::new();
    let mut head: u64 = 0;
    for mut item in items {
        let key = match key_of(&item, &kinds) {
            Ok(k) => k,
            Err(reason) => {
                let dra = split_api_version(str_at(&item, &["apiVersion"])).0 == DRA_GROUP;
                rejects.push(SourceReject {
                    key: describe(&item),
                    reason: if dra {
                        format!("{reason}: {}", super::dra::DRA_REJECT_MSG)
                    } else {
                        reason
                    },
                    mandatory: dra,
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
        if kvs.contains_key(&key) {
            rejects.push(SourceReject {
                key,
                reason: "duplicate object in the bundle".to_owned(),
                mandatory: false,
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
