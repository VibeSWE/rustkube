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
/// CustomResourceDefinition in any `apiextensions.k8s.io` version, as the name table
/// owns it ([`Kinds::is_crd`]).
fn mandatory_unkeyed(item: &Value, kinds: &Kinds) -> Option<&'static str> {
    let av = str_at(item, &["apiVersion"]);
    let group = split_api_version(av).0;
    if group == DRA_GROUP {
        return Some(super::dra::DRA_REJECT_MSG);
    }
    // F-329: a CustomResourceDefinition (its TypeMeta inherited from a typed list)
    // is never dropped unread: skipping it would drop all of its objects.
    if kinds.is_crd(group, str_at(item, &["kind"])) {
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

/// RC16FA-04-C/I..O: the bundle's NAME TABLE, built before any document is flattened.
/// Every `(group, name)` a document can carry as its kind has exactly one owner and
/// role: a built-in item or list kind ([`migration_resources`]), the generic `v1`
/// `List`, or an item or list kind of one bundled CustomResourceDefinition (its
/// `spec.names.kind` / `listKind` and `status.acceptedNames.kind` / `listKind`). Two
/// owners or roles for one `(group, name)` — CRD against CRD, CRD against a built-in,
/// a kind against a list kind — are refused (corrupt), whatever the document order
/// and whether or not a definition resolves; one CRD claiming a name through both its
/// spec and its accepted names is one claim. Classifying a document, typing a list's
/// items and keying an object are each one lookup in this table.
#[derive(Default)]
struct Kinds {
    /// `(group, name)` → its owner and role.
    names: BTreeMap<(String, String), Owner>,
    /// The bundled CRDs, by [`Owner::CrdItem`] / [`Owner::CrdList`] index.
    crds: Vec<Crd>,
}

/// The owner and role of a `(group, name)` of the [`Kinds`] table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Owner {
    /// A built-in (served or opt-in) object kind.
    BuiltinItem,
    /// A built-in list kind, holding items of this kind.
    BuiltinList(&'static str),
    /// The generic `v1` `List` (heterogeneous; only with the exact apiVersion `v1`).
    GenericList,
    /// An item kind of bundled CRD `n`.
    CrdItem(usize),
    /// A list kind of bundled CRD `n`.
    CrdList(usize),
}

/// A bundled CustomResourceDefinition, by identity (`metadata.name`).
struct Crd {
    id: String,
    group: String,
    /// Every item kind it claims (`spec.names.kind`, `status.acceptedNames.kind`): the
    /// names the table guards against collisions.
    item_names: BTreeSet<String>,
    /// Every list kind it claims (`spec.names.listKind`, inferred as `<kind>List` when
    /// absent or malformed, and `status.acceptedNames.listKind`).
    list_names: BTreeSet<String>,
    /// RC16FA-04-R: the ONE kind its objects carry — the accepted kind when populated
    /// (what upstream serves and the planner compiles), else the spec's (a pending
    /// definition).
    item_kind: String,
    /// Its served or stored versions.
    versions: BTreeSet<String>,
    /// Where its objects are stored, when the definition resolves one: `(plural,
    /// namespaced)` — `spec.names.plural` (the planner's storage prefix) and
    /// `spec.scope`. Unresolved when a required field is missing or any name or scope
    /// field is malformed.
    resource: Result<(String, bool), String>,
}

/// How a document is read ([`Kinds::classify`]).
enum Class {
    /// One object.
    Object,
    /// The generic `v1` `List`: heterogeneous items.
    Generic,
    /// A typed list: its items take `av` and `kind` when they omit them.
    Typed { av: String, kind: String },
}

/// RC16FA-04-Q: a CRD name or scope field.
#[derive(Clone, Copy)]
enum Field<'v> {
    /// Missing or null (or an empty optional field).
    Absent,
    /// A non-empty string.
    Str(&'v str),
    /// Any other JSON type, or an empty string where a value is required.
    Malformed,
}

impl<'v> Field<'v> {
    /// The field at `path` of `v`.
    fn at(v: &'v Value, path: &[&str], required: bool) -> Self {
        match path.iter().try_fold(v, |cur, p| cur.get(p)) {
            None | Some(Value::Null) => Self::Absent,
            Some(Value::String(s)) if !s.is_empty() => Self::Str(s),
            Some(Value::String(_)) if !required => Self::Absent,
            Some(_) => Self::Malformed,
        }
    }

    const fn str(self) -> Option<&'v str> {
        match self {
            Self::Str(s) => Some(s),
            Self::Absent | Self::Malformed => None,
        }
    }
}

/// The non-empty string at `path`, if any.
fn name_at<'v>(v: &'v Value, path: &[&str]) -> Option<&'v str> {
    Some(str_at(v, path)).filter(|s| !s.is_empty())
}

impl Crd {
    /// The definition `v` (the `n`-th unnamed one when it has no name).
    fn of(v: &Value, n: usize) -> Self {
        let id = name_at(v, &["metadata", "name"]).map_or_else(|| format!("#{n}"), str::to_owned);
        let group = str_at(v, &["spec", "group"]).to_owned();
        let names = |f: &str, required: bool| Field::at(v, &["spec", "names", f], required);
        let accepted = |f: &str| Field::at(v, &["status", "acceptedNames", f], false);
        let (spec_kind, spec_list) = (names("kind", true), names("listKind", false));
        let (spec_plural, scope) = (
            names("plural", true),
            Field::at(v, &["spec", "scope"], true),
        );
        let (accepted_kind, accepted_list) = (accepted("kind"), accepted("listKind"));
        let namespaced = match scope.str() {
            Some("Namespaced") => Some(true),
            Some("Cluster") => Some(false),
            _ => None,
        };
        let fields = [
            spec_kind,
            spec_list,
            spec_plural,
            names("singular", false),
            scope,
            accepted_kind,
            accepted_list,
            accepted("plural"),
            accepted("singular"),
        ];
        let malformed = fields.iter().any(|f| matches!(f, Field::Malformed))
            || (scope.str().is_some() && namespaced.is_none());
        let item_names: BTreeSet<String> = [spec_kind.str(), accepted_kind.str()]
            .into_iter()
            .flatten()
            .map(str::to_owned)
            .collect();
        let inferred_list = spec_list
            .str()
            .map(str::to_owned)
            .or_else(|| spec_kind.str().map(|k| format!("{k}List")));
        let list_names = [inferred_list, accepted_list.str().map(str::to_owned)]
            .into_iter()
            .flatten()
            .collect();
        let mut versions: BTreeSet<String> = BTreeSet::new();
        for ver in v
            .pointer("/spec/versions")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let on = |f: &str| ver.get(f) == Some(&Value::Bool(true));
            if on("served") || on("storage") {
                versions.extend(name_at(ver, &["name"]).map(str::to_owned));
            }
        }
        for s in v
            .pointer("/status/storedVersions")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            versions.extend(s.as_str().filter(|s| !s.is_empty()).map(str::to_owned));
        }
        let resource = match (
            malformed || group.is_empty() || versions.is_empty(),
            spec_kind.str(),
            spec_plural.str(),
            namespaced,
        ) {
            (false, Some(_), Some(p), Some(ns)) => Ok((p.to_owned(), ns)),
            _ => Err(format!(
                "CustomResourceDefinition `{id}` has a missing or malformed spec.group, \
                 spec.names / status.acceptedNames field or spec.scope, or no served or stored \
                 version"
            )),
        };
        Self {
            item_kind: accepted_kind
                .str()
                .or(spec_kind.str())
                .unwrap_or_default()
                .to_owned(),
            id,
            group,
            item_names,
            list_names,
            versions,
            resource,
        }
    }
}

/// RC16FA-04-P: a definition document as its identity is compared — the whole parsed
/// document, with only the TypeMeta a typed `CustomResourceDefinitionList` supplies
/// filled in (JSON value equality ignores key order).
fn crd_document(v: &Value) -> Value {
    let mut d = v.clone();
    if let Some(m) = d.as_object_mut() {
        for (field, want) in [
            ("apiVersion", "apiextensions.k8s.io/v1"),
            ("kind", "CustomResourceDefinition"),
        ] {
            let omitted = match m.get(field) {
                None | Some(Value::Null) => true,
                Some(Value::String(s)) => s.is_empty(),
                Some(_) => false,
            };
            if omitted {
                m.insert(field.to_owned(), Value::from(want));
            }
        }
    }
    d
}

impl Kinds {
    /// The built-in names only: the generic `List` and [`migration_resources`].
    fn builtin() -> Self {
        let mut k = Self::default();
        k.names
            .insert((String::new(), "List".to_owned()), Owner::GenericList);
        for d in migration_resources() {
            k.names
                .insert((d.group.to_owned(), d.kind.to_owned()), Owner::BuiltinItem);
            k.names.insert(
                (d.group.to_owned(), d.list_kind.to_owned()),
                Owner::BuiltinList(d.kind),
            );
        }
        k
    }

    /// The name table of `docs`: the built-in names, then every bundled CRD's (found
    /// through the built-in names alone: a definition is listed only in the generic
    /// `List` or a `CustomResourceDefinitionList`).
    fn collect(docs: &[Value]) -> Result<Self, Error> {
        let builtin = Self::builtin();
        let mut found = Vec::new();
        for d in docs {
            builtin.scan(d, 0, None, &mut found);
        }
        let mut k = builtin;
        let mut seen: BTreeMap<String, Value> = BTreeMap::new();
        for (n, v) in found.iter().enumerate() {
            let crd = Crd::of(v, n);
            let doc = crd_document(v);
            match seen.get(&crd.id) {
                Some(first) if *first == doc => {}
                Some(_) => {
                    return Err(incomplete(format!(
                        "CustomResourceDefinition `{}` appears twice with different content: \
                         refusing to guess which definition the objects follow",
                        crd.id
                    )));
                }
                None => {
                    seen.insert(crd.id.clone(), doc);
                    let i = k.crds.len();
                    for name in &crd.item_names {
                        k.claim(&crd.group, name, Owner::CrdItem(i))?;
                    }
                    for name in &crd.list_names {
                        k.claim(&crd.group, name, Owner::CrdList(i))?;
                    }
                    k.crds.push(crd);
                }
            }
        }
        Ok(k)
    }

    /// Claims `(group, name)` for `owner`; a different owner or role is refused.
    fn claim(&mut self, group: &str, name: &str, owner: Owner) -> Result<(), Error> {
        let key = (group.to_owned(), name.to_owned());
        match self.names.get(&key) {
            Some(old) if *old != owner => Err(incomplete(format!(
                "kind `{name}` of group `{group}` is claimed as {} and as {} (built-in or \
                 bundled CustomResourceDefinitions): refusing to guess which documents it \
                 names",
                self.describe(*old),
                self.describe(owner)
            ))),
            _ => {
                self.names.insert(key, owner);
                Ok(())
            }
        }
    }

    fn describe(&self, o: Owner) -> String {
        let crd = |i: usize| {
            self.crds
                .get(i)
                .map_or("a bundled definition", |c| c.id.as_str())
        };
        match o {
            Owner::BuiltinItem => "a built-in kind".to_owned(),
            Owner::BuiltinList(k) => format!("the built-in list of {k}"),
            Owner::GenericList => "the generic List".to_owned(),
            Owner::CrdItem(i) => format!("the kind of `{}`", crd(i)),
            Owner::CrdList(i) => format!("the list kind of `{}`", crd(i)),
        }
    }

    /// F-329: whether `(group, name)` is the built-in CustomResourceDefinition item
    /// kind of the name table (any version of its group: the version is not part of
    /// the lookup, so an `apiextensions.k8s.io/v1beta1` item is one too).
    fn is_crd(&self, group: &str, name: &str) -> bool {
        let crd = &registry::CUSTOMRESOURCEDEFINITIONS;
        group == crd.group
            && name == crd.kind
            && self.owner(group, name) == Some(Owner::BuiltinItem)
    }

    fn owner(&self, group: &str, name: &str) -> Option<Owner> {
        self.names
            .get(&(group.to_owned(), name.to_owned()))
            .copied()
    }

    /// How document `o` is read: one lookup of its `(group, kind)`. The generic `List`
    /// needs the exact JSON string apiVersion `v1`; a `List` of any other group that no
    /// definition claims is refused; a collection of a definition that resolves no
    /// resource is refused before its items are read; any other unknown kind is one
    /// object (keyed or rejected later).
    fn classify(&self, o: &Map<String, Value>) -> Result<Class, Error> {
        let (g, k) = group_kind(o);
        let av = o
            .get("apiVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match self.owner(g, k) {
            Some(Owner::BuiltinList(kind)) => Ok(Class::Typed {
                av: av.to_owned(),
                kind: kind.to_owned(),
            }),
            Some(Owner::GenericList) if o.get("apiVersion") == Some(&Value::from("v1")) => {
                Ok(Class::Generic)
            }
            Some(Owner::GenericList) => Err(incomplete(format!(
                "a List with apiVersion {} is not the generic v1 List: refusing to guess its \
                 item types",
                o.get("apiVersion")
                    .map_or_else(|| "(none)".to_owned(), Value::to_string)
            ))),
            Some(Owner::CrdList(i)) => match self.crds.get(i) {
                Some(c) if c.resource.is_ok() => Ok(Class::Typed {
                    av: av.to_owned(),
                    kind: c.item_kind.clone(),
                }),
                c => Err(incomplete(format!(
                    "a {k} of group `{g}` is the collection of a definition that resolves no \
                     resource ({}): refusing the list",
                    c.and_then(|c| c.resource.as_ref().err())
                        .map_or("unknown definition", String::as_str)
                ))),
            },
            None if k == "List" => Err(incomplete(format!(
                "a List of group `{g}` is not the generic v1 List: refusing to guess its item \
                 types"
            ))),
            Some(Owner::BuiltinItem | Owner::CrdItem(_)) | None => Ok(Class::Object),
        }
    }

    /// Collects the CustomResourceDefinitions in `v` into `found`, descending into
    /// arrays and the lists [`Kinds::classify`] types or reads as the generic `List`
    /// (with the built-in names, the only envelopes a definition is listed in);
    /// `inherited` is the item type of the typed list `v` is an item of (RC16FA-04-F:
    /// its items may omit their TypeMeta).
    fn scan<'v>(
        &self,
        v: &'v Value,
        depth: usize,
        inherited: Option<(&str, &str)>,
        found: &mut Vec<&'v Value>,
    ) {
        if depth > MAX_NESTING {
            return;
        }
        match v {
            Value::Array(a) => a.iter().for_each(|d| self.scan(d, depth + 1, None, found)),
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
                    found.push(v);
                }
                let Some(Value::Array(items)) = o.get("items") else {
                    return;
                };
                match self.classify(o) {
                    Ok(Class::Generic) => {
                        items
                            .iter()
                            .for_each(|d| self.scan(d, depth + 1, None, found));
                    }
                    Ok(Class::Typed { av, kind }) => {
                        let t = Some((av.as_str(), kind.as_str()));
                        items.iter().for_each(|d| self.scan(d, depth + 1, t, found));
                    }
                    Ok(Class::Object) | Err(_) => {}
                }
            }
            _ => {}
        }
    }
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
        Value::Object(o) if matches!(kinds.classify(&o)?, Class::Object) => {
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
            let typed = match kinds.classify(&o)? {
                Class::Typed { av, kind } => Some((av, kind)),
                Class::Generic | Class::Object => None,
            };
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
    let (group, version) = split_api_version(av);
    // RC16FA-04-L: the owner comes from the name table, never a built-in-first guess.
    let i = match kinds.owner(group, kind) {
        Some(Owner::BuiltinItem) => {
            let Some(def) = builtin(av, kind) else {
                return Err(format!("no served built-in resource for {av} {kind}"));
            };
            if def.namespaced == ns.is_empty() {
                return Err(format!(
                    "{kind} `{name}`: metadata.namespace does not match the resource scope"
                ));
            }
            return Ok(def.key(ns, name));
        }
        Some(Owner::CrdItem(i)) => i,
        Some(_) => return Err(format!("{av} {kind} is a list kind, not an object")),
        None => {
            return Err(format!(
                "no served built-in resource or bundled CustomResourceDefinition for {av} {kind}"
            ));
        }
    };
    let Some(crd) = kinds.crds.get(i) else {
        return Err(format!(
            "no bundled CustomResourceDefinition for {av} {kind}"
        ));
    };
    let (plural, namespaced) = crd.resource.as_ref().map_err(String::clone)?;
    if kind != crd.item_kind {
        return Err(format!(
            "{kind} `{name}`: CustomResourceDefinition `{}` serves its objects as kind `{}`",
            crd.id, crd.item_kind
        ));
    }
    if !crd.versions.contains(version) {
        return Err(format!(
            "{kind} `{name}`: version `{version}` is neither served nor stored by \
             CustomResourceDefinition `{}`",
            crd.id
        ));
    }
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
                let why = mandatory_unkeyed(&item, &kinds);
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
        // RC16FA-04-P: identical copies of one definition coalesce, compared as JSON
        // values (key order aside; different ones were refused before flattening).
        let crd = key.starts_with(registry::CUSTOMRESOURCEDEFINITIONS.prefix);
        let same = |first: &SourceKv| {
            serde_json::from_slice::<Value>(&first.value).is_ok_and(|f| f == item)
        };
        if crd && kvs.get(&key).is_some_and(same) {
            continue;
        }
        if kvs.contains_key(&key) {
            // F-329: a differing second copy of a CustomResourceDefinition is never a
            // reject `--skip-rejects` could drop. The name table refuses one before
            // flattening; this keeps the split fail-closed should a copy reach here.
            if crd {
                return Err(incomplete(format!(
                    "CustomResourceDefinition `{key}` appears twice with different content: \
                     refusing to guess which one its objects follow"
                )));
            }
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
