//! JSON bundle reader: one or more concatenated JSON documents, each an object, an
//! array of objects or a `List` (`kubectl get <types> -A -o json`). Every item is
//! mapped to the upstream etcd storage key it would have had (built-in resources via
//! the served registry, custom resources via the bundle's own
//! CustomResourceDefinitions), so bundles run through the same planner as snapshots.
//!
//! DRA (`resource.k8s.io/*`) objects and items missing `apiVersion` are mandatory
//! rejects: DRA objects must be imported from an etcd snapshot so opaque driver
//! parameters (`RawExtension`) never round-trip through `serde_json::Value`.
//!
//! A bundle carries no MVCC history: an item's `metadata.resourceVersion` becomes
//! both its create and mod revision (version `1`); items without a numeric one get
//! fresh revisions above the bundle's highest, in input order.

use std::collections::BTreeMap;

use rk_api_meta::{PartialObjectMetadata, PartialObjectMetadataList};
use rk_apiserver::registry::{self, ResourceDef};
use rk_wire::{DecodeOptions, FieldValidation};
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::source::{Format, Source, SourceKv, SourceReject};
use super::{Error, ErrorKind};

/// Mandatory reject reason for DRA (and versionless) items in JSON bundles.
pub const DRA_BUNDLE_REJECT: &str =
    "DRA objects must be imported from an etcd snapshot, not a bundle";

/// Marker emitted by [`UniqueValue`] when a JSON object repeats a key at any
/// nesting level (always mapped to a mandatory exit-6 reject).
const DUP_KEY_MARKER: &str = "duplicate JSON object key ";

/// `serde_json::Value` wrapper whose [`Deserialize`] rejects duplicate object
/// keys at any nesting level instead of silently keeping the last value.
struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("any valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(UniqueValue(
                    Number::from_f64(v).map_or(Value::Null, Value::Number),
                ))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(UniqueValue(elem)) = seq.next_element()? {
                    vec.push(elem);
                }
                Ok(UniqueValue(Value::Array(vec)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut obj = Map::new();
                while let Some((k, UniqueValue(v))) = map.next_entry::<String, UniqueValue>()? {
                    match obj.entry(k) {
                        serde_json::map::Entry::Vacant(e) => {
                            e.insert(v);
                        }
                        serde_json::map::Entry::Occupied(e) => {
                            return Err(A::Error::custom(format!("{DUP_KEY_MARKER}`{}`", e.key())));
                        }
                    }
                }
                Ok(UniqueValue(Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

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

fn is_dra_kind(kind: &str) -> bool {
    registry::DRA.iter().any(|d| d.kind == kind)
}

fn is_dra_or_missing_version(av: &str, kind: &str) -> bool {
    av.is_empty() || split_api_version(av).0 == "resource.k8s.io" || is_dra_kind(kind)
}

fn item_label(av: &str, kind: &str, ns: &str, name: &str) -> String {
    format!("{av} {kind} {ns}/{name}")
}

/// Probes deeply nested JSON bundles (depth > `serde_json`'s 128-level limit)
/// via `rk-wire`'s iterative `PartialObjectMetadata` decoder so deep DRA items
/// still surface as mandatory exit-6 rejects instead of exit-3 syntax errors.
fn probe_deep_dra_rejects(data: &[u8]) -> Vec<SourceReject> {
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    };
    let mut warnings = Vec::new();
    let mut rejects = Vec::new();
    if let Ok(PartialObjectMetadataList {
        items: Some(items), ..
    }) = rk_wire::decode_json::<PartialObjectMetadataList>(data, &opts, &mut warnings)
    {
        for pom in items {
            let av = pom.type_meta.api_version.as_str();
            let kind = pom.type_meta.kind.as_str();
            if is_dra_or_missing_version(av, kind) {
                rejects.push(SourceReject {
                    key: item_label(av, kind, &pom.metadata.namespace, &pom.metadata.name),
                    reason: DRA_BUNDLE_REJECT.to_owned(),
                    mandatory: true,
                });
            }
        }
        if !rejects.is_empty() {
            return rejects;
        }
    }
    warnings.clear();
    if let Ok(pom) = rk_wire::decode_json::<PartialObjectMetadata>(data, &opts, &mut warnings) {
        let av = pom.type_meta.api_version.as_str();
        let kind = pom.type_meta.kind.as_str();
        if is_dra_or_missing_version(av, kind) {
            rejects.push(SourceReject {
                key: item_label(av, kind, &pom.metadata.namespace, &pom.metadata.name),
                reason: DRA_BUNDLE_REJECT.to_owned(),
                mandatory: true,
            });
        }
    }
    rejects
}

/// Flattens every document into its items, rejecting duplicate object keys at
/// any nesting level.
fn items(data: &[u8]) -> Result<Vec<Value>, Error> {
    let mut out = Vec::new();
    for doc in serde_json::Deserializer::from_slice(data).into_iter::<UniqueValue>() {
        let UniqueValue(doc) =
            doc.map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
        flatten(doc, &mut out, 0)?;
    }
    Ok(out)
}

fn flatten(doc: Value, out: &mut Vec<Value>, depth: usize) -> Result<(), Error> {
    if depth > 4 {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "JSON bundle: lists nested too deeply",
        ));
    }
    match doc {
        Value::Array(a) => {
            for d in a {
                flatten(d, out, depth + 1)?;
            }
        }
        Value::Object(mut o) => {
            // Kubernetes Lists never carry `metadata.name`; a singular custom
            // resource whose kind ends in `List` (e.g. `ShoppingList`) does.
            let has_name = o
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|n| !n.is_empty());
            let is_list = !has_name
                && o.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.ends_with("List"));
            match o.remove("items") {
                Some(Value::Array(a)) if is_list => {
                    for d in a {
                        flatten(d, out, depth + 1)?;
                    }
                }
                Some(other) => {
                    o.insert("items".to_owned(), other);
                    out.push(Value::Object(o));
                }
                None => out.push(Value::Object(o)),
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

fn crd_kinds(items: &[Value]) -> CrdKinds {
    let mut m = CrdKinds::new();
    for it in items {
        if str_at(it, &["kind"]) != "CustomResourceDefinition"
            || str_at(it, &["apiVersion"]) != "apiextensions.k8s.io/v1"
        {
            continue;
        }
        let group = str_at(it, &["spec", "group"]).to_owned();
        let kind = str_at(it, &["spec", "names", "kind"]).to_owned();
        let plural = str_at(it, &["spec", "names", "plural"]).to_owned();
        let namespaced = str_at(it, &["spec", "scope"]) == "Namespaced";
        m.insert((group, kind), (plural, namespaced));
    }
    m
}

fn builtin(api_version: &str, kind: &str) -> Option<&'static ResourceDef> {
    // `kubectl get hpa -o json` prints upstream's `autoscaling/v2` (its storage and
    // preferred version); the planner converts it to the served `autoscaling/v1`.
    if api_version == rk_api_autoscaling::API_VERSION_V2
        && kind == registry::HORIZONTALPODAUTOSCALERS.kind
    {
        return Some(&registry::HORIZONTALPODAUTOSCALERS);
    }
    registry::served(true, true, false).find(|d| d.kind == kind && d.api_version() == api_version)
}

/// Failure from mapping a bundle item to a storage key.
struct KeyErr {
    reason: String,
    mandatory: bool,
}

/// The upstream storage key of `item`.
fn key_of(item: &Value, crds: &CrdKinds) -> Result<String, KeyErr> {
    let av = str_at(item, &["apiVersion"]);
    let kind = str_at(item, &["kind"]);
    let name = str_at(item, &["metadata", "name"]);
    let ns = str_at(item, &["metadata", "namespace"]);
    if is_dra_or_missing_version(av, kind) {
        return Err(KeyErr {
            reason: DRA_BUNDLE_REJECT.to_owned(),
            mandatory: true,
        });
    }
    if name.is_empty() || kind.is_empty() {
        return Err(KeyErr {
            reason: "item without apiVersion, kind or metadata.name".to_owned(),
            mandatory: true,
        });
    }
    if let Some(def) = builtin(av, kind) {
        if def.namespaced == ns.is_empty() {
            return Err(KeyErr {
                reason: format!(
                    "{kind} `{name}`: metadata.namespace does not match the resource scope"
                ),
                mandatory: true,
            });
        }
        return Ok(def.key(ns, name));
    }
    let (group, _) = split_api_version(av);
    let Some((plural, namespaced)) = crds.get(&(group.to_owned(), kind.to_owned())) else {
        // The single operator-overridable bundle reject: an unserved kind.
        return Err(KeyErr {
            reason: format!(
                "no served built-in resource or bundled CustomResourceDefinition for {av} {kind}"
            ),
            mandatory: false,
        });
    };
    if *namespaced == ns.is_empty() {
        return Err(KeyErr {
            reason: format!("{kind} `{name}`: metadata.namespace does not match the CRD scope"),
            mandatory: true,
        });
    }
    Ok(if *namespaced {
        format!("/registry/{group}/{plural}/{ns}/{name}")
    } else {
        format!("/registry/{group}/{plural}/{name}")
    })
}

/// Reads a JSON bundle into upstream-keyed source entries.
pub fn read_bundle(data: &[u8]) -> Result<Source, Error> {
    let items = match items(data) {
        Ok(it) => it,
        Err(e) if e.to_string().contains(DUP_KEY_MARKER) => {
            return Ok(Source {
                format: Format::Bundle,
                kvs: Vec::new(),
                head_rev: 0,
                compacted_rev: 0,
                rejects: vec![SourceReject {
                    key: "<bundle>".to_owned(),
                    reason: e.to_string(),
                    mandatory: true,
                }],
                notes: Vec::new(),
            });
        }
        Err(e) if e.to_string().contains("recursion limit") => {
            let rejects = probe_deep_dra_rejects(data);
            if !rejects.is_empty() {
                return Ok(Source {
                    format: Format::Bundle,
                    kvs: Vec::new(),
                    head_rev: 0,
                    compacted_rev: 0,
                    rejects,
                    notes: Vec::new(),
                });
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let crds = crd_kinds(&items);
    let mut kvs: BTreeMap<String, SourceKv> = BTreeMap::new();
    let mut rejects = Vec::new();
    let mut unversioned = Vec::new();
    let mut head: u64 = 0;
    for mut item in items {
        let key = match key_of(&item, &crds) {
            Ok(k) => k,
            Err(err) => {
                rejects.push(SourceReject {
                    key: item_label(
                        str_at(&item, &["apiVersion"]),
                        str_at(&item, &["kind"]),
                        str_at(&item, &["metadata", "namespace"]),
                        str_at(&item, &["metadata", "name"]),
                    ),
                    reason: err.reason,
                    mandatory: err.mandatory,
                });
                continue;
            }
        };
        let rv = str_at(&item, &["metadata", "resourceVersion"])
            .parse::<u64>()
            .ok()
            .filter(|&r| r > 0);
        if let Some(m) = item.get_mut("metadata").and_then(Value::as_object_mut) {
            m.remove("resourceVersion");
        }
        let value = serde_json::to_vec(&item)
            .map_err(|e| Error::new(ErrorKind::Io, format!("encode bundle item: {e}")))?;
        if kvs.contains_key(&key) {
            rejects.push(SourceReject {
                key,
                reason: "duplicate object in the bundle".to_owned(),
                mandatory: true,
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
    for key in unversioned {
        head += 1;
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
