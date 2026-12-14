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

use std::collections::BTreeMap;

use rk_apiserver::registry::{self, ResourceDef};
use serde_json::Value;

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
fn items(data: &[u8]) -> Result<Items, Error> {
    let mut out = Items {
        items: Vec::new(),
        collection_rv: 0,
    };
    let mut docs = 0usize;
    for doc in serde_json::Deserializer::from_slice(data).into_iter::<Value>() {
        let doc = doc.map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
        docs += 1;
        flatten(doc, &mut out, 0)?;
    }
    if docs == 0 {
        return Err(incomplete(
            "no JSON document (an empty or truncated export): nothing to import",
        ));
    }
    if out.items.is_empty() {
        return Err(incomplete(
            "no objects in any document (an empty or truncated export): nothing to import",
        ));
    }
    Ok(out)
}

/// Checks one `List`'s metadata; returns its collection revision. Fail-closed
/// (RC16FA-04-A): `metadata` must be an object (or absent), `continue` absent, null or
/// the empty string, and `remainingItemCount` absent, null or the integer 0. Any other
/// value, of any type, may mark one page of a paginated list and is refused rather
/// than read as a complete collection.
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
    let wrapped = Value::Object(o.clone());
    parse_rv(&wrapped, &|| format!("{kind} metadata"))
}

fn flatten(doc: Value, out: &mut Items, depth: usize) -> Result<(), Error> {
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
        Value::Object(mut o) => match o.remove("items") {
            Some(Value::Array(a))
                if o.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.ends_with("List")) =>
            {
                let list_rv = check_list(&o)?;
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
                    flatten(d, out, depth + 1)?;
                }
            }
            Some(other) => {
                o.insert("items".to_owned(), other);
                out.items.push(Value::Object(o));
            }
            None => out.items.push(Value::Object(o)),
        },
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
    // Upstream v1.37 stores ClusterTrustBundle as `certificates.k8s.io/v1beta1`;
    // the planner converts it to the served `certificates.k8s.io/v1`.
    if api_version == super::ctb::API_VERSION_V1BETA1 && kind == registry::CLUSTERTRUSTBUNDLES.kind
    {
        return Some(&registry::CLUSTERTRUSTBUNDLES);
    }
    registry::ALL
        .iter()
        .copied()
        .chain([&registry::CUSTOMRESOURCEDEFINITIONS])
        .find(|d| d.kind == kind && d.api_version() == api_version)
}

/// The upstream storage key of `item`.
fn key_of(item: &Value, crds: &CrdKinds) -> Result<String, String> {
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
    let Some((plural, namespaced)) = crds.get(&(group.to_owned(), kind.to_owned())) else {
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
    let Items {
        items,
        collection_rv,
    } = items(data)?;
    let crds = crd_kinds(&items);
    let mut kvs: BTreeMap<String, SourceKv> = BTreeMap::new();
    let mut rejects = Vec::new();
    let mut unversioned = Vec::new();
    let mut head: u64 = 0;
    for mut item in items {
        let key = match key_of(&item, &crds) {
            Ok(k) => k,
            Err(reason) => {
                rejects.push(SourceReject {
                    key: describe(&item),
                    reason,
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
