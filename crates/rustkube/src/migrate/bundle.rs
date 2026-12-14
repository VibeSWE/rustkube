//! JSON bundle reader: one or more concatenated JSON documents, each an object, an
//! array of objects or a `List` (`kubectl get <types> -A -o json`). Every item is
//! mapped to the upstream etcd storage key it would have had (built-in resources via
//! the served registry, custom resources via the bundle's own
//! CustomResourceDefinitions), so bundles run through the same planner as snapshots.
//!
//! A bundle carries no MVCC history: an item's `metadata.resourceVersion` becomes
//! both its create and mod revision (version `1`); items without a numeric one get
//! fresh revisions above the bundle's highest, in input order.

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

/// Flattens every document into its items.
fn items(data: &[u8]) -> Result<Vec<Value>, Error> {
    let mut out = Vec::new();
    for doc in serde_json::Deserializer::from_slice(data).into_iter::<Value>() {
        let doc = doc.map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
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
        Value::Object(mut o) => match o.remove("items") {
            Some(Value::Array(a))
                if o.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.ends_with("List")) =>
            {
                for d in a {
                    flatten(d, out, depth + 1)?;
                }
            }
            Some(other) => {
                o.insert("items".to_owned(), other);
                out.push(Value::Object(o));
            }
            None => out.push(Value::Object(o)),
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

/// Whether `item` claims to be a CustomResourceDefinition (any
/// `apiextensions.k8s.io` version), judged before anything else about it is.
fn is_crd_item(item: &Value) -> bool {
    item.get("kind").and_then(Value::as_str) == Some("CustomResourceDefinition")
        && item
            .get("apiVersion")
            .and_then(Value::as_str)
            .is_some_and(|av| av.starts_with("apiextensions.k8s.io/"))
}

/// Why a CRD bundle item in another version than `apiextensions.k8s.io/v1` is
/// refused. Upstream v1.37 serves CRDs only as `v1`
/// (`apiextensions-apiserver/pkg/apiserver/apiserver.go:150-159`), so
/// `kubectl get -o json` never prints another version and `kubectl apply`
/// cannot create one.
const CRD_VERSION_REASON: &str = "CustomResourceDefinition bundle items must be \
    apiextensions.k8s.io/v1, as upstream serves them; re-export the bundle with \
    `kubectl get customresourcedefinitions -o json`";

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
    let items = items(data)?;
    let crds = crd_kinds(&items);
    let mut kvs: BTreeMap<String, SourceKv> = BTreeMap::new();
    let mut rejects = Vec::new();
    let mut unversioned = Vec::new();
    let mut head: u64 = 0;
    for mut item in items {
        // F-329: a CRD item that cannot be keyed, is in another version or is
        // a duplicate is a mandatory reject: skipping it would drop the CRD
        // (and all of its objects) without ever reading it.
        let crd = is_crd_item(&item);
        let keyed = if crd && str_at(&item, &["apiVersion"]) != rk_crd::API_VERSION {
            Err(CRD_VERSION_REASON.to_owned())
        } else {
            key_of(&item, &crds)
        };
        let key = match keyed {
            Ok(k) => k,
            Err(reason) => {
                rejects.push(SourceReject {
                    key: format!(
                        "{} {} {}/{}",
                        str_at(&item, &["apiVersion"]),
                        str_at(&item, &["kind"]),
                        str_at(&item, &["metadata", "namespace"]),
                        str_at(&item, &["metadata", "name"])
                    ),
                    reason,
                    mandatory: crd,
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
                mandatory: crd,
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
