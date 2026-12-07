//! JSON bundle reader: one or more concatenated JSON documents, each an object, an
//! array of objects or a `List` (`kubectl get <types> -A -o json`). Every item is
//! mapped to the upstream etcd storage key it would have had (built-in resources via
//! the served registry, custom resources via the bundle's own
//! CustomResourceDefinitions), so bundles run through the same planner as snapshots.
//!
//! Items are never round-tripped through `serde_json::Value`: raw item byte slices
//! are extracted iteratively (supporting nesting up to `rk_wire::json::MAX_DEPTH_LIMIT`
//! without recursion), preserving arbitrary-precision integers (such as 65-bit serial
//! numbers in opaque DRA `parameters`) and deeply nested driver payloads byte-for-byte.
//!
//! A bundle carries no MVCC history: an item's `metadata.resourceVersion` becomes
//! both its create and mod revision (version `1`); items without a numeric one get
//! fresh revisions above the bundle's highest, in input order.

use std::collections::BTreeMap;

use rk_api_meta::PartialObjectMetadata;
use rk_apiserver::kind::types::CustomResourceDefinition;
use rk_apiserver::registry::{self, ResourceDef};
use rk_wire::{DecodeOptions, FieldValidation};

use super::source::{Format, Source, SourceKv, SourceReject};
use super::{Error, ErrorKind};

/// `(group, kind)` → `(plural, namespaced)` of the bundle's CRDs.
type CrdKinds = BTreeMap<(String, String), (String, bool)>;

fn max_json_depth() -> usize {
    usize::from(rk_wire::json::MAX_DEPTH_LIMIT)
}

fn probe_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

fn split_api_version(av: &str) -> (&str, &str) {
    av.rsplit_once('/').unwrap_or(("", av))
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while b.get(i).copied().is_some_and(is_ws) {
        i += 1;
    }
    i
}

/// Scans a JSON string starting at `b[i] == b'"'`, returning the index past the
/// closing quote.
fn skip_string(b: &[u8], i: usize) -> Result<usize, String> {
    if b.get(i) != Some(&b'"') {
        return Err("expected '\"'".to_owned());
    }
    let mut j = i + 1;
    while let Some(&c) = b.get(j) {
        match c {
            b'"' => return Ok(j + 1),
            b'\\' => {
                j += 1;
                let Some(&esc) = b.get(j) else {
                    return Err("unterminated string escape".to_owned());
                };
                if esc == b'u' {
                    if !b
                        .get(j + 1..=j + 4)
                        .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
                    {
                        return Err("invalid \\u escape".to_owned());
                    }
                    j += 5;
                } else if matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                    j += 1;
                } else {
                    return Err("invalid string escape".to_owned());
                }
            }
            0x00..=0x1f => return Err("unescaped control character in string".to_owned()),
            _ => j += 1,
        }
    }
    Err("unterminated JSON string".to_owned())
}

fn skip_number(b: &[u8], mut i: usize) -> Result<usize, String> {
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return Err("invalid JSON number".to_owned()),
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !b.get(i).is_some_and(u8::is_ascii_digit) {
            return Err("invalid JSON fraction".to_owned());
        }
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !b.get(i).is_some_and(u8::is_ascii_digit) {
            return Err("invalid JSON exponent".to_owned());
        }
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    Ok(i)
}

#[derive(Clone, Copy)]
enum Frame {
    ObjNeedKeyOrEnd,
    ObjAfterValue,
    ArrAfterValue,
}

fn skip_scalar(b: &[u8], i: usize) -> Result<usize, String> {
    match b.get(i) {
        Some(b'"') => skip_string(b, i),
        Some(b'-' | b'0'..=b'9') => skip_number(b, i),
        Some(b't') if b.get(i..i + 4) == Some(b"true") => Ok(i + 4),
        Some(b'f') if b.get(i..i + 5) == Some(b"false") => Ok(i + 5),
        Some(b'n') if b.get(i..i + 4) == Some(b"null") => Ok(i + 4),
        _ => Err("unexpected token in JSON".to_owned()),
    }
}

fn step_open(b: &[u8], mut i: usize, stack: &mut Vec<Frame>) -> Result<(usize, bool), String> {
    i = skip_ws(b, i);
    let limit = max_json_depth();
    match b.get(i) {
        Some(b'{') => {
            if stack.len() >= limit {
                return Err("JSON nesting depth exceeded".to_owned());
            }
            i = skip_ws(b, i + 1);
            if b.get(i) == Some(&b'}') {
                Ok((i + 1, false))
            } else {
                stack.push(Frame::ObjNeedKeyOrEnd);
                Ok((i, false))
            }
        }
        Some(b'[') => {
            if stack.len() >= limit {
                return Err("JSON nesting depth exceeded".to_owned());
            }
            i = skip_ws(b, i + 1);
            if b.get(i) == Some(&b']') {
                Ok((i + 1, false))
            } else {
                stack.push(Frame::ArrAfterValue);
                Ok((i, true))
            }
        }
        _ => Ok((skip_scalar(b, i)?, false)),
    }
}

/// Iteratively validates and skips one complete JSON value starting at `b[i]`
/// (bounded by `rk_wire::json::MAX_DEPTH_LIMIT`, zero recursion, zero `Value`
/// allocation).
fn skip_value(b: &[u8], start: usize) -> Result<usize, String> {
    let mut i = skip_ws(b, start);
    let mut stack: Vec<Frame> = Vec::new();
    let mut expect_value = true;
    loop {
        if expect_value {
            (i, expect_value) = step_open(b, i, &mut stack)?;
            continue;
        }
        let Some(top) = stack.last_mut() else {
            return Ok(i);
        };
        i = skip_ws(b, i);
        match *top {
            Frame::ObjNeedKeyOrEnd => {
                i = skip_string(b, i)?;
                i = skip_ws(b, i);
                if b.get(i) != Some(&b':') {
                    return Err("expected ':' after object key".to_owned());
                }
                i += 1;
                *top = Frame::ObjAfterValue;
                expect_value = true;
            }
            Frame::ObjAfterValue => match b.get(i) {
                Some(b',') => {
                    i += 1;
                    *top = Frame::ObjNeedKeyOrEnd;
                }
                Some(b'}') => {
                    i += 1;
                    stack.pop();
                }
                _ => return Err("expected ',' or '}' in object".to_owned()),
            },
            Frame::ArrAfterValue => match b.get(i) {
                Some(b',') => {
                    i += 1;
                    expect_value = true;
                }
                Some(b']') => {
                    i += 1;
                    stack.pop();
                }
                _ => return Err("expected ',' or ']' in array".to_owned()),
            },
        }
    }
}

/// One top-level field of a JSON object slice: unescaped key name, raw value
/// slice, and the byte spans within the object slice.
struct ObjField<'a> {
    key: String,
    val: &'a [u8],
    start: usize,
    val_start: usize,
    end: usize,
}

fn object_fields(obj: &[u8]) -> Result<Vec<ObjField<'_>>, String> {
    let mut i = skip_ws(obj, 0);
    if obj.get(i) != Some(&b'{') {
        return Err("expected JSON object".to_owned());
    }
    i = skip_ws(obj, i + 1);
    let mut fields = Vec::new();
    if obj.get(i) == Some(&b'}') {
        return Ok(fields);
    }
    loop {
        let key_start = i;
        let key_end = skip_string(obj, i)?;
        let key: String = serde_json::from_slice(&obj[key_start..key_end])
            .map_err(|e| format!("JSON key string: {e}"))?;
        i = skip_ws(obj, key_end);
        if obj.get(i) != Some(&b':') {
            return Err("expected ':' in JSON object".to_owned());
        }
        let val_start = skip_ws(obj, i + 1);
        let val_end = skip_value(obj, val_start)?;
        fields.push(ObjField {
            key,
            val: &obj[val_start..val_end],
            start: key_start,
            val_start,
            end: val_end,
        });
        i = skip_ws(obj, val_end);
        match obj.get(i) {
            Some(b',') => i = skip_ws(obj, i + 1),
            Some(b'}') => return Ok(fields),
            _ => return Err("expected ',' or '}' in JSON object".to_owned()),
        }
    }
}

fn array_elements(arr: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut i = skip_ws(arr, 0);
    if arr.get(i) != Some(&b'[') {
        return Err("expected JSON array".to_owned());
    }
    i = skip_ws(arr, i + 1);
    let mut elems = Vec::new();
    if arr.get(i) == Some(&b']') {
        return Ok(elems);
    }
    loop {
        let start = i;
        let end = skip_value(arr, start)?;
        elems.push(&arr[start..end]);
        i = skip_ws(arr, end);
        match arr.get(i) {
            Some(b',') => i = skip_ws(arr, i + 1),
            Some(b']') => return Ok(elems),
            _ => return Err("expected ',' or ']' in JSON array".to_owned()),
        }
    }
}

/// Removes only a single named field from a JSON object slice, leaving every
/// other byte untouched.
fn remove_object_field(obj: &[u8], name: &str) -> Option<Vec<u8>> {
    let fields = object_fields(obj).ok()?;
    let idx = fields.iter().position(|f| f.key == name)?;
    let (cut_start, cut_end) = if fields.len() == 1 {
        (fields[0].start, fields[0].end)
    } else if idx + 1 < fields.len() {
        (fields[idx].start, fields[idx + 1].start)
    } else {
        (fields[idx - 1].end, fields[idx].end)
    };
    let mut out = Vec::with_capacity(obj.len() - (cut_end - cut_start));
    out.extend_from_slice(&obj[..cut_start]);
    out.extend_from_slice(&obj[cut_end..]);
    Some(out)
}

/// Strips `metadata.resourceVersion` from `raw` by byte-slicing only the
/// `metadata` object; `spec`, `status`, and opaque driver `parameters` are
/// never parsed or rewritten.
fn strip_metadata_resource_version(raw: &[u8]) -> Vec<u8> {
    let Ok(fields) = object_fields(raw) else {
        return raw.to_vec();
    };
    let Some(meta) = fields.iter().find(|f| f.key == "metadata") else {
        return raw.to_vec();
    };
    let Some(new_meta) = remove_object_field(meta.val, "resourceVersion") else {
        return raw.to_vec();
    };
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&raw[..meta.val_start]);
    out.extend_from_slice(&new_meta);
    out.extend_from_slice(&raw[meta.end..]);
    out
}

/// Flattens concatenated JSON documents into raw item byte slices without
/// parsing any item through `serde_json::Value`.
fn raw_items(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut out = Vec::new();
    let mut i = skip_ws(data, 0);
    while i < data.len() {
        let end = skip_value(data, i)
            .map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
        flatten_raw(&data[i..end], &mut out, 0)?;
        i = skip_ws(data, end);
    }
    Ok(out)
}

fn flatten_raw<'a>(doc: &'a [u8], out: &mut Vec<&'a [u8]>, depth: usize) -> Result<(), Error> {
    if depth > 4 {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "JSON bundle: lists nested too deeply",
        ));
    }
    let start = skip_ws(doc, 0);
    let trimmed = &doc[start..];
    match trimmed.first() {
        Some(b'[') => {
            let elems = array_elements(trimmed)
                .map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
            for elem in elems {
                flatten_raw(elem, out, depth + 1)?;
            }
        }
        Some(b'{') => {
            let fields = object_fields(trimmed)
                .map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
            let is_list = fields
                .iter()
                .find(|f| f.key == "kind")
                .and_then(|f| serde_json::from_slice::<String>(f.val).ok())
                .is_some_and(|k| k.ends_with("List"));
            let list_items = is_list
                .then(|| fields.iter().find(|f| f.key == "items"))
                .flatten()
                .filter(|f| f.val.first() == Some(&b'['));
            if let Some(items_field) = list_items {
                let elems = array_elements(items_field.val)
                    .map_err(|e| Error::new(ErrorKind::Corrupt, format!("JSON bundle: {e}")))?;
                for elem in elems {
                    flatten_raw(elem, out, depth + 1)?;
                }
                return Ok(());
            }
            out.push(trimmed);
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

fn probe_meta(raw: &[u8]) -> Result<PartialObjectMetadata, String> {
    let mut warnings = Vec::new();
    rk_wire::decode_json(raw, &probe_opts(), &mut warnings).map_err(|e| format!("JSON decode: {e}"))
}

fn crd_kinds(items: &[&[u8]]) -> CrdKinds {
    let mut m = CrdKinds::new();
    let opts = probe_opts();
    let mut warnings = Vec::new();
    for raw in items {
        let Ok(pom) = probe_meta(raw) else { continue };
        if pom.type_meta.kind != "CustomResourceDefinition"
            || pom.type_meta.api_version != "apiextensions.k8s.io/v1"
        {
            continue;
        }
        warnings.clear();
        let Ok(crd) = rk_wire::decode_json::<CustomResourceDefinition>(raw, &opts, &mut warnings)
        else {
            continue;
        };
        let namespaced = crd.spec.scope == "Namespaced";
        m.insert(
            (crd.spec.group, crd.spec.names.kind),
            (crd.spec.names.plural, namespaced),
        );
    }
    m
}

fn builtin(api_version: &str, kind: &str) -> Option<&'static ResourceDef> {
    registry::served(true, true, true)
        .find(|d| d.kind == kind && d.api_version() == api_version)
        .or_else(|| {
            // Route non-v1 DRA items to their storage prefix so `plan` rejects
            // them with the mandatory actionable v1-rewrite message.
            registry::DRA
                .iter()
                .copied()
                .find(|d| d.kind == kind && super::dra::is_non_v1_dra_version(api_version))
        })
}

/// The upstream storage key of `pom`.
fn key_of(pom: &PartialObjectMetadata, crds: &CrdKinds) -> Result<String, String> {
    let av = pom.type_meta.api_version.as_str();
    let kind = pom.type_meta.kind.as_str();
    let name = pom.metadata.name.as_str();
    let ns = pom.metadata.namespace.as_str();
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

/// Reads a JSON bundle into upstream-keyed source entries without parsing item
/// payloads through `serde_json::Value`.
pub fn read_bundle(data: &[u8]) -> Result<Source, Error> {
    let items = raw_items(data)?;
    let crds = crd_kinds(&items);
    let mut kvs: BTreeMap<String, SourceKv> = BTreeMap::new();
    let mut rejects = Vec::new();
    let mut unversioned = Vec::new();
    let mut head: u64 = 0;
    for raw in items {
        let pom = match probe_meta(raw) {
            Ok(p) => p,
            Err(reason) => {
                rejects.push(SourceReject {
                    key: "<malformed-item>".to_owned(),
                    reason,
                });
                continue;
            }
        };
        let key = match key_of(&pom, &crds) {
            Ok(k) => k,
            Err(reason) => {
                rejects.push(SourceReject {
                    key: format!(
                        "{} {} {}/{}",
                        pom.type_meta.api_version,
                        pom.type_meta.kind,
                        pom.metadata.namespace,
                        pom.metadata.name
                    ),
                    reason,
                });
                continue;
            }
        };
        let rv = pom
            .metadata
            .resource_version
            .parse::<u64>()
            .ok()
            .filter(|&r| r > 0);
        let value = if pom.metadata.resource_version.is_empty() {
            raw.to_vec()
        } else {
            strip_metadata_resource_version(raw)
        };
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
