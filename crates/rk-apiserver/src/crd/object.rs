//! The unstructured custom resource object model: request decoding (fused
//! decode + structural pruning + defaulting), typed `metadata` access,
//! `None`-strategy version conversion, storage encoding and validation
//! (metadata, structural schema with ratcheting, `x-kubernetes-validations`
//! CEL with `oldSelf`).

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};

use rk_api_meta::validation::{
    FieldPath, name_is_dns_subdomain, validate_generic_object_meta,
    validate_generic_object_meta_update,
};
use rk_api_meta::{ObjectMeta, Status, StatusCause};
use rk_crd::{CompiledCrd, CompiledVersion};
use rk_dyndoc::{DynDoc, DynNode, KeepAllGuide, ParseLimits, ParseScratch, ValueRef};
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::{Map, Number, Value};

use crate::error::{ApiError, ApiResult, gr};
use crate::webhook::dispatch::Retype;

/// `schema.GroupResource` of a custom resource.
pub(crate) fn cr_gr(crd: &CompiledCrd) -> rk_api_meta::GroupResource<'_> {
    gr(&crd.group, &crd.names.plural)
}

fn schema_mode(fv: FieldValidation) -> rk_schema::FieldValidation {
    match fv {
        FieldValidation::Ignore => rk_schema::FieldValidation::Ignore,
        FieldValidation::Warn => rk_schema::FieldValidation::Warn,
        FieldValidation::Strict => rk_schema::FieldValidation::Strict,
    }
}

#[cold]
#[inline(never)]
fn internal(what: &str, e: impl core::fmt::Display) -> ApiError {
    ApiError::internal(format!("{what}: {e}"))
}

thread_local! {
    /// Reusable per-thread [`ParseScratch`] for [`DynDoc`] parsing (dropped if
    /// internal capacity grows excessively large).
    static DOC_SCRATCH: core::cell::RefCell<ParseScratch> = core::cell::RefCell::new(ParseScratch::new());
}

fn parse_doc_with_scratch(raw: &[u8]) -> Result<DynDoc, rk_dyndoc::Error> {
    DOC_SCRATCH.with(|cell| {
        let mut fallback = ParseScratch::new();
        let mut guard = cell.try_borrow_mut();
        let scratch = guard.as_deref_mut().unwrap_or(&mut fallback);
        let mut guide = KeepAllGuide;
        DynDoc::parse_with_scratch(raw, ParseLimits::default(), scratch, &mut guide)
    })
}

/// Converts a [`ValueRef`] subtree directly into a [`serde_json::Value`]
/// without a canonical-JSON serialize + re-parse round-trip.
fn value_ref_to_json(v: ValueRef<'_>) -> Value {
    match v.raw() {
        DynNode::Null => Value::Null,
        DynNode::Bool(b) => Value::Bool(b),
        DynNode::Int(i) => Value::Number(Number::from(i)),
        DynNode::Uint(u) => Value::Number(Number::from(u)),
        DynNode::Float(f) => Number::from_f64(f).map_or(Value::Null, Value::Number),
        DynNode::String(_) => Value::String(v.as_str().unwrap_or("").to_owned()),
        DynNode::Array(_) => Value::Array(v.array_iter().map(value_ref_to_json).collect()),
        DynNode::Object(_) => {
            let mut m = Map::new();
            for (k, child) in v.object_entries() {
                m.insert(k.to_owned(), value_ref_to_json(child));
            }
            Value::Object(m)
        }
    }
}

/// The canonical JSON of `doc` as a `serde_json` value (converted directly
/// from the flat arena without serializing and re-parsing JSON).
pub(crate) fn doc_value(doc: &DynDoc) -> ApiResult<Value> {
    Ok(value_ref_to_json(doc.root_ref()))
}

/// `obj` as a [`DynDoc`] (serializing through a reusable thread-local buffer).
pub(crate) fn value_doc(obj: &Value) -> ApiResult<DynDoc> {
    crate::rest::with_stage_buf(|buf| {
        serde_json::to_writer(&mut *buf, obj)
            .map_err(|e| internal("failed to encode object", e))?;
        parse_doc_with_scratch(buf).map_err(|e| internal("failed to parse object", e))
    })
}

/// Decodes a request body of version `ver`: strict / warn unknown-field
/// handling, structural pruning and defaulting. Returns the object and the
/// unknown-field warnings.
pub(crate) fn decode_body(
    ver: &CompiledVersion,
    body: &[u8],
    fv: FieldValidation,
) -> ApiResult<(Value, Vec<String>)> {
    decode_write(ver, body, fv, None)
}

fn strict_error(d: &[rk_schema::FieldDiagnostic]) -> ApiError {
    let list: Vec<String> = d.iter().map(diagnostic).collect();
    ApiError::bad_request(format!("strict decoding error: {}", list.join(", ")))
}

/// [`decode_body`] for a write to the stored object `old` (as version `ver`
/// shows it; `None` for a new object). F-320 audit2 R7-1: the body is pruned
/// as a request body, except that a value under a boolean
/// `additionalProperties` that the request leaves equal to the stored one
/// is kept whole, as rc16 stored and served it
/// ([`rk_schema::CompiledSchema::ratchet_stored`]).
pub(crate) fn decode_write(
    ver: &CompiledVersion,
    body: &[u8],
    fv: FieldValidation,
    old: Option<&Value>,
) -> ApiResult<(Value, Vec<String>)> {
    if body.is_empty() {
        return Err(ApiError::bad_request("the request body must not be empty"));
    }
    let old = match old {
        Some(o) if ver.schema.has_stored_relaxation() => Some(value_doc(o)?),
        _ => None,
    };
    let decoded = match old {
        Some(_) => ver.schema.decode_and_prune_stored(body, schema_mode(fv)),
        None => ver.schema.decode_and_prune(body, schema_mode(fv)),
    };
    let r = decoded.map_err(|e| match e.strict_diagnostics() {
        Some(d) => strict_error(d),
        None => ApiError::bad_request(e.to_string()),
    })?;
    let (mut doc, mut diags) = (r.doc, r.warnings);
    if let Some(old) = old.as_ref() {
        let kept = ver
            .schema
            .ratchet_stored(&doc, old, schema_mode(fv))
            .map_err(|e| internal("pruning failed", e.message()))?;
        if fv == FieldValidation::Strict && !kept.unknown.is_empty() {
            return Err(strict_error(&kept.unknown));
        }
        doc = kept.doc;
        diags.extend(kept.unknown);
    }
    ver.schema
        .apply_defaults(&mut doc)
        .map_err(|e| internal("defaulting failed", e.message()))?;
    let mut warnings = if fv == FieldValidation::Ignore {
        Vec::new()
    } else {
        diags.iter().map(diagnostic).collect()
    };
    let mut v = doc_value(&doc)?;
    if !v.is_object() {
        return Err(ApiError::bad_request(
            "the body of the request must be a JSON object",
        ));
    }
    if ver.schema.has_embedded_resources() {
        let mut path = String::new();
        coerce_embedded_metadata(
            &ver.schema,
            ver.schema.root(),
            &mut v,
            &mut path,
            fv,
            &mut warnings,
            0,
        )?;
    }
    Ok((v, warnings))
}

/// Coerces `metadata` inside every nested `x-kubernetes-embedded-resource: true`
/// node via typed `ObjectMeta` decoding (F-361), matching upstream
/// `apiextensions-apiserver/pkg/apiserver/schema/objectmeta/coerce.go`.
///
/// Cold-annotated and gated behind `schema.has_embedded_resources()` so CRDs
/// without embedded resources pay a single boolean check.
#[cold]
#[inline(never)]
fn coerce_embedded_metadata(
    schema: &rk_schema::CompiledSchema,
    node_id: rk_schema::SchemaNodeId,
    val: &mut Value,
    path: &mut String,
    fv: FieldValidation,
    warnings: &mut Vec<String>,
    depth: usize,
) -> ApiResult<()> {
    const MAX_DEPTH: usize = 128;
    if depth >= MAX_DEPTH {
        return Ok(());
    }
    let Some(node) = schema.node(node_id) else {
        return Ok(());
    };
    match val {
        Value::Object(map) => {
            if node.is_embedded_resource() && !path.is_empty() {
                if let Some(meta_val) = map.get_mut("metadata") {
                    if meta_val.is_object() {
                        // Use Warn when Ignore is requested so we detect if unknown
                        // fields were stripped and re-encode the coerced ObjectMeta
                        // without emitting client warnings.
                        let decode_fv = match fv {
                            FieldValidation::Strict => FieldValidation::Strict,
                            FieldValidation::Warn | FieldValidation::Ignore => {
                                FieldValidation::Warn
                            }
                        };
                        let mut w = Vec::new();
                        let meta: ObjectMeta = crate::rest::with_stage_buf(|buf| {
                            serde_json::to_writer(&mut *buf, meta_val)
                                .map_err(|e| internal("failed to encode embedded metadata", e))?;
                            rk_wire::decode_json(
                                buf,
                                &DecodeOptions::with_validation(decode_fv),
                                &mut w,
                            )
                            .map_err(|e| {
                                let prefix_unknown = format!("unknown field \"{path}.metadata.");
                                let prefix_dup = format!("duplicate field \"{path}.metadata.");
                                let msg = e
                                    .to_string()
                                    .replace("unknown field \"", &prefix_unknown)
                                    .replace("duplicate field \"", &prefix_dup);
                                ApiError::bad_request(msg)
                            })
                        })?;
                        if !w.is_empty() {
                            if fv == FieldValidation::Warn {
                                let prefix_unknown = format!("unknown field \"{path}.metadata.");
                                let prefix_dup = format!("duplicate field \"{path}.metadata.");
                                warnings.extend(w.into_iter().map(|s| {
                                    s.replace("unknown field \"", &prefix_unknown)
                                        .replace("duplicate field \"", &prefix_dup)
                                }));
                            }
                            *meta_val = crate::rest::with_stage_buf(|out| {
                                rk_wire::encode_json(&meta, out).map_err(|e| {
                                    internal("failed to encode embedded metadata", e)
                                })?;
                                serde_json::from_slice(out)
                                    .map_err(|e| internal("failed to encode embedded metadata", e))
                            })?;
                        }
                    }
                }
            }
            let saved = path.len();
            for (k, child_val) in map.iter_mut() {
                if k == "metadata" && (node.is_embedded_resource() || saved == 0) {
                    continue;
                }
                let Some(child_node) = schema
                    .property(node_id, k)
                    .or_else(|| schema.additional_properties_schema(node_id))
                else {
                    continue;
                };
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(k);
                coerce_embedded_metadata(
                    schema,
                    child_node,
                    child_val,
                    path,
                    fv,
                    warnings,
                    depth + 1,
                )?;
                path.truncate(saved);
            }
        }
        Value::Array(items) => {
            if let Some(item_node) = schema.items(node_id) {
                let saved = path.len();
                for (idx, elem) in items.iter_mut().enumerate() {
                    use core::fmt::Write as _;
                    let _ignored = write!(path, "[{idx}]");
                    coerce_embedded_metadata(
                        schema,
                        item_node,
                        elem,
                        path,
                        fv,
                        warnings,
                        depth + 1,
                    )?;
                    path.truncate(saved);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn diagnostic(d: &rk_schema::FieldDiagnostic) -> String {
    let path = d.path.trim_start_matches('.');
    match d.kind {
        rk_schema::DiagnosticKind::UnknownField => format!("unknown field {path:?}"),
        rk_schema::DiagnosticKind::DuplicateKey => format!("duplicate field {path:?}"),
    }
}

/// Requires `apiVersion` / `kind` of a request body to name `ver`.
pub(crate) fn check_gvk(obj: &Value, crd: &CompiledCrd, ver: &CompiledVersion) -> ApiResult<()> {
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    let av = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
    if kind.is_empty() {
        return Err(ApiError::bad_request(
            "Object 'Kind' is missing in request body",
        ));
    }
    if av.is_empty() {
        return Err(ApiError::bad_request(
            "Object 'apiVersion' is missing in request body",
        ));
    }
    let want = crd.api_version(&ver.name);
    if av != want {
        return Err(ApiError::bad_request(format!(
            "the API version in the data ({av}) does not match the expected API version ({want})"
        )));
    }
    if kind != crd.names.kind {
        return Err(ApiError::bad_request(format!(
            "the kind in the data ({kind}) does not match the expected kind ({})",
            crd.names.kind
        )));
    }
    Ok(())
}

/// The typed `metadata` of `obj` (unknown metadata members are dropped
/// with a warning, or rejected under `Strict`).
pub(crate) fn meta_of(
    obj: &Value,
    fv: FieldValidation,
    warnings: &mut Vec<String>,
) -> ApiResult<ObjectMeta> {
    let Some(m) = obj.get("metadata") else {
        return Ok(ObjectMeta::default());
    };
    if m.is_null() {
        return Ok(ObjectMeta::default());
    }
    let bytes = serde_json::to_vec(m).map_err(|e| internal("failed to encode metadata", e))?;
    let mut w = Vec::new();
    let meta: ObjectMeta =
        rk_wire::decode_json(&bytes, &DecodeOptions::with_validation(fv), &mut w)
            .map_err(|e| ApiError::bad_request(format!("invalid metadata: {e}")))?;
    warnings.extend(
        w.into_iter()
            .map(|s| s.replacen("unknown field \"", "unknown field \"metadata.", 1)),
    );
    Ok(meta)
}

/// The typed `metadata` of a stored / already validated object.
pub(crate) fn stored_meta(obj: &Value) -> ApiResult<ObjectMeta> {
    let mut ignored = Vec::new();
    meta_of(obj, FieldValidation::Ignore, &mut ignored)
}

/// Replaces `obj.metadata` with `meta`.
pub(crate) fn set_meta(obj: &mut Value, meta: &ObjectMeta) -> ApiResult<()> {
    let mut out = Vec::with_capacity(256);
    rk_wire::encode_json(meta, &mut out).map_err(|e| internal("failed to encode metadata", e))?;
    let m: Value =
        serde_json::from_slice(&out).map_err(|e| internal("failed to encode metadata", e))?;
    if let Some(o) = obj.as_object_mut() {
        o.insert("metadata".to_owned(), m);
    }
    Ok(())
}

/// Sets `metadata.resourceVersion` only.
pub(crate) fn set_rv(obj: &mut Value, rv: &str) {
    let Some(o) = obj.as_object_mut() else {
        return;
    };
    let m = o
        .entry("metadata")
        .or_insert_with(|| Value::Object(Map::new()));
    if !m.is_object() {
        *m = Value::Object(Map::new());
    }
    if let Some(m) = m.as_object_mut() {
        if rv.is_empty() {
            m.remove("resourceVersion");
        } else {
            m.insert("resourceVersion".to_owned(), Value::from(rv));
        }
    }
}

/// [`Retype`] of a custom resource at version `ver`, between mutating hooks:
/// `metadata` must decode as `ObjectMeta`, the object is otherwise kept as
/// is (no typed decode drops fields) and defaulted by `ver`'s structural
/// schema (upstream's CR `unstructuredDefaulter`; pruning still happens
/// once, after admission).
pub(crate) struct CrRetype<'a> {
    /// The version the object is in (the request version, or the version
    /// a `MutatingAdmissionPolicy` matched at).
    pub(crate) ver: &'a CompiledVersion,
}

impl Retype for CrRetype<'_> {
    fn canonical_and_defaulted(&self, v: &Value) -> Result<(Value, Value), String> {
        let mut defaulted = v.clone();
        self.defaulted(&mut defaulted)?;
        Ok((v.clone(), defaulted))
    }

    fn defaulted(&self, v: &mut Value) -> Result<(), String> {
        // `metadata` must still decode as `ObjectMeta` (e.g. a mutation
        // turning `metadata.labels` into a list fails closed HERE, before
        // the next hook ever sees it).
        stored_meta(v).map_err(|e| e.message().to_owned())?;
        let mut doc = value_doc(v).map_err(|e| e.message().to_owned())?;
        self.ver
            .schema
            .apply_defaults(&mut doc)
            .map_err(|e| format!("defaulting failed: {}", e.message()))?;
        *v = doc_value(&doc).map_err(|e| e.message().to_owned())?;
        Ok(())
    }
}

/// `None`-strategy conversion of `obj` to version `to`: `apiVersion` is
/// rewritten, then the object is pruned to and defaulted by `to`'s
/// structural schema (upstream `schemaCoercingConverter` +
/// `unstructuredDefaulter`).
///
/// For `strategy: Webhook` CRDs an object whose `apiVersion` differs from
/// `to` is first converted by the conversion webhook (strictly verified,
/// failing closed; made asynchronously through the caller's conversion
/// context, [`super::convert_ctx::with_conversions`]); `strategy: None`
/// never takes that branch (one `Option` check).
pub(crate) fn convert(mut obj: Value, crd: &CompiledCrd, to: &CompiledVersion) -> ApiResult<Value> {
    if let Some(conv) = crd.conversion.as_ref() {
        let desired = crd.api_version(&to.name);
        if obj.get("apiVersion").and_then(Value::as_str) != Some(desired.as_str()) {
            obj = super::convert_ctx::webhook_convert(conv, &obj, &desired)?;
        }
    }
    coerce(obj, crd, to)
}

/// The schema half of [`convert`]: `apiVersion` / `kind` set to `to`, then
/// pruned to and defaulted by `to`'s structural schema. Never calls a
/// conversion webhook (also used on bare `{"status": …}` fragments, which
/// are never sent to one).
fn coerce(mut obj: Value, crd: &CompiledCrd, to: &CompiledVersion) -> ApiResult<Value> {
    if let Some(o) = obj.as_object_mut() {
        o.insert(
            "apiVersion".to_owned(),
            Value::from(crd.api_version(&to.name)),
        );
        o.insert("kind".to_owned(), Value::from(crd.names.kind.clone()));
    }
    stored_view(&value_doc(&obj)?, to)
}

/// Both the single-parse read path and version conversion must retain
/// legacy map members. New or edited members are pruned on the write path.
fn stored_view(doc: &DynDoc, to: &CompiledVersion) -> ApiResult<Value> {
    let mut doc = to
        .schema
        .prune_stored(doc)
        .map_err(|e| internal("pruning failed", e.message()))?;
    to.schema
        .apply_defaults(&mut doc)
        .map_err(|e| internal("defaulting failed", e.message()))?;
    doc_value(&doc)
}

/// Finish pruning a write candidate after a merge, a mutation or a
/// change of schema. Conversion preserves stored data, but the candidate
/// can also contain new fields. Only an unchanged value at the same path
/// in this attempt's old object is entitled to stored pruning. As with
/// other post-decode pruning, these are not client decoding diagnostics.
pub(crate) fn ratchet_candidate(
    obj: Value,
    ver: &CompiledVersion,
    old: Option<&Value>,
) -> ApiResult<Value> {
    if !ver.schema.has_stored_relaxation() {
        return Ok(obj);
    }
    let old = match old {
        Some(o) => value_doc(o)?,
        None => DynDoc::null(),
    };
    let kept = ver
        .schema
        .ratchet_stored(&value_doc(&obj)?, &old, rk_schema::FieldValidation::Ignore)
        .map_err(|e| internal("pruning failed", e.message()))?;
    doc_value(&kept.doc)
}

/// Storage bytes of `obj` (converted to the storage version, no
/// `resourceVersion`).
pub(crate) fn encode_storage(obj: &Value, crd: &CompiledCrd) -> ApiResult<Vec<u8>> {
    let storage = crd
        .storage()
        .ok_or_else(|| ApiError::internal("custom resource definition has no storage version"))?;
    let mut v = convert(obj.clone(), crd, storage)?;
    set_rv(&mut v, "");
    // F-347: stored bytes carry Go's float spelling (`1`, not `1.0`), as
    // upstream's etcd values do; rc16 `1.0` still decodes to the same value.
    rk_crd::gojson::to_vec(&v).map_err(|e| internal("failed to encode object", e))
}

/// The part of a request-version object a subresource write splices into
/// the stored object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Splice {
    /// `/status`: `status` + `metadata`.
    Status,
    /// `/scale`: the `specReplicasPath` value + `metadata`.
    Scale,
    /// Deletion marking / finalizer bookkeeping: `metadata` only.
    Metadata,
}

/// `{"status": s}` (`{}` without one): what [`convert`] prunes / defaults
/// for a status splice.
fn status_only(s: Option<&Value>) -> Value {
    let mut only = Map::new();
    if let Some(s) = s {
        only.insert("status".to_owned(), s.clone());
    }
    Value::Object(only)
}

/// `status` of `s` pruned and defaulted by version `ver`'s schema (schema
/// only: a bare status fragment is never sent to a conversion webhook).
fn status_at(
    s: Option<&Value>,
    crd: &CompiledCrd,
    ver: &CompiledVersion,
) -> ApiResult<Option<Value>> {
    Ok(coerce(status_only(s), crd, ver)?.get("status").cloned())
}

/// `status` of `s` pruned by version `ver`'s schema WITHOUT applying its
/// defaults: what a retried `/status` write may touch through `ver`.
/// Defaulting a member here would make it look submitted (or visible) and
/// overwrite its stored value; defaults run only once the submission is
/// merged into the stored status (on the full candidate).
fn status_pruned(s: Option<&Value>, ver: &CompiledVersion) -> ApiResult<Option<Value>> {
    let doc = value_doc(&status_only(s))?;
    let doc = ver
        .schema
        .prune_stored(&doc)
        .map_err(|e| internal("pruning failed", e.message()))?;
    Ok(doc_value(&doc)?.get("status").cloned())
}

/// The request version's schema of `status` (list item correlation).
fn status_schema(ver: &CompiledVersion) -> Option<Value> {
    ver.openapi_json()
        .get_mut("properties")
        .and_then(Value::as_object_mut)
        .and_then(|p| p.remove("status"))
}

/// The status a `/status` write splices into the stored status `old`:
/// the submitted `obj.status` (prepared at version `seen`) pruned — never
/// defaulted — by the live request version `ver`, overwriting only the
/// stored members BOTH versions declare — members `seen` hid (the client
/// never saw them, e.g. newly exposed by `ver`, even with a `default`) or
/// `ver` hides (no longer writable through it) keep their stored value.
/// Defaulting ([`default_status_at`]), schema and CEL validation run
/// afterwards, on the merged candidate.
fn splice_status(
    old: Option<&Value>,
    obj: &Value,
    crd: &CompiledCrd,
    (seen, ver): (&CompiledVersion, &CompiledVersion),
) -> ApiResult<Option<Value>> {
    let sent = obj.get("status");
    let Some(old) = old else {
        return if core::ptr::eq(seen, ver) {
            Ok(sent.cloned())
        } else {
            status_pruned(sent, ver)
        };
    };
    // What the request version shows of the stored status: every stored
    // field it does not declare (recursively) survives.
    let mut visible = status_at(Some(old), crd, seen)?;
    let mut new = sent.cloned();
    if !core::ptr::eq(seen, ver) {
        visible = status_pruned(visible.as_ref(), ver)?;
        new = status_pruned(sent, ver)?;
    }
    let schema = status_schema(ver);
    Ok(keep_undeclared(
        old,
        visible.as_ref().unwrap_or(&Value::Null),
        new,
        schema.as_ref(),
    ))
}

/// The merged status `merged` with the live request version `ver`'s
/// defaults applied — exactly like a fresh write through `ver`, so a member
/// absent from the stored status that `ver` newly defaults is persisted
/// (never only shown in the response) — while members `ver` does not
/// declare (storage-only) stay intact. Defaults only fill absent members:
/// a stored value (also one the request never saw) is kept.
///
/// List items are correlated by POSITION ([`Correlate::Position`]):
/// defaulting keeps every list's order and length, while a default may
/// fill an item's `x-kubernetes-list-map-keys` (absent from `merged`,
/// present once defaulted), so a key lookup would miss the item and drop
/// its storage-only members.
fn default_status_at(
    merged: Option<Value>,
    crd: &CompiledCrd,
    ver: &CompiledVersion,
) -> ApiResult<Option<Value>> {
    let defaulted = status_at(merged.as_ref(), crd, ver)?;
    let Some(m) = merged else {
        return Ok(defaulted);
    };
    let visible = status_pruned(Some(&m), ver)?;
    Ok(merge_undeclared(
        &m,
        visible.as_ref().unwrap_or(&Value::Null),
        defaulted,
        status_schema(ver).as_ref(),
        Correlate::Position,
    ))
}

/// Whether the `/status` submission `obj` (prepared at version `seen`
/// against the stored bytes `raw`) replays unchanged under the live
/// request version `ver`: re-applying only what `ver` lets it write onto
/// the status `seen` showed must reproduce the submission exactly. A
/// submitted change to a member `ver` no longer declares is ambiguous
/// (`false`: the write is a `409`, never silently dropped or persisted).
pub(crate) fn status_replays(
    raw: &[u8],
    obj: &Value,
    crd: &CompiledCrd,
    seen: &CompiledVersion,
    ver: &CompiledVersion,
) -> ApiResult<bool> {
    let stored: Value =
        serde_json::from_slice(raw).map_err(|e| internal("failed to decode stored object", e))?;
    let shown = status_at(stored.get("status"), crd, seen)?;
    let shown_live = status_pruned(shown.as_ref(), ver)?;
    let sent_live = status_pruned(obj.get("status"), ver)?;
    let replay = match shown.as_ref() {
        Some(s) => keep_undeclared(
            s,
            shown_live.as_ref().unwrap_or(&Value::Null),
            sent_live,
            status_schema(ver).as_ref(),
        ),
        None => sent_live,
    };
    Ok(status_at(replay.as_ref(), crd, seen)? == status_at(obj.get("status"), crd, seen)?)
}

/// Storage bytes of a subresource write: only `part` of `obj` (prepared at
/// version `seen`, written through the live request version `ver`; the
/// same version on a first attempt) replaces the corresponding fields of
/// the stored object `raw`, so fields the request version does not declare
/// (a storage-only `spec` member) survive a `/status` or `/scale` write
/// through an older version. The result is converted to the (current)
/// storage version.
pub(crate) fn splice_storage(
    raw: &[u8],
    obj: &Value,
    part: Splice,
    crd: &CompiledCrd,
    (seen, ver): (&CompiledVersion, &CompiledVersion),
) -> ApiResult<Vec<u8>> {
    let storage = crd
        .storage()
        .ok_or_else(|| ApiError::internal("custom resource definition has no storage version"))?;
    let mut stored: Value =
        serde_json::from_slice(raw).map_err(|e| internal("failed to decode stored object", e))?;
    match part {
        // A `strategy: Webhook` CRD written through a non-storage version:
        // the status shapes may differ, so the FULL stored object is
        // converted to the request version, the status spliced there, and
        // the full candidate converted back (a webhook only ever sees
        // complete objects). Through the storage version no conversion is
        // made at all.
        //
        // Two phases, each awaited before the next: the forward conversion
        // must have produced the REAL request-version object (every field
        // of that version intact) before the status is spliced onto it, and
        // the reverse conversion must have completed before its result is
        // used ([`super::convert_ctx::settled`]) — a relabelled cache-miss
        // placeholder is never spliced, converted back or sent to the
        // webhook.
        Splice::Status if crd.conversion.is_some() && ver.name != storage.name => {
            let mut at_req = convert(stored.clone(), crd, ver)?;
            super::convert_ctx::settled()?;
            let merged = splice_status(at_req.get("status"), obj, crd, (seen, ver))?;
            let merged = default_status_at(merged, crd, ver)?;
            put_status(&mut at_req, merged);
            let back = convert(at_req, crd, storage)?;
            super::convert_ctx::settled()?;
            put_status(&mut stored, back.get("status").cloned());
        }
        Splice::Status => {
            let merged = splice_status(stored.get("status"), obj, crd, (seen, ver))?;
            // Default by the live request version (keeping storage-only
            // members), then prune / default by the storage schema.
            let merged = default_status_at(merged, crd, ver)?;
            put_status(&mut stored, status_at(merged.as_ref(), crd, storage)?);
        }
        Splice::Scale => {
            if let Some(from) = ver.scale.as_ref() {
                let to = storage.scale.as_ref().unwrap_or(from);
                if let Some(v) = get_path(obj, &from.spec_replicas_path) {
                    set_path(&mut stored, &to.spec_replicas_path, v.clone());
                }
            }
        }
        Splice::Metadata => {}
    }
    if let (Some(s), Some(m)) = (stored.as_object_mut(), obj.get("metadata")) {
        s.insert("metadata".to_owned(), m.clone());
    }
    let mut v = convert(stored, crd, storage)?;
    set_rv(&mut v, "");
    rk_crd::gojson::to_vec(&v).map_err(|e| internal("failed to encode object", e))
}

/// `new` (a client's object at some version) with every member of the
/// stored `old` that the request version does not declare — absent from
/// `visible`, `old` as that version shows it — put back, recursing into
/// objects present on all three sides and into the items of lists of
/// objects (`schema`: the request version's schema of the value, for list
/// item correlation, [`keep_undeclared_items`]). Declared members take `new`'s value
/// (or removal); scalars and unmatched list items are taken as sent.
pub(crate) fn keep_undeclared(
    old: &Value,
    visible: &Value,
    new: Option<Value>,
    schema: Option<&Value>,
) -> Option<Value> {
    merge_undeclared(old, visible, new, schema, Correlate::Keys)
}

/// How [`keep_undeclared_items`] correlates an incoming list item with a
/// stored one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Correlate {
    /// A client's list (items may be added, removed or reordered): by
    /// `x-kubernetes-list-map-keys`, else by position or declared content.
    Keys,
    /// `new` is `old` defaulted (order and length kept, list-map keys
    /// possibly filled in): by position whenever the lengths agree.
    Position,
}

/// [`keep_undeclared`] with an explicit list item correlation `by`.
fn merge_undeclared(
    old: &Value,
    visible: &Value,
    new: Option<Value>,
    schema: Option<&Value>,
    by: Correlate,
) -> Option<Value> {
    if let (Value::Array(old_a), Value::Array(vis_a)) = (old, visible) {
        if old_a.len() == vis_a.len() {
            if let Some(Value::Array(new_a)) = new {
                return Some(Value::Array(keep_undeclared_items(
                    old_a, vis_a, new_a, schema, by,
                )));
            }
        }
    }
    let Some(old_m) = old.as_object() else {
        return new;
    };
    let vis_m = visible.as_object();
    let removed = new.is_none();
    let mut out = match new {
        Some(Value::Object(m)) => m,
        // A non-object replaces the whole value.
        Some(other) => return Some(other),
        None => Map::new(),
    };
    let props = schema.and_then(|s| s.get("properties"));
    let extra = schema.and_then(|s| s.get("additionalProperties"));
    for (k, ov) in old_m {
        match vis_m.and_then(|m| m.get(k)) {
            None => {
                out.entry(k.clone()).or_insert_with(|| ov.clone());
            }
            Some(vv) => {
                if let Some(nv) = out.remove(k) {
                    let child = props.and_then(|p| p.get(k)).or(extra);
                    if let Some(merged) = merge_undeclared(ov, vv, Some(nv), child, by) {
                        out.insert(k.clone(), merged);
                    }
                }
            }
        }
    }
    // Removed by the client with nothing undeclared to keep: stays removed.
    (!(removed && out.is_empty())).then_some(Value::Object(out))
}

/// [`keep_undeclared`] over list items: each item of `new` that
/// correlates with a stored item (`old[i]`, shown as `visible[i]`) gets
/// that item's undeclared members back; other items are taken as sent.
///
/// With `x-kubernetes-list-type: map`, an item correlates with the first
/// unmatched stored item of equal `x-kubernetes-list-map-keys`; otherwise
/// (atomic / set / undeclared lists) with the item at the same position
/// when the list kept its length, or else with the first unmatched stored
/// item equal to it in every declared field. Linear: the stored items are
/// indexed once ([`ItemIndex`]) instead of being rescanned per incoming
/// item, and the positional case needs no index at all. With
/// [`Correlate::Position`] every list that kept its length (map lists
/// too) correlates by position.
fn keep_undeclared_items(
    old: &[Value],
    visible: &[Value],
    new: Vec<Value>,
    schema: Option<&Value>,
    by: Correlate,
) -> Vec<Value> {
    let items = schema.and_then(|s| s.get("items"));
    let map_keys: Option<Vec<&str>> = schema
        .filter(|s| s.get("x-kubernetes-list-type").and_then(Value::as_str) == Some("map"))
        .and_then(|s| s.get("x-kubernetes-list-map-keys"))
        .and_then(Value::as_array)
        .map(|keys| keys.iter().filter_map(Value::as_str).collect())
        .filter(|keys: &Vec<&str>| !keys.is_empty());
    let positional = (map_keys.is_none() || by == Correlate::Position) && new.len() == old.len();
    let mut index = (!positional).then(|| ItemIndex::new(visible, map_keys));
    let mut out = Vec::with_capacity(new.len());
    for (pos, item) in new.into_iter().enumerate() {
        let hit = match index.as_mut() {
            Some(ix) => ix.take(&item),
            None => Some(pos),
        };
        let (Some(ov), Some(vv)) = (
            hit.and_then(|i| old.get(i)),
            hit.and_then(|i| visible.get(i)),
        ) else {
            out.push(item);
            continue;
        };
        // `Some` in, `Some` out: a present item is never dropped.
        out.extend(merge_undeclared(ov, vv, Some(item), items, by));
    }
    out
}

/// The stored items of a list (as the request version shows them), indexed
/// once by their correlation key — the `x-kubernetes-list-map-keys` tuple
/// of a map list, else the whole declared item — so that every incoming
/// item finds its stored counterpart in `O(1)` amortized. Each bucket keeps
/// its unmatched indices in ascending order and an index leaves its bucket
/// once matched, so duplicate keys are consumed first-to-last and hash
/// collisions are resolved by an exact comparison. Items are hashed with a
/// per-index random key ([`RandomState`]), so client-chosen list items
/// cannot be crafted to collide; the buckets are keyed by those pre-hashed
/// `u64`s directly ([`PreHashed`]).
struct ItemIndex<'v> {
    visible: &'v [Value],
    map_keys: Option<Vec<&'v str>>,
    state: RandomState,
    buckets: HashMap<u64, VecDeque<usize>, BuildHasherDefault<PreHashed>>,
}

/// Identity hasher for keys that already are random-keyed 64-bit hashes.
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

impl<'v> ItemIndex<'v> {
    fn new(visible: &'v [Value], map_keys: Option<Vec<&'v str>>) -> Self {
        let mut ix = ItemIndex {
            visible,
            map_keys,
            state: RandomState::new(),
            buckets: HashMap::with_capacity_and_hasher(
                visible.len(),
                BuildHasherDefault::default(),
            ),
        };
        for (i, v) in visible.iter().enumerate() {
            let h = ix.key_hash(v);
            ix.buckets.entry(h).or_default().push_back(i);
        }
        ix
    }

    fn key_hash(&self, v: &Value) -> u64 {
        let mut h = self.state.build_hasher();
        match &self.map_keys {
            Some(keys) => {
                for k in keys {
                    match v.get(*k) {
                        Some(x) => {
                            h.write_u8(1);
                            hash_value(x, &mut h, &self.state);
                        }
                        None => h.write_u8(0),
                    }
                }
            }
            None => hash_value(v, &mut h, &self.state),
        }
        h.finish()
    }

    /// The first unmatched stored item correlating with `item` (consumed).
    fn take(&mut self, item: &Value) -> Option<usize> {
        if self.map_keys.is_some() && !item.is_object() {
            return None;
        }
        let h = self.key_hash(item);
        let Self {
            visible,
            map_keys,
            buckets,
            ..
        } = self;
        let map_keys = map_keys.as_deref();
        let same = |stored: &Value| match map_keys {
            Some(keys) => keys.iter().all(|k| stored.get(*k) == item.get(*k)),
            None => stored == item,
        };
        let bucket = buckets.get_mut(&h)?;
        let at = bucket
            .iter()
            .position(|&i| visible.get(i).is_some_and(&same))?;
        bucket.remove(at)
    }
}

/// Feeds `v` into `h` consistently with `Value`'s `==` (object members are
/// combined order-independently, each hashed with `state`).
fn hash_value(v: &Value, h: &mut impl Hasher, state: &RandomState) {
    match v {
        Value::Null => h.write_u8(0),
        Value::Bool(b) => {
            h.write_u8(1);
            h.write_u8(u8::from(*b));
        }
        Value::Number(n) => {
            h.write_u8(2);
            if let Some(u) = n.as_u64() {
                h.write_u8(0);
                h.write_u64(u);
            } else if let Some(i) = n.as_i64() {
                h.write_u8(1);
                h.write_i64(i);
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                h.write_u8(2);
                h.write_u64(if f == 0.0 { 0 } else { f.to_bits() });
            }
        }
        Value::String(s) => {
            h.write_u8(3);
            h.write(s.as_bytes());
            h.write_u8(0xff);
        }
        Value::Array(a) => {
            h.write_u8(4);
            h.write_usize(a.len());
            for x in a {
                hash_value(x, h, state);
            }
        }
        Value::Object(m) => {
            h.write_u8(5);
            h.write_usize(m.len());
            let mut acc = 0u64;
            for (k, x) in m {
                let mut e = state.build_hasher();
                e.write(k.as_bytes());
                e.write_u8(0xff);
                hash_value(x, &mut e, state);
                acc = acc.wrapping_add(e.finish());
            }
            h.write_u64(acc);
        }
    }
}

/// Decodes stored bytes as version `ver` with `resourceVersion = rv`.
///
/// Fast path parses `raw` ONCE via [`DynDoc`] (using thread-local
/// [`ParseScratch`]), prunes and defaults in place, and converts directly to
/// [`serde_json::Value`] — eliminating 2 of the 3 JSON parses on every CR
/// GET / LIST / WATCH.
pub(crate) fn decode_storage(
    raw: &[u8],
    crd: &CompiledCrd,
    ver: &CompiledVersion,
    rv: &str,
) -> ApiResult<Value> {
    let doc =
        parse_doc_with_scratch(raw).map_err(|e| internal("failed to decode stored object", e))?;
    let desired = crd.api_version(&ver.name);
    if let Some(conv) = crd.conversion.as_ref() {
        if doc.api_version() != Some(desired.as_str()) {
            let v = value_ref_to_json(doc.root_ref());
            let converted = super::convert_ctx::webhook_convert(conv, &v, &desired)?;
            let mut out = coerce(converted, crd, ver)?;
            set_rv(&mut out, rv);
            return Ok(out);
        }
    }
    let mut v = stored_view(&doc, ver)?;
    if let Some(o) = v.as_object_mut() {
        o.insert("apiVersion".to_owned(), Value::from(desired));
        o.insert("kind".to_owned(), Value::from(crd.names.kind.clone()));
    }
    set_rv(&mut v, rv);
    Ok(v)
}

/// `obj` without `metadata` (and without `status` when `drop_status`): the
/// generation-relevant content.
pub(crate) fn spec_view(obj: &Value, drop_status: bool) -> Value {
    let mut v = obj.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("metadata");
        o.remove("apiVersion");
        o.remove("kind");
        if drop_status {
            o.remove("status");
        }
    }
    v
}

/// Replaces (or removes) `obj.status` with `status`.
pub(crate) fn put_status(obj: &mut Value, status: Option<Value>) {
    if let Some(o) = obj.as_object_mut() {
        match status {
            Some(s) => {
                o.insert("status".to_owned(), s);
            }
            None => {
                o.remove("status");
            }
        }
    }
}

/// Which part of a custom resource a write validates against the schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    /// The main resource (create, update, `/scale`): the whole object.
    Object,
    /// A `/status` write: only `status`, from the status schema's own node
    /// (`customresource/validator.go:111-113`): causes are
    /// `status.<path>`, messages name the path below `status`, and nothing
    /// else (such as an unchanged `metadata.name` a later schema rejects) is
    /// revalidated (F-333 audit2 A2-03/A2-06).
    Status,
}

/// Validation of a custom resource write: metadata (create or update),
/// structural schema (with KEP-4008 ratcheting on update; see [`Scope`])
/// and `x-kubernetes-validations` (with `oldSelf` correlation).
pub(crate) fn validate(
    crd: &CompiledCrd,
    ver: &CompiledVersion,
    obj: &Value,
    meta: &ObjectMeta,
    old: Option<(&Value, &ObjectMeta)>,
    scope: Scope,
) -> ApiResult<()> {
    let mp = FieldPath::new("metadata");
    let mut errs = validate_generic_object_meta(meta, crd.namespaced, name_is_dns_subdomain, &mp);
    if let Some((_, om)) = old {
        errs.append(validate_generic_object_meta_update(meta, om, &mp));
    }
    let mut causes: Vec<StatusCause> = errs
        .iter()
        .map(rk_api_meta::validation::FieldError::to_cause)
        .collect();
    let doc = value_doc(obj)?;
    let old_doc = match old {
        Some((o, _)) => Some(value_doc(o)?),
        None => None,
    };
    let schema_errs = match (&old_doc, scope) {
        (od, Scope::Status) => ver
            .schema
            .validate_update_property("status", &doc, od.as_ref()),
        (Some(od), Scope::Object) => ver.schema.validate_update(&doc, od),
        (None, Scope::Object) => ver.schema.validate(&doc),
    };
    causes.extend(
        schema_errs
            .iter()
            .map(rk_schema::ValidationError::to_status_cause),
    );
    ver.cel.validate(
        doc.root_ref(),
        old_doc.as_ref().map(DynDoc::root_ref),
        &mut causes,
    );
    if causes.is_empty() {
        return Ok(());
    }
    Err(ApiError::from_status(Status::unprocessable(
        &crd.group,
        &crd.names.kind,
        &meta.name,
        causes,
    )))
}

/// The value at a simple JSONPath (`.spec.replicas`).
pub(crate) fn get_path<'v>(obj: &'v Value, path: &str) -> Option<&'v Value> {
    path.trim_start_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .try_fold(obj, |v, seg| v.get(seg))
}

/// Sets the value at a simple JSONPath, creating intermediate objects.
pub(crate) fn set_path(obj: &mut Value, path: &str, val: Value) {
    let segs: Vec<&str> = path
        .trim_start_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();
    let Some((last, parents)) = segs.split_last() else {
        return;
    };
    let mut cur = obj;
    for seg in parents {
        if !cur.get(*seg).is_some_and(Value::is_object) {
            if let Some(o) = cur.as_object_mut() {
                o.insert((*seg).to_owned(), Value::Object(Map::new()));
            }
        }
        let Some(next) = cur.get_mut(*seg) else {
            return;
        };
        cur = next;
    }
    if let Some(o) = cur.as_object_mut() {
        o.insert((*last).to_owned(), val);
    }
}

/// A field-selector value of `obj`: `metadata.name`, `metadata.namespace`
/// and the version's `selectableFields`.
pub(crate) fn field_of(ver: &CompiledVersion, obj: &Value, label: &str) -> Option<String> {
    let m = obj.get("metadata");
    match label {
        "metadata.name" => Some(
            m.and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        ),
        "metadata.namespace" => Some(
            m.and_then(|m| m.get("namespace"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        ),
        f if ver.selectable_fields.iter().any(|s| s == f) => Some(match get_path(obj, f) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_resource_metadata_coerces_and_validates_strict() {
        let schema_json = r#"{
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "embedded": {
                            "type": "object",
                            "x-kubernetes-embedded-resource": true
                        }
                    }
                }
            }
        }"#;
        let schema = rk_schema::CompiledSchema::from_json_str(schema_json).expect("compile");
        assert!(schema.has_embedded_resources());
        let raw = br#"{
            "apiVersion": "example.io/v1",
            "kind": "Wrapper",
            "metadata": {"name": "w1"},
            "spec": {
                "embedded": {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "inner", "labels": {"a": "b"}, "unknownMetaField": 1}
                }
            }
        }"#;

        let mut v_strict: Value = serde_json::from_slice(raw).expect("json");
        let mut warnings = Vec::new();
        let err = coerce_embedded_metadata(
            &schema,
            schema.root(),
            &mut v_strict,
            &mut String::new(),
            FieldValidation::Strict,
            &mut warnings,
            0,
        )
        .expect_err("strict must reject unknown embedded metadata field");
        assert_eq!(err.code(), 400);
        assert!(
            err.message()
                .contains("unknown field \"spec.embedded.metadata.unknownMetaField\""),
            "unexpected error: {}",
            err.message()
        );

        let mut v_warn: Value = serde_json::from_slice(raw).expect("json");
        let mut warn_list = Vec::new();
        coerce_embedded_metadata(
            &schema,
            schema.root(),
            &mut v_warn,
            &mut String::new(),
            FieldValidation::Warn,
            &mut warn_list,
            0,
        )
        .expect("warn must prune unknown embedded metadata field");
        assert!(
            warn_list
                .iter()
                .any(|w| w.contains("unknown field \"spec.embedded.metadata.unknownMetaField\"")),
            "missing warning: {warn_list:?}"
        );
        let embedded_meta = v_warn
            .pointer("/spec/embedded/metadata")
            .and_then(Value::as_object)
            .expect("embedded metadata object");
        assert_eq!(
            embedded_meta.get("name").and_then(Value::as_str),
            Some("inner")
        );
        assert!(!embedded_meta.contains_key("unknownMetaField"));

        let mut v_ignore: Value = serde_json::from_slice(raw).expect("json");
        let mut ignore_list = Vec::new();
        coerce_embedded_metadata(
            &schema,
            schema.root(),
            &mut v_ignore,
            &mut String::new(),
            FieldValidation::Ignore,
            &mut ignore_list,
            0,
        )
        .expect("ignore must silently prune unknown embedded metadata field");
        assert!(ignore_list.is_empty());
        assert!(
            !v_ignore
                .pointer("/spec/embedded/metadata")
                .and_then(Value::as_object)
                .expect("embedded metadata object")
                .contains_key("unknownMetaField")
        );
    }
}
