//! Server-side apply and `metadata.managedFields` tracking glue between the
//! REST layer / [`crate::ApiPipeline`] and [`rk_ssa::smd`]
//! (`k8s.io/apiserver/pkg/endpoints/handlers` + `managedfields`):
//!
//! * every POST / PUT / PATCH (main resource, `status`, `scale`,
//!   `finalize`) runs [`track_with_live_doc_erased`] with the request's field
//!   manager (`fieldManager`, else the `User-Agent` prefix —
//!   `managerOrUserAgent`) before admission, exactly where upstream runs
//!   `UpdateNoErrors`;
//! * `PATCH` with `application/apply-patch+yaml` runs [`apply_erased`]
//!   (bounded, fail-closed YAML via [`rk_ssa::yaml`]) and the write keeps the
//!   managed fields the apply computed ([`Tracking::Applied`]);
//! * `fieldManager` / `force` option validation is the upstream
//!   `ValidateCreateOptions` / `ValidateUpdateOptions` /
//!   `ValidatePatchOptions` (`422 Invalid`, group `meta.k8s.io`).
//!
//! Field scopes (`ResetFieldsStrategy`): the main resource of a kind with a
//! `status` subresource never owns `status`; the `status` subresource owns
//! what the kind's status strategy lets it write ([`ApiKind::STATUS_RESET`]:
//! only `status`, or — e.g. Services — everything but `spec`, so metadata
//! labels / annotations too); `finalize` never owns `status`.
//!
//! `/scale` applies run in `autoscaling/v1.Scale` space ([`apply_scale`]):
//! the parent's `spec.replicas` owners are mapped to `Scale` managers and
//! back (`ScaleHandler`), so a `Scale` apply conflicts with (or, forced,
//! takes over from) the parent's `spec.replicas` manager.

use std::any::TypeId;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use rk_api_autoscaling::Scale;
use rk_api_coordination::Lease;
use rk_api_meta::schema::Message;
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath};
use rk_api_meta::{ManagedFieldsEntry, Time};
use rk_ssa::smd::{self, FIELD_MANAGER_MAX_LENGTH, FieldScope, Target, Tracked, Value};
use rk_ssa::yaml::{self, YamlLimits};
use rk_wire::{DecodeOptions, FieldValidation};

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::registry::{ResourceDef, ResourceId, SUB_STATUS};

/// How a write maintains `metadata.managedFields`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tracking<'a> {
    /// Untracked internal write (controllers' direct pipeline calls): a
    /// create stores no managed fields, an update keeps the live object's.
    #[default]
    Off,
    /// A tracked non-apply write by this field manager.
    Update(&'a str),
    /// A server-side apply result: the object already carries the managed
    /// fields [`apply_erased`] computed.
    Applied,
}

impl Tracking<'_> {
    /// `true` unless [`Tracking::Off`].
    #[must_use]
    pub const fn is_on(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// `managerOrUserAgent` (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/create.go:259-284`):
/// the explicit `fieldManager`, else the `User-Agent` up to the first `/`,
/// printable characters only, capped at 128 bytes. An empty result becomes
/// `"unknown"` inside `rk_ssa::smd` (matching upstream
/// `staging/src/k8s.io/apimachinery/pkg/util/managedfields/internal/buildmanagerinfo.go:70-72`).
#[must_use]
pub fn manager_or_user_agent(manager: &str, user_agent: &str) -> String {
    if !manager.is_empty() {
        return manager.to_owned();
    }
    let prefix = user_agent.split('/').next().unwrap_or("");
    let mut out = String::new();
    for c in prefix.chars().filter(|&c| rk_api_meta::is_print(c)) {
        if out.len() + c.len_utf8() > FIELD_MANAGER_MAX_LENGTH {
            break;
        }
        out.push(c);
    }
    out
}

/// `ValidateFieldManager` (`fieldManager` path).
fn validate_field_manager(manager: &str, errs: &mut ErrorList) {
    let path = FieldPath::new("fieldManager");
    if manager.len() > FIELD_MANAGER_MAX_LENGTH {
        let max = i64::try_from(FIELD_MANAGER_MAX_LENGTH).unwrap_or(i64::MAX);
        errs.push(FieldError::too_long(&path, max));
    }
    for (i, c) in manager.char_indices() {
        if !rk_api_meta::is_print(c) {
            errs.push(FieldError::invalid(
                &path,
                manager,
                format!("invalid character U+{:04X} (at position {i})", u32::from(c)),
            ));
        }
    }
}

#[cold]
#[inline(never)]
fn options_invalid(kind: &str, errs: &ErrorList) -> ApiError {
    ApiError::invalid("meta.k8s.io", kind, "", errs)
}

/// `ValidateCreateOptions` / `ValidateUpdateOptions` (`kind` =
/// `CreateOptions` / `UpdateOptions`): the `fieldManager` checks.
pub(crate) fn check_write_options(kind: &str, manager: &str) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    validate_field_manager(manager, &mut errs);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(options_invalid(kind, &errs))
    }
}

/// `ValidatePatchOptions`: `force` only on apply, `fieldManager` required
/// on apply, then the `fieldManager` checks.
pub(crate) fn check_patch_options(
    is_apply: bool,
    manager: &str,
    force: Option<bool>,
) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    if !is_apply && force.is_some() {
        errs.push(FieldError::forbidden(
            &FieldPath::new("force"),
            "may not be specified for non-apply patch",
        ));
    }
    if is_apply && manager.is_empty() {
        errs.push(FieldError::required(
            &FieldPath::new("fieldManager"),
            "is required for apply patch",
        ));
    }
    validate_field_manager(manager, &mut errs);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(options_invalid("PatchOptions", &errs))
    }
}

/// `ResetFieldsStrategy` of kind `K` for subresource `sub`.
///
/// For `"ephemeralcontainers"`, upstream defines `GetResetFieldsFilter()` on
/// `podEphemeralContainersStrategy` (`pkg/registry/core/pod/strategy.go:359`),
/// but `EphemeralContainersREST` (`pkg/registry/core/pod/storage/storage.go:395-422`)
/// implements neither `rest.ResetFieldsStrategy` nor `rest.ResetFieldsFilterStrategy`,
/// and `ephemeralContainersStore` (`storage.go:110-111`) only swaps `UpdateStrategy`
/// onto a copy of the main store without exposing a reset filter on the REST wrapper.
/// The handler installer (`k8s.io/apiserver/pkg/endpoints/installer.go:703-714`)
/// therefore passes a `nil` reset-fields filter to `NewDefaultFieldManager`, so live
/// v1.37.3 applies no ephemeral reset filter and `"ephemeralcontainers"` falls
/// through to [`FieldScope::All`].
fn scope_ops(ops: &crate::erased::KindOps, sub: &str) -> FieldScope {
    use rk_ssa::smd::PathMatcherStep::{Any, Field};
    const STATUS: &[&str] = &["status"];
    // `podResizeStrategy.GetResetFieldsFilter` (+ pod-level `spec.resources`
    // for `InPlacePodLevelResourcesVerticalScaling`).
    const RESIZE_PATHS: &[&[rk_ssa::smd::PathMatcherStep]] = &[
        &[Field("spec"), Field("containers"), Any, Field("resources")],
        &[
            Field("spec"),
            Field("containers"),
            Any,
            Field("resizePolicy"),
        ],
        &[
            Field("spec"),
            Field("initContainers"),
            Any,
            Field("resources"),
        ],
        &[
            Field("spec"),
            Field("initContainers"),
            Any,
            Field("resizePolicy"),
        ],
        &[Field("spec"), Field("resources")],
    ];
    match sub {
        "status" => ops
            .status_reset
            .map_or(FieldScope::Only(STATUS), FieldScope::Reset),
        "approval" => ops
            .approval_reset
            .map_or(FieldScope::Only(STATUS), FieldScope::Reset),
        "resize" => FieldScope::Include(RESIZE_PATHS),
        "" | "finalize" => {
            if let Some(reset) = ops.main_reset {
                FieldScope::Reset(reset)
            } else if ops.def.sub & SUB_STATUS != 0 {
                FieldScope::Exclude(STATUS)
            } else {
                FieldScope::All
            }
        }
        _ => FieldScope::All,
    }
}

/// The unstructured form of a message (its canonical JSON, staged through a
/// reusable thread-local buffer to avoid per-call intermediate allocations).
pub(crate) fn to_value<M: Message>(m: &M) -> ApiResult<Value> {
    crate::rest::with_stage_json(m, value_of)
}

/// Non-generic [`to_value`] over a type-erased built-in object.
pub(crate) fn to_value_erased(m: &dyn crate::erased::DynApiObj) -> ApiResult<Value> {
    crate::rest::with_stage_json_erased(m, value_of)
}

/// `to_value(&M::default())`, computed once per message type.
fn empty_value<M: Message + Default + 'static>() -> ApiResult<Arc<Value>> {
    static CACHE: OnceLock<RwLock<HashMap<TypeId, Arc<Value>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(RwLock::default);
    let key = TypeId::of::<M>();
    if let Some(v) = cache
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return Ok(Arc::clone(v));
    }
    let v = Arc::new(to_value(&M::default())?);
    let mut map = cache.write().unwrap_or_else(PoisonError::into_inner);
    Ok(Arc::clone(map.entry(key).or_insert(v)))
}

thread_local! {
    static SSA_PARSE_SCRATCH: core::cell::RefCell<rk_dyndoc::ParseScratch> =
        core::cell::RefCell::new(rk_dyndoc::ParseScratch::new());
}

/// Non-generic `empty_value` keyed by `(ops.type_id)()`.
fn empty_value_ops(ops: &crate::erased::KindOps) -> ApiResult<Arc<Value>> {
    static CACHE: OnceLock<RwLock<HashMap<TypeId, Arc<Value>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(RwLock::default);
    let key = (ops.type_id)();
    if let Some(v) = cache
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return Ok(Arc::clone(v));
    }
    let def_obj = (ops.default_obj)();
    let v = Arc::new(to_value_erased(&*def_obj)?);
    let mut map = cache.write().unwrap_or_else(PoisonError::into_inner);
    Ok(Arc::clone(map.entry(key).or_insert(v)))
}
/// Parses `json` into a [`rk_dyndoc::DynDoc`] using the thread-local
/// `SSA_PARSE_SCRATCH` so PATCH avoids allocating a fresh parser scratch stack
/// per request.
pub(crate) fn parse_dyndoc_with_scratch(
    json: &[u8],
) -> Result<rk_dyndoc::DynDoc, rk_dyndoc::Error> {
    let limits = rk_dyndoc::ParseLimits {
        max_bytes: usize::MAX,
        max_depth: 512,
        max_nodes: usize::MAX,
    };
    SSA_PARSE_SCRATCH.with(|cell| {
        let mut fallback = rk_dyndoc::ParseScratch::new();
        let mut guard = cell.try_borrow_mut();
        let scratch = guard.as_deref_mut().unwrap_or(&mut fallback);
        let mut guide = rk_dyndoc::KeepAllGuide;
        rk_dyndoc::DynDoc::parse_with_scratch(json, limits, scratch, &mut guide)
    })
}

fn value_of(json: &[u8]) -> ApiResult<Value> {
    let limits = rk_ssa::ParseLimits {
        max_bytes: usize::MAX,
        max_depth: 512,
        max_nodes: usize::MAX,
    };
    SSA_PARSE_SCRATCH
        .with(|cell| {
            let mut fallback = rk_dyndoc::ParseScratch::new();
            let mut guard = cell.try_borrow_mut();
            let scratch = guard.as_deref_mut().unwrap_or(&mut fallback);
            Value::from_json_with_scratch(json, limits, scratch)
        })
        .map_err(|e| ApiError::internal(format!("failed to convert object to unstructured: {e}")))
}

/// The static apply / tracking context of `ops`.
fn target_ops<'a>(
    ops: &crate::erased::KindOps,
    descriptor: rk_ssa::MessageDescriptor,
    manager: &'a str,
    sub: &'a str,
    now: Time,
    empty: Option<&'a Value>,
) -> Target<'a> {
    let def: &'static ResourceDef = ops.def;
    Target {
        descriptor,
        api_version: def.api_version(),
        kind: def.kind,
        manager,
        subresource: sub,
        scope: scope_ops(ops, sub),
        now,
        empty,
        registry: None,
    }
}

/// One side of a tracked write.
struct Side<'a> {
    value: Cow<'a, Value>,
    managed: &'a [ManagedFieldsEntry],
}

/// Converts a [`serde_json::Value`] directly into [`rk_ssa::smd::Value`]
/// without serializing to JSON bytes or parsing a [`rk_dyndoc::DynDoc`].
#[must_use]
pub(crate) fn from_serde_json(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::Str(s.clone()),
        serde_json::Value::Array(a) => Value::List(a.iter().map(from_serde_json).collect()),
        serde_json::Value::Object(m) => Value::Map(
            m.iter()
                .map(|(k, v)| (k.clone(), from_serde_json(v)))
                .collect(),
        ),
    }
}

/// Converts a [`rk_dyndoc::ValueRef`] directly into [`rk_ssa::smd::Value`]
/// without encoding canonical JSON or re-parsing.
fn value_ref_to_smd(v: rk_dyndoc::ValueRef<'_>) -> Value {
    match v.raw() {
        rk_dyndoc::DynNode::Null => Value::Null,
        rk_dyndoc::DynNode::Bool(b) => Value::Bool(b),
        rk_dyndoc::DynNode::Int(i) => Value::Int(i),
        rk_dyndoc::DynNode::Uint(u) =>
        {
            #[allow(clippy::cast_precision_loss)]
            i64::try_from(u).map_or_else(|_| Value::Float(u as f64), Value::Int)
        }
        rk_dyndoc::DynNode::Float(f) => Value::Float(f),
        rk_dyndoc::DynNode::String(_) => Value::Str(v.as_str().unwrap_or("").to_owned()),
        rk_dyndoc::DynNode::Array(_) => Value::List(v.array_iter().map(value_ref_to_smd).collect()),
        rk_dyndoc::DynNode::Object(_) => Value::Map(
            v.object_entries()
                .map(|(k, child)| (k.to_owned(), value_ref_to_smd(child)))
                .collect(),
        ),
    }
}

/// Converts a [`rk_dyndoc::DynDoc`] directly into [`rk_ssa::smd::Value`].
#[must_use]
pub(crate) fn from_dyndoc(doc: &rk_dyndoc::DynDoc) -> Value {
    value_ref_to_smd(doc.root_ref())
}

/// Returns `true` when canonical `FieldsV1` JSON bytes `raw` contain a
/// top-level `"f:spec"` object with an `"f:renewTime":{}` leaf entry.
fn fields_v1_owns_spec_renew_time(raw: &[u8]) -> bool {
    fn skip_ws(s: &[u8], mut i: usize) -> usize {
        while let Some(&b) = s.get(i) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            } else {
                break;
            }
        }
        i
    }
    fn scan_json_str(s: &[u8], i: usize) -> Option<(&[u8], usize)> {
        if s.get(i) != Some(&b'"') {
            return None;
        }
        let start = i + 1;
        let mut j = start;
        while let Some(&b) = s.get(j) {
            if b == b'"' {
                return Some((s.get(start..j)?, j + 1));
            }
            if b == b'\\' {
                j += 2;
            } else {
                j += 1;
            }
        }
        None
    }
    fn find_object_value<'a>(obj: &'a [u8], want_key: &[u8]) -> Option<&'a [u8]> {
        let mut i = skip_ws(obj, 0);
        if obj.get(i) != Some(&b'{') {
            return None;
        }
        i += 1;
        let mut first = true;
        loop {
            i = skip_ws(obj, i);
            if obj.get(i) == Some(&b'}') {
                return None;
            }
            if !first {
                if obj.get(i) != Some(&b',') {
                    return None;
                }
                i = skip_ws(obj, i + 1);
            }
            first = false;
            let (key, next) = scan_json_str(obj, i)?;
            i = skip_ws(obj, next);
            if obj.get(i) != Some(&b':') {
                return None;
            }
            i = skip_ws(obj, i + 1);
            let rest = obj.get(i..)?;
            let val_len = rk_wire::json::value_end(rest)?;
            let val = rest.get(..val_len)?;
            if key == want_key {
                return Some(val);
            }
            i += val_len;
        }
    }

    if rk_wire::json::value_end(raw) != Some(raw.len()) {
        return false;
    }
    let Some(spec_val) = find_object_value(raw, b"f:spec") else {
        return false;
    };
    let Some(rt_val) = find_object_value(spec_val, b"f:renewTime") else {
        return false;
    };
    let mut i = skip_ws(rt_val, 0);
    if rt_val.get(i) != Some(&b'{') {
        return false;
    }
    i = skip_ws(rt_val, i + 1);
    if rt_val.get(i) != Some(&b'}') {
        return false;
    }
    skip_ws(rt_val, i + 1) == rt_val.len()
}

/// Returns `true` when `old` and `new` Leases agree on every field other than
/// `metadata.resourceVersion`, `metadata.managedFields`, and `spec.renewTime`.
fn lease_same_except_renew_time(old: &Lease, new: &Lease) -> bool {
    old.spec.holder_identity == new.spec.holder_identity
        && old.spec.lease_duration_seconds == new.spec.lease_duration_seconds
        && old.spec.acquire_time == new.spec.acquire_time
        && old.spec.lease_transitions == new.spec.lease_transitions
        && old.spec.strategy == new.spec.strategy
        && old.spec.preferred_holder == new.spec.preferred_holder
        && old.metadata.name == new.metadata.name
        && old.metadata.generate_name == new.metadata.generate_name
        && old.metadata.namespace == new.metadata.namespace
        && old.metadata.uid == new.metadata.uid
        && old.metadata.generation == new.metadata.generation
        && old.metadata.creation_timestamp == new.metadata.creation_timestamp
        && old.metadata.deletion_timestamp == new.metadata.deletion_timestamp
        && old.metadata.deletion_grace_period_seconds == new.metadata.deletion_grace_period_seconds
        && old.metadata.labels == new.metadata.labels
        && old.metadata.annotations == new.metadata.annotations
        && old.metadata.owner_references == new.metadata.owner_references
        && old.metadata.finalizers == new.metadata.finalizers
        && old.metadata.self_link == new.metadata.self_link
}

/// Zero-SSA fast path for steady-state single-manager `Lease` `spec.renewTime`
/// heartbeats. Updates the sole manager's timestamp in place without touching
/// `rk_ssa::smd`, `patch::SERVED`, or `DynDoc` / `smd::Value` conversions;
/// returns `false` on any other shape so the generic path runs unchanged.
fn try_fast_track_lease_renew(
    ops: &crate::erased::KindOps,
    live: Option<&dyn crate::erased::DynApiObj>,
    new: &mut dyn crate::erased::DynApiObj,
    manager: &str,
    sub: &str,
    now: Time,
) -> bool {
    if ops.def.id != ResourceId::Leases || !sub.is_empty() {
        return false;
    }
    let Some(live) = live else {
        return false;
    };
    let (Some(old_lease), Some(new_lease)) = (
        live.as_any().downcast_ref::<Lease>(),
        new.as_any().downcast_ref::<Lease>(),
    ) else {
        return false;
    };
    if old_lease.metadata.uid.is_empty()
        || new_lease.metadata.managed_fields != old_lease.metadata.managed_fields
    {
        return false;
    }
    // Untracked existing Lease (`skipNonAppliedManager`): no-op.
    if old_lease.metadata.managed_fields.is_empty() {
        return true;
    }
    let [entry] = old_lease.metadata.managed_fields.as_slice() else {
        return false;
    };
    let eff_mgr = if manager.is_empty() {
        "unknown"
    } else {
        manager
    };
    if entry.manager != eff_mgr
        || entry.operation != smd::OPERATION_UPDATE
        || entry.api_version != ops.def.api_version()
        || !entry.subresource.is_empty()
        || entry.fields_type != "FieldsV1"
    {
        return false;
    }
    let (Some(old_rt), Some(new_rt)) = (old_lease.spec.renew_time, new_lease.spec.renew_time)
    else {
        return false;
    };
    if old_rt.is_zero() || new_rt.is_zero() || !lease_same_except_renew_time(old_lease, new_lease) {
        return false;
    }
    if !entry
        .fields_v1
        .as_ref()
        .is_some_and(|f| !f.is_zero() && fields_v1_owns_spec_renew_time(f.raw()))
    {
        return false;
    }
    if old_rt.truncate_to_micros() != new_rt.truncate_to_micros() {
        if let Some(m) = new.meta_mut().managed_fields.get_mut(0) {
            m.time = Some(now);
        }
    }
    true
}

/// Tracks SSA managed fields for a create/update/patch over a type-erased
/// built-in object, checking the `skipNonApplied` early-exit before converting
/// `live`/`new` into [`Value`] trees and reusing pre-parsed `DynDoc`s when
/// available.
#[allow(clippy::too_many_arguments)]
pub(crate) fn track_with_live_doc_erased(
    ops: &crate::erased::KindOps,
    live: Option<&dyn crate::erased::DynApiObj>,
    live_doc: Option<&rk_dyndoc::DynDoc>,
    new_doc: Option<&rk_dyndoc::DynDoc>,
    new: &mut dyn crate::erased::DynApiObj,
    manager: &str,
    sub: &str,
    now: Time,
) {
    if try_fast_track_lease_renew(ops, live, new, manager, sub, now) {
        return;
    }
    let Some(descriptor) = crate::patch::descriptor_by_id(ops.msg_id) else {
        return;
    };
    let empty_managed: &[ManagedFieldsEntry] = &[];
    let (live_managed, live_uid) = match live {
        Some(l) => (l.meta().managed_fields.as_slice(), l.meta().uid.as_str()),
        None => (empty_managed, ""),
    };
    // Check `skipNonApplied` / invalid-`managedFields` early exits BEFORE
    // serializing or converting `live` and `new` into `smd::Value`.
    let base =
        match smd::prepare_track_update(sub, live_managed, live_uid, &new.meta().managed_fields) {
            smd::TrackBase::Track(m) => m,
            smd::TrackBase::Done(Tracked::Managed(m)) => {
                new.meta_mut().managed_fields = m;
                return;
            }
            smd::TrackBase::Done(Tracked::Untouched) => return,
        };
    let cached;
    let lv: Cow<'_, Value> = match live {
        Some(l) => match live_doc {
            Some(doc) => Cow::Owned(from_dyndoc(doc)),
            None => match to_value_erased(l) {
                Ok(v) => Cow::Owned(v),
                Err(_) => return,
            },
        },
        None => match empty_value_ops(ops) {
            Ok(v) => {
                cached = v;
                Cow::Borrowed(&*cached)
            }
            Err(_) => return,
        },
    };
    let nv = match new_doc {
        Some(doc) => from_dyndoc(doc),
        None => match to_value_erased(new) {
            Ok(v) => v,
            Err(_) => return,
        },
    };
    let t = target_ops(ops, descriptor, manager, sub, now, None);
    if let Tracked::Managed(m) = smd::track_update_with_base(&t, base, &lv, &nv) {
        new.meta_mut().managed_fields = m;
    }
}

/// A decoded apply request.
pub(crate) struct ApplyRequest<'a> {
    /// Raw `application/apply-patch+yaml` body.
    pub body: &'a [u8],
    /// `fieldManager` (validated non-empty).
    pub manager: &'a str,
    /// `force=true`.
    pub force: bool,
    /// `fieldValidation`.
    pub validation: FieldValidation,
    /// Subresource (`""` / `status`).
    pub sub: &'a str,
    /// Wall clock.
    pub now: Time,
}

/// The configuration of an apply body (`yaml.Unmarshal` into
/// `map[string]interface{}`) and the strict-decoding complaints (none are
/// even recorded under `fieldValidation=Ignore`; at most
/// `MAX_FIELD_DIAGNOSTICS` otherwise, like the JSON decoder).
fn decode_config(body: &[u8], validation: FieldValidation) -> ApiResult<(Value, Vec<String>)> {
    let limits = YamlLimits {
        max_duplicates: if validation == FieldValidation::Ignore {
            0
        } else {
            rk_wire::json::MAX_FIELD_DIAGNOSTICS
        },
        ..YamlLimits::default()
    };
    let doc = yaml::parse(body, &limits)
        .map_err(|e| ApiError::bad_request(format!("error decoding YAML: {e}")))?;
    let value = match doc.value {
        Value::Null => Value::Map(std::collections::BTreeMap::new()),
        v @ Value::Map(_) => v,
        other => {
            return Err(ApiError::bad_request(format!(
                "error decoding YAML: error unmarshaling JSON: while decoding JSON: json: cannot unmarshal {} into Go value of type map[string]interface {{}}",
                json_type(&other)
            )));
        }
    };
    let dups = doc
        .duplicates
        .iter()
        .map(yaml::Duplicate::message)
        .collect();
    Ok((value, dups))
}

/// `encoding/json`'s name of a JSON value kind (`UnmarshalTypeError`).
const fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Bool(_) => "bool",
        Value::Int(_) | Value::Float(_) => "number",
        Value::Str(_) => "string",
        Value::List(_) => "array",
        Value::Null | Value::Map(_) => "object",
    }
}

/// The strict-decoding verdict on an apply body's duplicate keys (checked
/// after a successful apply, like upstream): `400` under `Strict`,
/// warnings under `Warn`.
fn strict_check(validation: FieldValidation, dups: Vec<String>) -> ApiResult<Vec<String>> {
    if dups.is_empty() || validation == FieldValidation::Ignore {
        return Ok(Vec::new());
    }
    if validation == FieldValidation::Strict {
        return Err(ApiError::bad_request(format!(
            "error strict decoding YAML: error converting YAML to JSON: yaml: unmarshal errors:\n  {}",
            dups.join("\n  ")
        )));
    }
    Ok(dups)
}

/// Result of [`apply_values`].
struct AppliedJson {
    json: Vec<u8>,
    managed: Vec<ManagedFieldsEntry>,
    warnings: Vec<String>,
    /// The configuration's non-empty `metadata.resourceVersion`.
    pinned: Option<String>,
}

/// A non-empty string member `key` of the configuration's `metadata`.
fn config_meta(config: &Value, key: &str) -> Option<String> {
    config
        .get("metadata")
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn apply_values(t: &Target<'_>, live: &Side<'_>, req: &ApplyRequest<'_>) -> ApiResult<AppliedJson> {
    let (config, dups) = decode_config(req.body, req.validation)?;
    let out = smd::apply(t, &live.value, live.managed, &config, req.force)
        .map_err(|e| ApiError::from_status(e.into_status()))?;
    let warnings = strict_check(req.validation, dups)?;
    Ok(AppliedJson {
        json: out.object.to_json(),
        managed: out.managed_fields,
        warnings,
        pinned: config_meta(&config, "resourceVersion"),
    })
}

/// A typed decode of an applied object (unknown fields were already
/// rejected by the typed apply).
fn decode_applied<M: Message + Default>(json: &[u8]) -> ApiResult<M> {
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    };
    let mut ignored = Vec::new();
    rk_wire::decode_json(json, &opts, &mut ignored).map_err(|e| ApiError::wire(&e))
}

/// An applied object ready to write.
pub(crate) struct ApplyOutcome<T> {
    /// The object to write (with its new managed fields).
    pub obj: T,
    /// Strict-decoding warnings.
    pub warnings: Vec<String>,
    /// The configuration's non-empty `metadata.resourceVersion`: must equal
    /// the merge input's read revision (a mismatch is a final `409`), and
    /// the write is always pinned to that read revision (`None` retries on a
    /// lost race from scratch; `Some` makes a lost race a final `409`).
    pub pinned: Option<String>,
}

/// Non-generic server-side apply of `req` onto `live` (`None`: the object
/// does not exist yet).
pub(crate) fn apply_erased(
    ops: &crate::erased::KindOps,
    live: Option<&dyn crate::erased::DynApiObj>,
    req: &ApplyRequest<'_>,
) -> ApiResult<ApplyOutcome<crate::erased::ErasedObj>> {
    let descriptor = crate::patch::descriptor_by_id(ops.msg_id)
        .ok_or_else(|| ApiError::internal("no schema for server-side apply"))?;
    let empty_value = empty_value_ops(ops)?;
    let t = target_ops(
        ops,
        descriptor,
        req.manager,
        req.sub,
        req.now,
        Some(&*empty_value),
    );
    let empty_managed: &[ManagedFieldsEntry] = &[];
    let (value, managed): (Cow<'_, Value>, &[ManagedFieldsEntry]) = match live {
        Some(l) => (Cow::Owned(to_value_erased(l)?), &l.meta().managed_fields),
        None => (Cow::Borrowed(&*empty_value), empty_managed),
    };
    let side = Side { value, managed };
    let out = apply_values(&t, &side, req)?;
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    };
    let mut ignored = Vec::new();
    let mut obj =
        (ops.decode_json)(&out.json, &opts, &mut ignored).map_err(|e| ApiError::wire(&e))?;
    obj.apply_defaults();
    obj.meta_mut().managed_fields = out.managed;
    Ok(ApplyOutcome {
        obj,
        warnings: out.warnings,
        pinned: out.pinned,
    })
}

/// The server-side apply / field-tracking context of one custom resource
/// version (its structural schema as a dynamic SMD registry).
#[derive(Clone, Copy)]
pub(crate) struct CrTarget<'a> {
    /// The version's dynamic registry ([`rk_ssa::Registry::with_dynamic`]).
    pub reg: &'a rk_ssa::Registry,
    /// `group/version`.
    pub api_version: &'a str,
    /// Kind.
    pub kind: &'a str,
    /// The version serves `/status` (the main resource never owns it).
    pub status: bool,
}

fn cr_target<'a>(
    c: &CrTarget<'a>,
    manager: &'a str,
    sub: &'a str,
    now: Time,
) -> Option<Target<'a>> {
    const STATUS: &[&str] = &["status"];
    let descriptor =
        rk_ssa::MessageDescriptor::new(&rk_ssa::BUILTIN, rk_api_meta::ObjectMeta::MSG)?;
    let scope = match sub {
        "status" => FieldScope::Only(STATUS),
        _ if c.status => FieldScope::Exclude(STATUS),
        _ => FieldScope::All,
    };
    Some(Target {
        descriptor,
        api_version: c.api_version,
        kind: c.kind,
        manager,
        subresource: sub,
        scope,
        now,
        empty: None,
        registry: Some(c.reg),
    })
}

/// The live side of a custom resource write.
pub(crate) struct CrLive<'a> {
    /// The live object (unstructured JSON).
    pub obj: &'a serde_json::Value,
    /// Its managed fields.
    pub managed: &'a [ManagedFieldsEntry],
    /// Its uid.
    pub uid: &'a str,
}

/// `UpdateNoErrors` of a custom resource write: the new managed fields
/// (`None` = untouched).
pub(crate) fn cr_track(
    c: &CrTarget<'_>,
    live: Option<&CrLive<'_>>,
    new: &serde_json::Value,
    new_managed: &[ManagedFieldsEntry],
    manager: &str,
    sub: &str,
    now: Time,
) -> Option<Vec<ManagedFieldsEntry>> {
    let t = cr_target(c, manager, sub, now)?;
    let (managed, uid) = match live {
        Some(l) => (l.managed, l.uid),
        None => (&[][..], ""),
    };
    let base = match smd::prepare_track_update(sub, managed, uid, new_managed) {
        smd::TrackBase::Track(m) => m,
        smd::TrackBase::Done(Tracked::Managed(m)) => return Some(m),
        smd::TrackBase::Done(Tracked::Untouched) => return None,
    };
    let lv = match live {
        Some(l) => from_serde_json(l.obj),
        None => Value::Map(std::collections::BTreeMap::new()),
    };
    let nv = from_serde_json(new);
    match smd::track_update_with_base(&t, base, &lv, &nv) {
        Tracked::Managed(m) => Some(m),
        Tracked::Untouched => None,
    }
}

/// A custom resource server-side apply result.
pub(crate) struct CrApplied {
    /// The applied object (canonical JSON).
    pub json: Vec<u8>,
    /// Its new managed fields.
    pub managed: Vec<ManagedFieldsEntry>,
    /// Strict-decoding warnings.
    pub warnings: Vec<String>,
    /// The configuration's pinned `metadata.resourceVersion`.
    pub pinned: Option<String>,
}

/// Server-side apply of `req` onto a custom resource (`live = None`: the
/// object does not exist yet), typed by the version's structural schema
/// (`x-kubernetes-list-type` / `-list-map-keys` / `-map-type`).
pub(crate) fn cr_apply(
    c: &CrTarget<'_>,
    live: Option<&CrLive<'_>>,
    req: &ApplyRequest<'_>,
) -> ApiResult<CrApplied> {
    let t = cr_target(c, req.manager, req.sub, req.now)
        .ok_or_else(|| ApiError::internal("no schema for server-side apply"))?;
    let side = match live {
        Some(l) => Side {
            value: Cow::Owned(from_serde_json(l.obj)),
            managed: l.managed,
        },
        None => Side {
            value: Cow::Owned(Value::Map(std::collections::BTreeMap::new())),
            managed: &[],
        },
    };
    let out = apply_values(&t, &side, req)?;
    Ok(CrApplied {
        json: out.json,
        managed: out.managed,
        warnings: out.warnings,
        pinned: out.pinned,
    })
}

/// `spec.replicas` of every scalable parent kind.
const PARENT_REPLICAS: &[&str] = &["spec", "replicas"];

/// A `Scale` apply mapped back onto the parent.
pub(crate) struct ScaleApplied {
    /// The applied `Scale` (its `spec.replicas` is the new parent value).
    pub scale: Scale,
    /// The parent's new managed fields.
    pub parent_managed: Vec<ManagedFieldsEntry>,
}

/// `ScaleHandler` + `FieldManager.UpdateNoErrors` for a non-apply `/scale`
/// write (PUT or JSON/merge/strategic PATCH):
///
/// * `ScaleHandler.ToSubresource`
///   (`staging/src/k8s.io/apimachinery/pkg/util/managedfields/scalehandler.go:62-90`)
///   projects only parent entries owning `spec.replicas` into `autoscaling/v1.Scale`.
/// * `skipNonAppliedManager.Update`
///   (`staging/src/k8s.io/apimachinery/pkg/util/managedfields/internal/skipnonapplied.go:60-71`)
///   skips update tracking when the projected `Scale` has no managed fields and
///   a non-empty UID, so `/scale` never acquires an unowned `spec.replicas`.
/// * `ScaleHandler.ToParent` (`scalehandler.go:94-162`) maps ownership back to
///   the parent with `time = None` for a newly recorded `Update` entry and
///   sorts via `encodeManagedFields` (`managedfields.go:202`), placing timeless
///   entries ahead of timestamped entries of the same operation.
pub(crate) fn track_scale_erased(
    def: &ResourceDef,
    parent: &dyn crate::erased::DynApiObj,
    old_scale: &Scale,
    new_scale: &Scale,
    manager: &str,
    now: Time,
) -> Option<Vec<ManagedFieldsEntry>> {
    let ver = def.api_version();
    track_scale_at(
        ver,
        &parent.meta().managed_fields,
        old_scale,
        new_scale,
        manager,
        now,
        PARENT_REPLICAS,
        &[(ver, Some(PARENT_REPLICAS))],
    )
}

/// [`track_scale_erased`] for any parent (including multi-version custom resources
/// whose declared versions are listed in `parent_paths` with `Some(path)` when
/// `/scale` is enabled and `None` when disabled, per
/// `customresource_handler.go:708-725` and `scalehandler.go:62-162`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn track_scale_at(
    parent_version: &str,
    parent_managed: &[ManagedFieldsEntry],
    old_scale: &Scale,
    new_scale: &Scale,
    manager: &str,
    now: Time,
    replicas: &[&str],
    parent_paths: &[(&str, Option<&[&str]>)],
) -> Option<Vec<ManagedFieldsEntry>> {
    let descriptor = crate::patch::descriptor::<Scale>()?;
    let scale_managed = smd::scale_to_subresource_versions(parent_managed, parent_paths).ok()?;
    let updated_scale_managed =
        match smd::prepare_track_update("scale", &scale_managed, &old_scale.metadata.uid, &[]) {
            smd::TrackBase::Done(Tracked::Managed(m)) => m,
            smd::TrackBase::Done(Tracked::Untouched) => return None,
            smd::TrackBase::Track(base) => {
                let (Ok(lv), Ok(nv)) = (to_value(old_scale), to_value(new_scale)) else {
                    return None;
                };
                let t = Target {
                    descriptor,
                    api_version: smd::SCALE_API_VERSION,
                    kind: "Scale",
                    manager,
                    subresource: "scale",
                    scope: FieldScope::All,
                    now,
                    empty: None,
                    registry: None,
                };
                match smd::track_update_with_base(&t, base, &lv, &nv) {
                    Tracked::Managed(m) => m,
                    Tracked::Untouched => return None,
                }
            }
        };
    smd::scale_from_subresource_versions(
        parent_managed,
        &updated_scale_managed,
        parent_version,
        replicas,
        parent_paths,
    )
    .ok()
}

/// Server-side apply of an `autoscaling/v1.Scale` configuration through
/// the `/scale` subresource of `parent` (`ScaleHandler`): the parent's
/// `spec.replicas` owners become `Scale` managers, the apply runs in
/// `Scale` space (conflicts, `force` transfer) by `(manager, Apply,
/// scale)`, and the resulting ownership is mapped back onto the parent.
pub(crate) fn apply_scale<K: ApiKind>(
    parent: &K,
    scale: &Scale,
    req: &ApplyRequest<'_>,
) -> ApiResult<ApplyOutcome<ScaleApplied>> {
    let ver = K::DEF.api_version();
    apply_scale_inner(
        ver,
        &parent.meta().managed_fields,
        scale,
        req,
        PARENT_REPLICAS,
        &[(ver, Some(PARENT_REPLICAS))],
        false,
    )
}

/// Server-side apply of an `autoscaling/v1.Scale` through a custom resource's
/// `/scale` subresource.
///
/// Matches upstream `structuredmerge.go:96,166-174` +
/// `apiextensions-apiserver/pkg/apiserver/conversion/converter.go:195`:
/// conflicts (`force=false`) still surface `409 Conflict`, and no-op applies
/// (`newObjTyped == nil` at `structuredmerge.go:162`) return `200`, while any
/// apply that produces a new unstructured `Scale` (or creates a
/// `before-first-apply` manager on an unowned `Scale`) fails `500` before
/// admission or storage because `crConverter` rejects `autoscaling/v1`.
pub(crate) fn apply_cr_scale(
    parent_version: &str,
    parent_managed: &[ManagedFieldsEntry],
    scale: &Scale,
    req: &ApplyRequest<'_>,
    replicas: &[&str],
    parent_paths: &[(&str, Option<&[&str]>)],
) -> ApiResult<ApplyOutcome<ScaleApplied>> {
    apply_scale_inner(
        parent_version,
        parent_managed,
        scale,
        req,
        replicas,
        parent_paths,
        true,
    )
}

fn apply_scale_inner(
    parent_version: &str,
    parent_managed: &[ManagedFieldsEntry],
    scale: &Scale,
    req: &ApplyRequest<'_>,
    replicas: &[&str],
    parent_paths: &[(&str, Option<&[&str]>)],
    cr_converter: bool,
) -> ApiResult<ApplyOutcome<ScaleApplied>> {
    let descriptor = crate::patch::descriptor::<Scale>()
        .ok_or_else(|| ApiError::internal("no schema for server-side apply"))?;
    let to_api = |e: smd::SsaError| ApiError::from_status(e.into_status());
    let scale_managed =
        smd::scale_to_subresource_versions(parent_managed, parent_paths).map_err(to_api)?;
    let (config, dups) = decode_config(req.body, req.validation)?;
    if cr_converter && scale_managed.is_empty() && !scale.metadata.uid.is_empty() {
        // Upstream `skipNonAppliedManager.Apply` -> `structuredmerge.go:96` ->
        // `conversion/converter.go:195`: creating `before-first-apply` converts
        // the live unstructured `Scale` to `autoscaling/v1` and fails 500
        // (untyped Go error: `reason: ""`, no `details`).
        return Err(ApiError::from_status(rk_api_meta::Status::failure(
            500,
            "",
            "failed to create manager for existing fields: failed to convert live object (/; autoscaling/v1, Kind=Scale) to proper version: request to convert CR to an invalid group/version: autoscaling/v1",
        )));
    }
    let empty = empty_value::<Scale>()?;
    let t = Target {
        descriptor,
        api_version: smd::SCALE_API_VERSION,
        kind: "Scale",
        manager: req.manager,
        subresource: "scale",
        scope: FieldScope::All,
        now: req.now,
        empty: Some(&*empty),
        registry: None,
    };
    let live_value = to_value(scale)?;
    let out = smd::apply(&t, &live_value, &scale_managed, &config, req.force).map_err(to_api)?;
    if cr_converter && out.object != live_value {
        // Upstream `structuredmerge.go:166-174` -> `conversion/converter.go:195`:
        // `TypedToObject` produces `*unstructured.Unstructured` (not typed
        // `*autoscalingv1.Scale`), so `crConverter.ConvertToVersion` rejects
        // `autoscaling/v1` with an untyped 500 before admission or storage.
        let patch_ns = config_meta(&config, "namespace").unwrap_or_default();
        let patch_name = config_meta(&config, "name").unwrap_or_default();
        return Err(ApiError::from_status(rk_api_meta::Status::failure(
            500,
            "",
            format!(
                "failed to convert new object ({patch_ns}/{patch_name}; autoscaling/v1, Kind=Scale) to proper version: request to convert CR to an invalid group/version: autoscaling/v1"
            ),
        )));
    }
    let warnings = strict_check(req.validation, dups)?;
    let pinned = config_meta(&config, "resourceVersion");
    let applied: Scale = decode_applied(&out.object.to_json())?;
    let parent_managed = smd::scale_from_subresource_versions(
        parent_managed,
        &out.managed_fields,
        parent_version,
        replicas,
        parent_paths,
    )
    .map_err(to_api)?;
    Ok(ApplyOutcome {
        obj: ScaleApplied {
            scale: applied,
            parent_managed,
        },
        warnings,
        pinned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cached create-path "live" value is exactly `to_value(&M::default())`
    /// and is never shared between message types.
    #[test]
    fn empty_value_is_per_type_and_exact() {
        use rk_api_core::{ConfigMap, Pod};
        fn json(v: &Value) -> Vec<u8> {
            v.to_json()
        }
        let pod = empty_value::<Pod>().unwrap();
        let cm = empty_value::<ConfigMap>().unwrap();
        let scale = empty_value::<Scale>().unwrap();
        assert_eq!(json(&pod), json(&to_value(&Pod::default()).unwrap()));
        assert_eq!(json(&cm), json(&to_value(&ConfigMap::default()).unwrap()));
        assert_eq!(json(&scale), json(&to_value(&Scale::default()).unwrap()));
        assert_ne!(json(&pod), json(&cm));
        assert_ne!(json(&pod), json(&scale));
        // Second lookup hits the cache and still yields that type's value.
        assert!(Arc::ptr_eq(&pod, &empty_value::<Pod>().unwrap()));
        assert!(Arc::ptr_eq(&cm, &empty_value::<ConfigMap>().unwrap()));
    }

    #[test]
    fn manager_from_user_agent() {
        assert_eq!(manager_or_user_agent("me", "kubectl/v1.37"), "me");
        assert_eq!(
            manager_or_user_agent("", "kubectl/v1.37 (linux)"),
            "kubectl"
        );
        assert_eq!(manager_or_user_agent("", "a\u{7}b/c"), "ab");
        assert_eq!(manager_or_user_agent("", &"x".repeat(300)).len(), 128);
        assert_eq!(manager_or_user_agent("", ""), "");
    }

    #[test]
    fn option_validation() {
        let e = check_patch_options(true, "", None).unwrap_err();
        assert_eq!(e.code(), 422);
        assert_eq!(
            e.message(),
            "PatchOptions.meta.k8s.io \"\" is invalid: fieldManager: Required value: is required for apply patch"
        );
        let e = check_patch_options(false, "", Some(true)).unwrap_err();
        assert_eq!(
            e.message(),
            "PatchOptions.meta.k8s.io \"\" is invalid: force: Forbidden: may not be specified for non-apply patch"
        );
        assert!(check_patch_options(true, "m", Some(false)).is_ok());
        let e = check_write_options("CreateOptions", "a\u{1}").unwrap_err();
        assert!(
            e.message()
                .contains("invalid character U+0001 (at position 1)"),
            "{}",
            e.message()
        );
        assert!(check_write_options("UpdateOptions", &"m".repeat(129)).is_err());
    }

    #[test]
    fn fast_track_lease_renew_matches_generic_smd_tracking() {
        let ops = crate::erased::kind_ops(ResourceId::Leases);
        let t0 = Time::from_unix_seconds(1_700_000_000);
        let t1 = Time::from_unix_seconds(1_700_000_010);
        let mt0 = rk_api_meta::MicroTime::from_unix(1_700_000_000, 0);
        let mt1 = rk_api_meta::MicroTime::from_unix(1_700_000_010, 500_000);

        let mut live = Lease::default();
        live.metadata.name = "node-1".to_owned();
        live.metadata.namespace = "kube-node-lease".to_owned();
        live.metadata.uid = "lease-uid-1".to_owned();
        live.spec.holder_identity = Some("node-1".to_owned());
        live.spec.lease_duration_seconds = Some(40);
        live.spec.acquire_time = Some(mt0);
        live.spec.renew_time = Some(mt0);

        // Seed canonical `managedFields` via the generic SMD create path.
        track_with_live_doc_erased(ops, None, None, None, &mut live, "kubelet", "", t0);
        assert_eq!(live.metadata.managed_fields.len(), 1);
        assert!(fields_v1_owns_spec_renew_time(
            live.metadata.managed_fields[0]
                .fields_v1
                .as_ref()
                .unwrap()
                .raw()
        ));

        // 1. Advancing `spec.renewTime` by the sole manager: fast path matches generic SMD.
        let mut fast = live.clone();
        fast.spec.renew_time = Some(mt1);
        assert!(try_fast_track_lease_renew(
            ops,
            Some(&live),
            &mut fast,
            "kubelet",
            "",
            t1
        ));

        let mut generic = live.clone();
        generic.spec.renew_time = Some(mt1);
        let desc = crate::patch::descriptor_by_id(ops.msg_id).unwrap();
        let target = target_ops(ops, desc, "kubelet", "", t1, None);
        let lv = to_value_erased(&live).unwrap();
        let nv = to_value_erased(&generic).unwrap();
        let smd::Tracked::Managed(expected_mf) = smd::track_update(
            &target,
            &smd::UpdateInput {
                live: &lv,
                live_managed: &live.metadata.managed_fields,
                live_uid: &live.metadata.uid,
                new: &nv,
                new_managed: &generic.metadata.managed_fields,
            },
        ) else {
            panic!("expected managed fields");
        };
        assert_eq!(fast.metadata.managed_fields, expected_mf);

        // 2. Same microsecond `renewTime`: timestamp stays unchanged (no-op).
        let mut same = live.clone();
        assert!(try_fast_track_lease_renew(
            ops,
            Some(&live),
            &mut same,
            "kubelet",
            "",
            t1
        ));
        assert_eq!(same.metadata.managed_fields, live.metadata.managed_fields);

        // 3. Different manager or extra field change falls back (`false`).
        let mut other_mgr = live.clone();
        other_mgr.spec.renew_time = Some(mt1);
        assert!(!try_fast_track_lease_renew(
            ops,
            Some(&live),
            &mut other_mgr,
            "other-controller",
            "",
            t1
        ));
        let mut other_field = live.clone();
        other_field.spec.renew_time = Some(mt1);
        other_field.spec.lease_duration_seconds = Some(60);
        assert!(!try_fast_track_lease_renew(
            ops,
            Some(&live),
            &mut other_field,
            "kubelet",
            "",
            t1
        ));
    }
}
