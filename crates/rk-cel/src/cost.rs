//! KEP-2876 static worst-case cost estimator and deterministic runtime cost tracker.
//!
//! Computes worst-case execution cost from OpenAPI v3 schema bounds (`maxLength`,
//! `maxItems`, `maxProperties`, and Kubernetes's 3 MiB maximum object size) so
//! unbounded nested comprehensions (`all`/`exists`/`filter`/`map`) are rejected at
//! CRD compile time before ever serving traffic.

use crate::ast::{
    BinaryOp, CompKind, CompKind2, Expr, ExprArena, ExprId, SELECT_OPTIONAL, SELECT_TEST_ONLY,
    TwoVarComp,
};
use crate::error::{CelError, err_call_cost_limit, err_cost_budget, err_depth_limit};
use crate::regex_nfa::{MAX_CAPTURE_GROUPS, MAX_REGEX_BYTES, MAX_REGEX_STATES, NfaRegex};
use crate::schema::{CelListType, CelType, ListSchema, ObjectSchema, UNBOUNDED};
use crate::stdlib::MAX_FLATTEN_DEPTH;
use crate::typecheck::CompileEnv;

/// Default per-rule KEP-2876 static cost budget (`10_000_000` cost units, matching
/// upstream Kubernetes `apiextensions-apiserver` `StaticEstimatedCostLimit`).
pub const DEFAULT_PER_RULE_COST_BUDGET: u64 = 10_000_000;
/// Default per-CRD aggregate static cost budget (`100_000_000` cost units, matching
/// upstream Kubernetes `apiextensions-apiserver` `StaticEstimatedCRDCostLimit`).
pub const DEFAULT_PER_CRD_COST_BUDGET: u64 = 100_000_000;
/// Default per-evaluation runtime cost budget (`1_000_000` cost units, matching
/// upstream Kubernetes `PerCallLimit`).
pub const DEFAULT_RUNTIME_COST_BUDGET: u64 = 1_000_000;
/// Maximum Kubernetes serialized API object size used to bound unsized schemas (3 MiB).
pub const MAX_K8S_OBJECT_BYTES: u64 = 3 * 1024 * 1024;
/// Shared safety upper bound for `lists.range(n)` in both static cost estimation and runtime.
pub(crate) const MAX_LIST_RANGE_LEN: u64 = 10_000;
/// Worst-case UTF-8 byte length produced by `string(...)` / `format(...)` on any scalar
/// (`f64::Display` formats `-2.2250738585072014e-308` / `-5e-324` to 327 bytes; `"%.20f"`
/// on `f64::MIN` formats to 331 bytes; 336 covers all scalar stringifications with headroom).
const MAX_SCALAR_STRING_BYTES: u64 = 336;
/// Extra byte headroom added to a `quantity(s)` input length to bound `Quantity::as_str()`
/// after `BinarySI` shift (`<= 19` digits), nano carry (`+1`), sign (`+1`), alignment zeros
/// (`+2`), and decimal exponent suffix (`<= 12` bytes).
const QUANTITY_PARSE_STRING_HEADROOM: u64 = 36;
/// Worst-case UTF-8 byte length of a `Quantity` produced by `add`/`sub`, bounded by
/// `rk_api_meta::Quantity`'s 4096 significant-digit limit plus sign, zero padding, and suffix.
const MAX_QUANTITY_ARITH_STRING_BYTES: u64 = 4128;

/// Result of KEP-2876 static cost analysis.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct StaticCostResult {
    pub(crate) estimate: CostEstimate,
    pub(crate) uses_input_byte_conservation: bool,
}

/// Static cost estimate interval `[min, max]` produced by KEP-2876 analysis.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CostEstimate {
    /// Minimum possible cost units.
    pub min: u64,
    /// Worst-case possible cost units.
    pub max: u64,
}

const _: () = assert!(core::mem::size_of::<CostEstimate>() == 16);

impl CostEstimate {
    #[inline]
    pub(crate) const fn constant(v: u64) -> Self {
        Self { min: v, max: v }
    }

    #[inline]
    pub(crate) const fn add(self, other: Self) -> Self {
        Self {
            min: self.min.saturating_add(other.min),
            max: self.max.saturating_add(other.max),
        }
    }

    #[inline]
    pub(crate) const fn union(self, other: Self) -> Self {
        let min = if self.min < other.min {
            self.min
        } else {
            other.min
        };
        let max = if self.max > other.max {
            self.max
        } else {
            other.max
        };
        Self { min, max }
    }
}

/// Deterministic runtime cost step counter checked during evaluation.
#[derive(Copy, Clone, Debug)]
pub(crate) struct CostTracker {
    used: u64,
    budget: u64,
}

impl CostTracker {
    #[inline]
    pub(crate) const fn new(budget: u64) -> Self {
        Self { used: 0, budget }
    }

    #[inline]
    pub(crate) fn charge(&mut self, units: u64) -> Result<(), CelError> {
        self.used = self.used.saturating_add(units);
        if self.used > self.budget {
            return Err(err_call_cost_limit(self.used, self.budget));
        }
        Ok(())
    }

    #[inline]
    pub(crate) const fn used(&self) -> u64 {
        self.used
    }
}

/// Estimates static KEP-2876 cost for `arena` using inferred `node_types` and
/// rejects expressions whose worst-case `max` cost exceeds `budget` or nesting exceeds `max_depth`.
pub(crate) fn estimate_static_cost(
    arena: &ExprArena,
    env: &CompileEnv,
    node_types: &[CelType],
    compiled_regexes: &[(ExprId, NfaRegex)],
    budget: u64,
    max_depth: usize,
) -> Result<StaticCostResult, CelError> {
    let mut est = StaticCostEstimator {
        arena,
        env,
        node_types,
        node_costs: vec![None; node_types.len()],
        node_sizes: vec![None; node_types.len()],
        compiled_regexes,
        max_depth,
        scopes: Vec::new(),
        zero_pass_var: None,
        used_input_byte_conservation: false,
    };
    let (cost, _size) = est.eval_node(arena.root, 0)?;
    if cost.max > budget {
        return Err(err_cost_budget(cost.max, budget));
    }
    Ok(StaticCostResult {
        estimate: cost,
        uses_input_byte_conservation: est.used_input_byte_conservation,
    })
}

/// Conservative minimum JSON serialized bytes per element for an unbounded schema node
/// (used to cap worst-case list/map cardinality under the 3 MiB Kubernetes object limit).
///
/// Matches upstream `k8s.io/apiserver/pkg/cel/common/schemas.go`: optional object properties
/// can be absent so only `required` properties (without defaults) contribute beyond `{}` (2 B),
/// with exact `N.saturating_sub(1)` commas and `min(4, inner)` for nullable required fields.
pub(crate) fn min_serialized_bytes(ty: &CelType, depth: usize) -> u64 {
    if depth > 32 {
        return 1;
    }
    match ty {
        CelType::Bool | CelType::Null | CelType::Duration => 4,
        CelType::Timestamp => 12,
        CelType::Quantity => 3,
        CelType::Semver => 7,
        CelType::String { .. } | CelType::Bytes { .. } | CelType::List(_) | CelType::Map(_) => 2,
        CelType::Optional(inner) => min_serialized_bytes(inner, depth + 1),
        CelType::Object(obj) => {
            let mut min_size = 2u64; // `{}`
            let mut req_count = 0u64;
            for (name, field_ty) in obj.fields() {
                if obj.is_field_required(name) {
                    let inner_min = min_serialized_bytes(field_ty, depth + 1);
                    let val_min = if obj.is_field_nullable(name) {
                        inner_min.min(4) // JSON `null` is 4 bytes
                    } else {
                        inner_min
                    };
                    // `"name":val` = 2 quotes + name.len() + 1 colon + val_min
                    min_size = min_size
                        .saturating_add(name.len() as u64)
                        .saturating_add(val_min)
                        .saturating_add(3);
                    req_count = req_count.saturating_add(1);
                }
            }
            // N required properties are separated by N.saturating_sub(1) commas.
            let total = min_size.saturating_add(req_count.saturating_sub(1));
            if obj.is_nullable() {
                total.min(4)
            } else {
                total
            }
        }
        // `Int`, `Uint`, `Double`, `IntOrString`, `Dyn`, and any unknown type can serialize as `0` (1 B).
        _ => 1,
    }
}

/// Upper bound on UTF-8 byte length for a schema-bounded string whose `maxLength`
/// is specified in Unicode scalar values (at most 4 UTF-8 bytes per scalar).
#[inline]
const fn string_byte_bound(max_length: u64, max_bytes: u64) -> u64 {
    if max_length == UNBOUNDED {
        max_bytes
    } else {
        let bytes = max_length.saturating_mul(4);
        if bytes > max_bytes { max_bytes } else { bytes }
    }
}

/// Worst-case visible entry count of an [`ObjectSchema`] (excluding hidden preserved unknown fields).
fn object_worst_case_visible_entries(obj: &ObjectSchema) -> u64 {
    if let Some(m) = obj.max_properties() {
        m
    } else if obj.additional_properties().is_some() {
        MAX_K8S_OBJECT_BYTES / 6
    } else {
        let mut count = obj.fields().len() as u64;
        if obj.is_embedded_resource() {
            for k in ["apiVersion", "kind", "metadata"] {
                if obj.field(k).is_none() {
                    count = count.saturating_add(1);
                }
            }
        }
        count
    }
}

/// Returns `true` when `obj` can hold raw JSON entries hidden from visible iteration
/// (`x-kubernetes-preserve-unknown-fields`) beyond `object_worst_case_visible_entries(obj)`.
fn object_may_have_uncounted_hidden_entries(obj: &ObjectSchema) -> bool {
    worst_case_object_raw_entries(obj, MAX_K8S_OBJECT_BYTES)
        > object_worst_case_visible_entries(obj)
}

/// Worst-case item/length upper bound for a [`CelType`].
fn worst_case_size(ty: &CelType) -> u64 {
    match ty {
        CelType::String { max_length } => string_byte_bound(*max_length, MAX_K8S_OBJECT_BYTES),
        CelType::Bytes { max_length } => {
            if *max_length == UNBOUNDED {
                MAX_K8S_OBJECT_BYTES
            } else {
                (*max_length).min(MAX_K8S_OBJECT_BYTES)
            }
        }
        CelType::List(ls) => {
            if ls.max_items == UNBOUNDED {
                let per_elem = min_serialized_bytes(&ls.elem, 0).saturating_add(1); // +1 for comma
                MAX_K8S_OBJECT_BYTES / per_elem.max(2)
            } else {
                ls.max_items
            }
        }
        CelType::Map(ms) => {
            if ms.max_properties == UNBOUNDED {
                let per_entry = 4u64.saturating_add(min_serialized_bytes(&ms.value, 0));
                MAX_K8S_OBJECT_BYTES / per_entry.max(5)
            } else {
                ms.max_properties
            }
        }
        CelType::Object(obj) => object_worst_case_visible_entries(obj),
        CelType::Optional(inner) => worst_case_size(inner),
        CelType::Quantity => MAX_K8S_OBJECT_BYTES.saturating_add(QUANTITY_PARSE_STRING_HEADROOM),
        CelType::IntOrString | CelType::Dyn | CelType::Semver => MAX_K8S_OBJECT_BYTES,
        _ => 1,
    }
}

/// Returns `true` when any static worst-case size bound derived from `ty` (or a nested
/// descendant of `ty`) relies on Kubernetes' 3 MiB [`MAX_K8S_OBJECT_BYTES`] object-size cap.
fn type_relies_on_object_size_cap(ty: &CelType, depth: usize) -> bool {
    if depth > 32 {
        return true;
    }
    match ty {
        CelType::String { max_length } => {
            *max_length == UNBOUNDED || max_length.saturating_mul(4) > MAX_K8S_OBJECT_BYTES
        }
        CelType::Bytes { max_length } => {
            *max_length == UNBOUNDED || *max_length > MAX_K8S_OBJECT_BYTES
        }
        CelType::IntOrString | CelType::Dyn | CelType::Quantity | CelType::Semver => true,
        CelType::Optional(inner) => type_relies_on_object_size_cap(inner, depth + 1),
        CelType::List(ls) => {
            ls.max_items == UNBOUNDED || type_relies_on_object_size_cap(&ls.elem, depth + 1)
        }
        CelType::Map(ms) => {
            ms.max_properties == UNBOUNDED
                || type_relies_on_object_size_cap(&ms.key, depth + 1)
                || type_relies_on_object_size_cap(&ms.value, depth + 1)
        }
        CelType::Object(obj) => {
            obj.preserve_unknown_fields()
                || (obj.additional_properties().is_some() && obj.max_properties().is_none())
                || obj
                    .additional_properties()
                    .is_some_and(|ap| type_relies_on_object_size_cap(ap, depth + 1))
                || obj
                    .fields()
                    .iter()
                    .any(|(_, ft)| type_relies_on_object_size_cap(ft, depth + 1))
                || (obj.is_embedded_resource()
                    && ["apiVersion", "kind", "metadata"].iter().any(|&name| {
                        obj.field(name).is_none()
                            && ObjectSchema::embedded_resource_field_ref(name)
                                .is_some_and(|ft| type_relies_on_object_size_cap(ft, depth + 1))
                    }))
        }
        _ => false,
    }
}

#[inline]
const fn string_traversal_cost(len: u64) -> u64 {
    // KEP-2876 charges ceil(len / 10) for linear string traversals (min 1).
    let q = len / 10;
    let r = if !len.is_multiple_of(10) { 1 } else { 0 };
    let c = q.saturating_add(r);
    if c == 0 { 1 } else { c }
}

/// Upstream `cel-go` `RegexStringLengthCostFactor = 0.25`: `ceil(pattern_bytes / 4)` (min 1),
/// capped at [`MAX_REGEX_BYTES`] because runtime compilation rejects longer patterns.
#[inline]
pub(crate) const fn regex_pattern_cost(pat_bytes: u64) -> u64 {
    let max_bytes = MAX_REGEX_BYTES as u64;
    let capped = if pat_bytes > max_bytes {
        max_bytes
    } else {
        pat_bytes
    };
    let q = capped / 4;
    let r = if capped % 4 != 0 { 1 } else { 0 };
    let c = q.saturating_add(r);
    if c == 0 { 1 } else { c }
}

/// Worst-case raw JSON object entry count scanned by `size(obj)` / `object_entries()`,
/// including declared properties, implicit embedded-resource fields, and worst-case unknown
/// or `additionalProperties` entries bounded by `max_bytes`.
fn worst_case_object_raw_entries(obj: &ObjectSchema, max_bytes: u64) -> u64 {
    let mut declared = obj.fields().len() as u64;
    if obj.is_embedded_resource() {
        for k in ["apiVersion", "kind", "metadata"] {
            if obj.field(k).is_none() {
                declared = declared.saturating_add(1);
            }
        }
    }
    if obj.preserve_unknown_fields() || obj.additional_properties().is_some() {
        if let Some(m) = obj.max_properties() {
            // OpenAPI `maxProperties: m` caps total JSON entries (declared + unknown).
            m
        } else {
            // Minimum JSON object entry `"a":0,` is 6 bytes.
            (max_bytes / 6).max(declared)
        }
    } else if let Some(m) = obj.max_properties() {
        declared.min(m)
    } else {
        declared
    }
}

/// Conservative per-key linear scan cost in `extract_map_key_field` for a given element type.
/// `CelType::Object` uses direct `DynDoc` field lookup (`0`), while `CelType::Map` and
/// `CelType::Dyn` (which may evaluate to a materialized `CelValue::Map` literal at runtime)
/// scan up to their entry bound.
fn type_map_lookup_overhead(ty: &CelType) -> u64 {
    match ty {
        CelType::Optional(inner) => type_map_lookup_overhead(inner),
        CelType::Map(_) => worst_case_size(ty),
        CelType::Dyn => u64::MAX,
        _ => 0,
    }
}

/// Per-candidate-pair key equality cost for a CEL map key type.
///
/// Runtime map literal construction (`eval_map_lit`) restricts map keys strictly to
/// CEL scalar key types (`Int | Uint | Bool | String`), so `Dyn` and `IntOrString` keys
/// are bounded by `string_traversal_cost(max_bytes)`.
fn map_key_eq_cost(key_ty: &CelType, max_bytes: u64) -> u64 {
    match key_ty {
        CelType::Int | CelType::Uint | CelType::Bool => 1,
        CelType::String { max_length } => {
            string_traversal_cost(string_byte_bound(*max_length, max_bytes))
        }
        CelType::IntOrString | CelType::Dyn => string_traversal_cost(max_bytes),
        CelType::Optional(inner) => map_key_eq_cost(inner, max_bytes),
        _ => eq_cost_pair(key_ty, None, key_ty, None, 0).max(1),
    }
}

fn list_schema_max_len(ls: &ListSchema, max_bytes: u64) -> u64 {
    if ls.max_items == UNBOUNDED {
        let per_elem = min_serialized_bytes(&ls.elem, 0).saturating_add(1).max(2);
        max_bytes / per_elem
    } else {
        ls.max_items
    }
}

/// Explicit schema/static upper bound on a value's size (`maxItems`, `maxProperties`,
/// `maxLength`), returning `None` when unbounded (`UNBOUNDED`) or `Dyn`.
///
/// Unlike [`worst_case_size`], this never imposes [`MAX_K8S_OBJECT_BYTES`] on computed
/// unbounded values, so clamping a [`NodeSize`] with `type_explicit_max_size(ty)` stays
/// sound for oversized computed values while preventing inherited sibling or descendant
/// bounds from inflating a schema-bounded `List`, `Map`, `String`, or `Bytes`.
fn type_explicit_max_size(ty: &CelType) -> Option<u64> {
    match ty {
        CelType::List(ls) if ls.max_items != UNBOUNDED => Some(ls.max_items),
        CelType::Map(ms) if ms.max_properties != UNBOUNDED => Some(ms.max_properties),
        CelType::String { max_length } if *max_length != UNBOUNDED => {
            Some(max_length.saturating_mul(4))
        }
        CelType::Bytes { max_length } if *max_length != UNBOUNDED => Some(*max_length),
        CelType::Optional(inner) => type_explicit_max_size(inner),
        _ => None,
    }
}

#[inline]
fn clamp_size_by_type(size: u64, ty: &CelType) -> u64 {
    match type_explicit_max_size(ty) {
        Some(cap) => size.min(cap),
        None => size,
    }
}

fn object_visible_field_type<'a>(obj: &'a ObjectSchema, key: &str) -> Option<&'a CelType> {
    if let Some(ft) = obj.field(key) {
        return Some(ft);
    }
    if obj.is_embedded_resource() {
        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(key) {
            return Some(ft);
        }
    }
    obj.additional_properties()
}

/// Resolves a CEL field or string key on `obj` (supporting Kubernetes CEL identifier escaping,
/// implicit embedded-resource fields, and `additionalProperties`), matching `typecheck.rs` and
/// `eval.rs`.
fn object_cel_field_type<'a>(obj: &'a ObjectSchema, key: &str) -> Option<&'a CelType> {
    if let Some((_, ft)) = obj.lookup_cel_field(key) {
        return Some(ft);
    }
    if obj.is_embedded_resource() {
        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(key) {
            return Some(ft);
        }
    }
    obj.additional_properties()
}

fn object_map_eq_cost(
    obj: &ObjectSchema,
    ms: &crate::schema::MapSchema,
    map_ty: &CelType,
    map_ns: Option<NodeSize>,
    map_bound: Option<u64>,
    depth: usize,
) -> u64 {
    let scan_obj = worst_case_object_raw_entries(obj, MAX_K8S_OBJECT_BYTES);
    let map_n = match map_bound {
        Some(b) => b,
        None => clamp_size_by_type(
            map_ns.map_or_else(|| worst_case_size(map_ty), |ns| ns.size),
            map_ty,
        ),
    };
    let scan = scan_obj
        .saturating_mul(2)
        .saturating_add(map_n.saturating_mul(2));
    let n = object_worst_case_visible_entries(obj).min(map_n);
    if n == 0 {
        return scan.max(1);
    }
    let map_val_ns = map_ns.map(|ns| ns.index_elem(&ms.value));
    let mut declared_sum = 0u64;
    let mut max_declared = 0u64;
    for (_name, field_ty) in obj.fields() {
        let c = eq_cost_pair(field_ty, None, &ms.value, map_val_ns, depth + 1);
        declared_sum = declared_sum.saturating_add(c);
        max_declared = max_declared.max(c);
    }
    if obj.is_embedded_resource() && obj.field("metadata").is_none() {
        if let Some(meta_ty) = ObjectSchema::embedded_resource_field_ref("metadata") {
            let c = eq_cost_pair(meta_ty, None, &ms.value, map_val_ns, depth + 1);
            declared_sum = declared_sum.saturating_add(c);
            max_declared = max_declared.max(c);
        }
    }
    let val_total = if let Some(ap) = obj.additional_properties() {
        let ap_c = eq_cost_pair(ap, None, &ms.value, map_val_ns, depth + 1);
        declared_sum
            .saturating_add(n.saturating_mul(ap_c))
            .min(n.saturating_mul(max_declared.max(ap_c)))
    } else {
        declared_sum.min(n.saturating_mul(max_declared))
    };
    scan.saturating_add(val_total).max(1)
}

fn list_eq_cost_pair(
    la: &ListSchema,
    lhs_ns: Option<NodeSize>,
    lhs_bound: Option<u64>,
    lb: &ListSchema,
    rhs_ns: Option<NodeSize>,
    rhs_bound: Option<u64>,
    depth: usize,
) -> u64 {
    let lhs_n = match lhs_bound {
        Some(b) => b,
        None => {
            let lhs_raw = lhs_ns.map_or_else(
                || list_schema_max_len(la, MAX_K8S_OBJECT_BYTES),
                |ns| ns.size,
            );
            if la.max_items != UNBOUNDED {
                lhs_raw.min(la.max_items)
            } else {
                lhs_raw
            }
        }
    };
    let rhs_n = match rhs_bound {
        Some(b) => b,
        None => {
            let rhs_raw = rhs_ns.map_or_else(
                || list_schema_max_len(lb, MAX_K8S_OBJECT_BYTES),
                |ns| ns.size,
            );
            if lb.max_items != UNBOUNDED {
                rhs_raw.min(lb.max_items)
            } else {
                rhs_raw
            }
        }
    };
    let n = lhs_n.min(rhs_n);
    if n == 0 {
        return 1;
    }
    let lhs_elem_ns = lhs_ns.map(|ns| ns.index_elem_for_eq(&la.elem));
    let rhs_elem_ns = rhs_ns.map(|ns| ns.index_elem_for_eq(&lb.elem));
    let inner_eq = eq_cost_pair(&la.elem, lhs_elem_ns, &lb.elem, rhs_elem_ns, depth + 1);
    let materialize = n.saturating_mul(2);
    let mut cmp_cost = 0u64;
    for lschema in [la, lb] {
        let c = match lschema.list_type {
            CelListType::Atomic => n.saturating_mul(1u64.saturating_add(inner_eq)),
            CelListType::Set => n
                .saturating_mul(n)
                .saturating_mul(2)
                .saturating_mul(1u64.saturating_add(inner_eq)),
            CelListType::Map => {
                let keys = (lschema.map_keys().len() as u64).max(1);
                let lhs_lookup = match &la.elem {
                    CelType::Map(_) => clamp_size_by_type(
                        lhs_elem_ns
                            .map_or_else(|| type_map_lookup_overhead(&la.elem), |ns| ns.size),
                        &la.elem,
                    ),
                    _ => type_map_lookup_overhead(&la.elem),
                };
                let rhs_lookup = match &lb.elem {
                    CelType::Map(_) => clamp_size_by_type(
                        rhs_elem_ns
                            .map_or_else(|| type_map_lookup_overhead(&lb.elem), |ns| ns.size),
                        &lb.elem,
                    ),
                    _ => type_map_lookup_overhead(&lb.elem),
                };
                let per_key = 1u64.saturating_add(lhs_lookup).saturating_add(rhs_lookup);
                let per_pair = 1u64.saturating_add(keys.saturating_mul(per_key));
                let key_scans = n
                    .saturating_mul(n)
                    .saturating_mul(2)
                    .saturating_mul(per_pair);
                let matched_eq = n.saturating_mul(2).saturating_mul(inner_eq);
                key_scans.saturating_add(matched_eq)
            }
        };
        cmp_cost = cmp_cost.max(c);
    }
    materialize.saturating_add(cmp_cost).max(1)
}

fn object_eq_cost_pair(oa: &ObjectSchema, ob: &ObjectSchema, depth: usize) -> u64 {
    let scan_a = worst_case_object_raw_entries(oa, MAX_K8S_OBJECT_BYTES);
    let scan_b = worst_case_object_raw_entries(ob, MAX_K8S_OBJECT_BYTES);
    // Symmetric upper bound across both operand orders (`2*scan_a + scan_b` and
    // `scan_a + 2*scan_b`), because `cel_eq_metered` normalizes materialized lists/maps
    // ahead of `DocRef` operands (`value.rs`), which can swap nested `(lhs, rhs)` order.
    let mut total = scan_a
        .saturating_add(scan_b)
        .saturating_add(scan_a.max(scan_b));
    for (name, fa) in oa.fields() {
        if let Some(fb) = object_visible_field_type(ob, name) {
            total = total.saturating_add(eq_cost_pair(fa, None, fb, None, depth + 1));
        }
    }
    if oa.is_embedded_resource() && oa.field("metadata").is_none() {
        if let (Some(meta_ty), Some(fb)) = (
            ObjectSchema::embedded_resource_field_ref("metadata"),
            object_visible_field_type(ob, "metadata"),
        ) {
            total = total.saturating_add(eq_cost_pair(meta_ty, None, fb, None, depth + 1));
        }
    }
    if let Some(ap_a) = oa.additional_properties() {
        for (name, fb) in ob.fields() {
            let covered_by_oa = oa.field(name).is_some()
                || (oa.is_embedded_resource()
                    && ObjectSchema::embedded_resource_field_ref(name).is_some());
            if !covered_by_oa {
                total = total.saturating_add(eq_cost_pair(ap_a, None, fb, None, depth + 1));
            }
        }
        if ob.is_embedded_resource()
            && ob.field("metadata").is_none()
            && oa.field("metadata").is_none()
            && !oa.is_embedded_resource()
        {
            if let Some(meta_ty) = ObjectSchema::embedded_resource_field_ref("metadata") {
                total = total.saturating_add(eq_cost_pair(ap_a, None, meta_ty, None, depth + 1));
            }
        }
        if let Some(ap_b) = ob.additional_properties() {
            let req_a = oa
                .fields()
                .iter()
                .filter(|(name, _)| oa.is_field_required(name))
                .count() as u64;
            let req_b = ob
                .fields()
                .iter()
                .filter(|(name, _)| ob.is_field_required(name))
                .count() as u64;
            let extra = scan_a
                .saturating_sub(req_a)
                .min(scan_b.saturating_sub(req_b));
            if extra > 0 {
                let ap_eq = eq_cost_pair(ap_a, None, ap_b, None, depth + 1);
                total = total.saturating_add(extra.saturating_mul(ap_eq));
            }
        }
    }
    total.max(1)
}

/// Pairwise recursive upper bound on runtime cost charged by `cel_eq_metered` for comparing
/// `(lhs_ty, lhs_ns)` against `(rhs_ty, rhs_ns)`.
///
/// Combines BOTH schemas' `x-kubernetes-list-type` (`set`/`map`) semantics at every nesting level
/// (matching `doc_refs_eq_metered` in `value.rs`) while using computed [`NodeSize`] bounds when
/// available so bounded computed values (such as `'a'.split(',')`) do not fall back to 3 MiB.
fn eq_cost_pair(
    lhs_ty: &CelType,
    lhs_ns: Option<NodeSize>,
    rhs_ty: &CelType,
    rhs_ns: Option<NodeSize>,
    depth: usize,
) -> u64 {
    eq_cost_pair_ext(lhs_ty, lhs_ns, None, rhs_ty, rhs_ns, None, depth)
}

fn eq_cost_pair_ext(
    lhs_ty: &CelType,
    lhs_ns: Option<NodeSize>,
    lhs_bound: Option<u64>,
    rhs_ty: &CelType,
    rhs_ns: Option<NodeSize>,
    rhs_bound: Option<u64>,
    depth: usize,
) -> u64 {
    if depth > 16 {
        return u64::MAX;
    }
    match (lhs_ty, rhs_ty) {
        (CelType::Optional(a), CelType::Optional(b)) => {
            return eq_cost_pair_ext(a, lhs_ns, lhs_bound, b, rhs_ns, rhs_bound, depth + 1);
        }
        (CelType::Optional(a), CelType::Dyn) => {
            return eq_cost_pair_ext(
                a,
                lhs_ns,
                lhs_bound,
                &CelType::Dyn,
                rhs_ns,
                rhs_bound,
                depth + 1,
            );
        }
        (CelType::Dyn, CelType::Optional(b)) => {
            return eq_cost_pair_ext(
                &CelType::Dyn,
                lhs_ns,
                lhs_bound,
                b,
                rhs_ns,
                rhs_bound,
                depth + 1,
            );
        }
        (CelType::Optional(_), _) | (_, CelType::Optional(_)) => return 0,
        _ => {}
    }
    if is_scalar_eq_type(lhs_ty) || is_scalar_eq_type(rhs_ty) {
        return 0;
    }
    match (lhs_ty, rhs_ty) {
        (CelType::List(la), CelType::List(lb)) => {
            list_eq_cost_pair(la, lhs_ns, lhs_bound, lb, rhs_ns, rhs_bound, depth)
        }
        (CelType::Map(ma), CelType::Map(mb)) => {
            let lhs_n = match lhs_bound {
                Some(b) => b,
                None => clamp_size_by_type(
                    lhs_ns.map_or_else(|| worst_case_size(lhs_ty), |ns| ns.size),
                    lhs_ty,
                ),
            };
            let rhs_n = match rhs_bound {
                Some(b) => b,
                None => clamp_size_by_type(
                    rhs_ns.map_or_else(|| worst_case_size(rhs_ty), |ns| ns.size),
                    rhs_ty,
                ),
            };
            let n = lhs_n.min(rhs_n);
            if n == 0 {
                // Runtime checks stored map lengths in O(1) before scanning entries.
                return 1;
            }
            let l_key_bytes = clamp_size_by_type(
                lhs_ns
                    .and_then(NodeSize::key_max_size)
                    .unwrap_or_else(|| worst_case_size(&ma.key)),
                &ma.key,
            );
            let r_key_bytes = clamp_size_by_type(
                rhs_ns
                    .and_then(NodeSize::key_max_size)
                    .unwrap_or_else(|| worst_case_size(&mb.key)),
                &mb.key,
            );
            let key_eq = map_key_eq_cost(&ma.key, l_key_bytes)
                .max(map_key_eq_cost(&mb.key, r_key_bytes))
                .max(1);
            let val_eq = eq_cost_pair(
                &ma.value,
                lhs_ns.map(|ns| ns.index_elem_for_eq(&ma.value)),
                &mb.value,
                rhs_ns.map(|ns| ns.index_elem_for_eq(&mb.value)),
                depth + 1,
            );
            // Symmetric across both operand orders: `objects_doc_eq_metered` scans all entries
            // of both maps (charging `<= lhs_n + rhs_n`), and only runs the third pass when
            // both entry counts match (`<= min(lhs_n, rhs_n) = n`).
            let doc_scan_base = lhs_n.saturating_add(rhs_n).saturating_add(n);
            let doc_scan = doc_scan_base.saturating_add(n.saturating_mul(val_eq));
            let mat_scan = n
                .saturating_mul(n)
                .saturating_mul(key_eq)
                .saturating_add(n.saturating_mul(val_eq));
            doc_scan.max(mat_scan).max(1)
        }
        (CelType::Object(oa), CelType::Object(ob)) => object_eq_cost_pair(oa, ob, depth),
        (CelType::Object(obj), CelType::Map(ms)) => {
            object_map_eq_cost(obj, ms, rhs_ty, rhs_ns, rhs_bound, depth)
        }
        (CelType::Map(ms), CelType::Object(obj)) => {
            object_map_eq_cost(obj, ms, lhs_ty, lhs_ns, lhs_bound, depth)
        }
        (CelType::List(_) | CelType::Map(_) | CelType::Object(_) | CelType::Dyn, CelType::Dyn)
        | (CelType::Dyn, CelType::List(_) | CelType::Map(_) | CelType::Object(_)) => u64::MAX,
        _ => 0,
    }
}

/// Returns `true` when every runtime value of `ty` takes an `O(1)` path in
/// `stdlib::eval_list_distinct` (either a canonical hash in `canonical_scalar_hash` or the
/// `O(1)` always-distinct `NaN` fast path). `Quantity` (due to `i128` nanos overflow) can
/// still fall back to quadratic pairwise comparison in `distinct()`.
fn is_hashable_scalar_type(ty: &CelType) -> bool {
    !matches!(
        ty,
        CelType::Quantity
            | CelType::Semver
            | CelType::List(_)
            | CelType::Map(_)
            | CelType::Object(_)
            | CelType::Optional(_)
            | CelType::Dyn
    )
}

#[derive(Copy, Clone, Debug)]
struct ReachableType<'a> {
    opt_depth: u8,
    /// Per-branch upper bound on this reachable value's size (list item count, string/bytes
    /// byte length, or map property count), isolated from sibling branches of `Ternary`/`or`/
    /// `orValue` and tracking summed bounds across `+` concatenation without clamping to a
    /// single operand's `maxItems`/`maxLength`.
    size_bound: Option<u64>,
    ty: &'a CelType,
}

fn push_reachable<'a>(
    out: &mut Vec<ReachableType<'a>>,
    opt_depth: u8,
    ty: &'a CelType,
    size_bound: Option<u64>,
) {
    if let Some(existing) = out
        .iter_mut()
        .find(|existing| existing.opt_depth == opt_depth && existing.ty == ty)
    {
        existing.size_bound = match (existing.size_bound, size_bound) {
            (Some(a), Some(b)) => Some(a.max(b)),
            // `None` means "bounded by `ty`'s own schema limit (or unbounded if `ty` has none)".
            // Preserve any explicit bound that exceeds a finite schema cap (e.g. list/string `+`)
            // while remaining `None` when `ty` itself is unbounded so an unbounded branch is never
            // clamped down to a sibling's smaller explicit bound.
            (Some(a), None) | (None, Some(a)) => type_explicit_max_size(ty).map(|cap| a.max(cap)),
            (None, None) => None,
        };
    } else {
        out.push(ReachableType {
            opt_depth,
            size_bound,
            ty,
        });
    }
}

fn materialize_list_bound(rt: ReachableType<'_>, size: u64) -> u64 {
    if rt.opt_depth == 0
        && matches!(rt.ty, CelType::List(ls) if ls.list_type != CelListType::Atomic)
    {
        rt.size_bound
            .unwrap_or_else(|| clamp_size_by_type(size, rt.ty))
    } else {
        0
    }
}

fn has_unwrapped_dyn(rts: &[ReachableType<'_>]) -> bool {
    rts.iter()
        .any(|rt| rt.opt_depth == 0 && matches!(rt.ty, CelType::Dyn))
}

fn add_category_max_bound(
    rts: &[ReachableType<'_>],
    fallback: Option<u64>,
    is_cat: fn(&CelType) -> bool,
) -> Option<Option<u64>> {
    let mut found = false;
    let mut acc: Option<u64> = Some(0);
    for rt in rts {
        if rt.opt_depth == 0 && (is_cat(rt.ty) || matches!(rt.ty, CelType::Dyn)) {
            found = true;
            acc = match (acc, rt.size_bound.or(fallback)) {
                (Some(a), Some(b)) => Some(a.max(b)),
                _ => None,
            };
        }
    }
    found.then_some(acc)
}

#[allow(clippy::too_many_arguments)]
fn push_add_category<'a>(
    res_ty: &'a CelType,
    lhs_rts: &[ReachableType<'a>],
    lhs_fb: Option<u64>,
    rhs_rts: &[ReachableType<'a>],
    rhs_fb: Option<u64>,
    wrap_opt: u8,
    emit_dyn: bool,
    is_cat: fn(&CelType) -> bool,
    out: &mut Vec<ReachableType<'a>>,
) {
    let (Some(lb), Some(rb)) = (
        add_category_max_bound(lhs_rts, lhs_fb, is_cat),
        add_category_max_bound(rhs_rts, rhs_fb, is_cat),
    ) else {
        return;
    };
    let sum = match (lb, rb) {
        (Some(x), Some(y)) => Some(x.saturating_add(y)),
        _ => None,
    };
    if is_cat(res_ty) {
        push_reachable(out, wrap_opt, res_ty, sum);
        if matches!(res_ty, CelType::List(_)) {
            for rt in lhs_rts.iter().chain(rhs_rts) {
                if rt.opt_depth == 0
                    && (is_cat(rt.ty) || (emit_dyn && matches!(rt.ty, CelType::Dyn)))
                {
                    push_reachable(out, wrap_opt, rt.ty, sum);
                }
            }
        }
    } else if matches!(res_ty, CelType::Dyn) {
        for rt in lhs_rts.iter().chain(rhs_rts) {
            if rt.opt_depth == 0 && (is_cat(rt.ty) || (emit_dyn && matches!(rt.ty, CelType::Dyn))) {
                push_reachable(out, wrap_opt, rt.ty, sum);
            }
        }
    }
}

const NODE_SIZE_HAS_ELEM_MAX: u16 = 1 << 0;
const NODE_SIZE_HAS_DEEP_MAX: u16 = 1 << 1;
const NODE_SIZE_HAS_KEY_MAX: u16 = 1 << 2;
const NODE_SIZE_IS_EMPTY: u16 = 1 << 3;
const NODE_SIZE_HAS_ITER_MAX: u16 = 1 << 4;
const NODE_SIZE_MAY_HAVE_HIDDEN_OBJ: u16 = 1 << 5;
const NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ: u16 = 1 << 6;
const NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ: u16 = 1 << 7;
const NODE_SIZE_HAS_LIST_ELEM_MAX: u16 = 1 << 8;
const NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX: u16 = 1 << 9;
const NODE_SIZE_HIDDEN_OBJ_MASK: u16 = NODE_SIZE_MAY_HAVE_HIDDEN_OBJ
    | NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ
    | NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ;

/// Static worst-case size metadata propagated bottom-up through [`StaticCostEstimator`].
///
/// [`MAX_K8S_OBJECT_BYTES`] applies strictly to raw input leaves (`worst_case_size`); computed
/// results (concatenations, string/list transforms, materialized containers, optionals,
/// ternaries, and comprehensions) preserve their full unbounded computed sizes across
/// indexing, map field selection, optional unwrapping, and comprehension variable bindings.
///
/// Tracks:
/// - `iter_max` separately from `elem_max` so joining a map (`{'k': big}`) with an empty list
///   preserves the map value bound for indexing while keeping the key bound for iteration.
/// - `list_elem_max` and `deep_list_elem_max` separately from `elem_max`/`deep_elem_max` so
///   sibling string byte lengths (e.g. `[big_str, [1]].flatten()`) do not inflate list fan-out.
/// - Direct list nesting depths (`list_depth`, `elem_list_depth`, `deep_list_depth`) separately
///   from optional-wrapped list depths (`opt_list_depth`, `nested_opt_list_depth`) so `flatten`
///   never decrements list depth inside an `Optional`.
/// - `preserve_unknown_fields` hidden-object flags in `flags: u16`.
///
/// Compact `64 B` (`<= 64 B`) layout with zero `perf-lint` findings.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
struct NodeSize {
    /// Worst-case size of this value: UTF-8 bytes for `String`/`Bytes`, element/entry count
    /// for `List`/`Map`/`Object`, or inner value's `size` for `Optional`.
    size: u64,
    /// Worst-case computed size of a direct element (list) or value (map) extracted via indexing
    /// or field selection when [`NODE_SIZE_HAS_ELEM_MAX`] is set.
    elem_max: u64,
    /// Conservative upper bound on any element/value/key nested at depth `>= 2` inside this
    /// container when [`NODE_SIZE_HAS_DEEP_MAX`] is set.
    deep_elem_max: u64,
    /// Worst-case computed size of a map key inside `Expr::Map` when [`NODE_SIZE_HAS_KEY_MAX`] is
    /// set (for map key equality and map comprehensions).
    key_max: u64,
    /// Worst-case computed size of an item yielded by comprehension iteration over this container
    /// (list elements for `List`, keys for `Map`/`Object`) when [`NODE_SIZE_HAS_ITER_MAX`] is set.
    iter_max: u64,
    /// Worst-case computed length of a direct child `List` element (ignoring non-list siblings
    /// such as strings) when [`NODE_SIZE_HAS_LIST_ELEM_MAX`] is set.
    list_elem_max: u64,
    /// Worst-case computed length of any `List` nested at depth `>= 2` inside this container when
    /// [`NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX`] is set.
    deep_list_elem_max: u64,
    /// Packed presence/empty/hidden-object flags (`NODE_SIZE_*`).
    flags: u16,
    /// Maximum reachable contiguous outer `List` nesting depth of this value (`0` for non-lists
    /// including `Optional`, `u8::MAX` for `Dyn`).
    list_depth: u8,
    /// Maximum reachable contiguous outer `List` nesting depth of a direct element/value.
    elem_list_depth: u8,
    /// Maximum reachable contiguous outer `List` nesting depth of any descendant at depth `>= 2`.
    deep_list_depth: u8,
    /// Maximum reachable `List` nesting depth after unwrapping `>= 1` outer `Optional` layers.
    opt_list_depth: u8,
    /// Maximum reachable `opt_list_depth` of any element/descendant nested inside this container
    /// (never decremented by `flatten`, which never descends into `Optional` values).
    nested_opt_list_depth: u8,
}

const _: () = assert!(core::mem::size_of::<NodeSize>() <= 64);

#[inline]
const fn inc_list_depth(d: u8) -> u8 {
    if d == u8::MAX {
        u8::MAX
    } else {
        d.saturating_add(1)
    }
}

/// Contiguous outer `List` nesting depth of `ty`. Does NOT unwrap `Optional` because `flatten()`
/// never flattens `Optional` values.
fn type_list_depth(ty: &CelType, depth: usize) -> u8 {
    if depth > 32 {
        return u8::MAX;
    }
    match ty {
        CelType::List(ls) => inc_list_depth(type_list_depth(&ls.elem, depth + 1)),
        CelType::Dyn => u8::MAX,
        _ => 0,
    }
}

/// Maximum `List` nesting depth reachable by unwrapping `>= 1` outer `Optional` layers on `ty`.
fn type_opt_list_depth(ty: &CelType, depth: usize) -> u8 {
    if depth > 32 {
        return u8::MAX;
    }
    match ty {
        CelType::Optional(inner) => {
            type_list_depth(inner, depth + 1).max(type_opt_list_depth(inner, depth + 1))
        }
        CelType::Dyn => u8::MAX,
        _ => 0,
    }
}

/// Maximum `opt_list_depth` of any element/field/descendant nested inside `ty`.
fn type_nested_opt_list_depth(ty: &CelType, depth: usize) -> u8 {
    if depth > 16 {
        return u8::MAX;
    }
    match ty {
        CelType::Optional(inner) => {
            let (ce, cd) = type_elem_and_deep_list_depth(inner, depth + 1);
            ce.max(cd).max(type_nested_opt_list_depth(inner, depth + 1))
        }
        CelType::List(ls) => type_opt_list_depth(&ls.elem, depth + 1)
            .max(type_nested_opt_list_depth(&ls.elem, depth + 1)),
        CelType::Map(ms) => type_opt_list_depth(&ms.value, depth + 1)
            .max(type_nested_opt_list_depth(&ms.value, depth + 1)),
        CelType::Object(obj) => {
            let mut max_d = 0u8;
            for (_name, field_ty) in obj.fields() {
                max_d = max_d
                    .max(type_opt_list_depth(field_ty, depth + 1))
                    .max(type_nested_opt_list_depth(field_ty, depth + 1));
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            max_d = max_d
                                .max(type_opt_list_depth(ft, depth + 1))
                                .max(type_nested_opt_list_depth(ft, depth + 1));
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                max_d = max_d
                    .max(type_opt_list_depth(ap, depth + 1))
                    .max(type_nested_opt_list_depth(ap, depth + 1));
            }
            max_d
        }
        CelType::Dyn => u8::MAX,
        _ => 0,
    }
}

fn type_elem_and_deep_list_depth(ty: &CelType, depth: usize) -> (u8, u8) {
    if depth > 16 {
        return (u8::MAX, u8::MAX);
    }
    match unwrap_optional_type(ty) {
        CelType::List(ls) => {
            let cs = type_list_depth(&ls.elem, depth + 1);
            let (ce, cd) = type_elem_and_deep_list_depth(&ls.elem, depth + 1);
            (cs, ce.max(cd))
        }
        CelType::Map(ms) => {
            let cs = type_list_depth(&ms.value, depth + 1);
            let (ce, cd) = type_elem_and_deep_list_depth(&ms.value, depth + 1);
            (cs, ce.max(cd))
        }
        CelType::Object(obj) => {
            let mut elem_d = 0u8;
            let mut deep_d = 0u8;
            for (_name, field_ty) in obj.fields() {
                let cs = type_list_depth(field_ty, depth + 1);
                let (ce, cd) = type_elem_and_deep_list_depth(field_ty, depth + 1);
                elem_d = elem_d.max(cs);
                deep_d = deep_d.max(ce).max(cd);
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            let cs = type_list_depth(ft, depth + 1);
                            let (ce, cd) = type_elem_and_deep_list_depth(ft, depth + 1);
                            elem_d = elem_d.max(cs);
                            deep_d = deep_d.max(ce).max(cd);
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                let cs = type_list_depth(ap, depth + 1);
                let (ce, cd) = type_elem_and_deep_list_depth(ap, depth + 1);
                elem_d = elem_d.max(cs);
                deep_d = deep_d.max(ce).max(cd);
            }
            (elem_d, deep_d)
        }
        CelType::Dyn => (u8::MAX, u8::MAX),
        _ => (0, 0),
    }
}

#[inline]
const fn promote_child_hidden_flags(child_flags: u16) -> u16 {
    let mut out = 0u16;
    if (child_flags & NODE_SIZE_MAY_HAVE_HIDDEN_OBJ) != 0 {
        out |= NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ;
    }
    if (child_flags & (NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ | NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ))
        != 0
    {
        out |= NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ;
    }
    out
}

#[inline]
const fn shift_index_hidden_flags(parent_flags: u16) -> u16 {
    let mut out = 0u16;
    if (parent_flags & NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ) != 0 {
        out |= NODE_SIZE_MAY_HAVE_HIDDEN_OBJ;
    }
    if (parent_flags & NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ) != 0 {
        out |= NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ | NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ;
    }
    out
}

fn type_hidden_obj_flags(ty: &CelType, depth: usize) -> u16 {
    if depth > 16 {
        return NODE_SIZE_HIDDEN_OBJ_MASK;
    }
    match unwrap_optional_type(ty) {
        CelType::Object(obj) => {
            let mut flags = if object_may_have_uncounted_hidden_entries(obj) {
                NODE_SIZE_MAY_HAVE_HIDDEN_OBJ
            } else {
                0
            };
            for (_name, field_ty) in obj.fields() {
                flags |= promote_child_hidden_flags(type_hidden_obj_flags(field_ty, depth + 1));
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            flags |=
                                promote_child_hidden_flags(type_hidden_obj_flags(ft, depth + 1));
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                flags |= promote_child_hidden_flags(type_hidden_obj_flags(ap, depth + 1));
            }
            flags
        }
        CelType::List(ls) => promote_child_hidden_flags(type_hidden_obj_flags(&ls.elem, depth + 1)),
        CelType::Map(ms) => promote_child_hidden_flags(type_hidden_obj_flags(&ms.value, depth + 1)),
        CelType::Dyn => NODE_SIZE_HIDDEN_OBJ_MASK,
        _ => 0,
    }
}

fn unwrap_optional_type(mut ty: &CelType) -> &CelType {
    while let CelType::Optional(inner) = ty {
        ty = inner.as_ref();
    }
    ty
}

fn unwrap_one_optional(ty: &CelType) -> &CelType {
    match ty {
        CelType::Optional(inner) => inner.as_ref(),
        other => other,
    }
}

fn type_direct_list_size(ty: &CelType) -> u64 {
    match ty {
        CelType::List(_) => worst_case_size(ty),
        CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 0,
    }
}

fn type_list_elem_worst_case_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::List(ls) => type_direct_list_size(&ls.elem),
        CelType::Map(ms) => type_direct_list_size(&ms.value),
        CelType::Object(obj) => {
            let mut max_sz = 0u64;
            for (_name, ft) in obj.fields() {
                max_sz = max_sz.max(type_direct_list_size(ft));
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            max_sz = max_sz.max(type_direct_list_size(ft));
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                max_sz = max_sz.max(type_direct_list_size(ap));
            }
            max_sz
        }
        CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 0,
    }
}

fn type_max_nested_list_size(ty: &CelType, depth: usize) -> u64 {
    if depth > 16 {
        return MAX_K8S_OBJECT_BYTES;
    }
    let cur = unwrap_optional_type(ty);
    let direct = match cur {
        CelType::List(_) => worst_case_size(cur),
        CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 0,
    };
    let deeper = match cur {
        CelType::List(ls) => type_max_nested_list_size(&ls.elem, depth + 1),
        CelType::Map(ms) => type_max_nested_list_size(&ms.value, depth + 1),
        CelType::Object(obj) => {
            let mut max_sz = 0u64;
            for (_name, ft) in obj.fields() {
                max_sz = max_sz.max(type_max_nested_list_size(ft, depth + 1));
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            max_sz = max_sz.max(type_max_nested_list_size(ft, depth + 1));
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                max_sz = max_sz.max(type_max_nested_list_size(ap, depth + 1));
            }
            max_sz
        }
        CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 0,
    };
    direct.max(deeper)
}

fn type_any_descendant_list_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::List(ls) => type_max_nested_list_size(&ls.elem, 1),
        CelType::Map(ms) => type_max_nested_list_size(&ms.value, 1),
        CelType::Object(obj) => {
            let mut max_sz = 0u64;
            for (_name, ft) in obj.fields() {
                max_sz = max_sz.max(type_max_nested_list_size(ft, 1));
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            max_sz = max_sz.max(type_max_nested_list_size(ft, 1));
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                max_sz = max_sz.max(type_max_nested_list_size(ap, 1));
            }
            max_sz
        }
        CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 0,
    }
}

fn type_deep_list_elem_worst_case_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::List(ls) => type_any_descendant_list_size(&ls.elem),
        CelType::Map(ms) => type_any_descendant_list_size(&ms.value),
        CelType::Object(obj) => {
            let mut max_sz = 0u64;
            for (_name, ft) in obj.fields() {
                max_sz = max_sz.max(type_any_descendant_list_size(ft));
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            max_sz = max_sz.max(type_any_descendant_list_size(ft));
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                max_sz = max_sz.max(type_any_descendant_list_size(ap));
            }
            max_sz
        }
        CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 0,
    }
}

fn is_scalar_eq_type(ty: &CelType) -> bool {
    matches!(
        ty,
        CelType::Null
            | CelType::Bool
            | CelType::Int
            | CelType::Uint
            | CelType::Double
            | CelType::String { .. }
            | CelType::Bytes { .. }
            | CelType::Duration
            | CelType::Timestamp
            | CelType::Quantity
            | CelType::Semver
            | CelType::Url
            | CelType::Ip
            | CelType::Cidr
            | CelType::Type
            | CelType::Format
            | CelType::IntOrString
    )
}

fn type_elem_worst_case_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::List(ls) => worst_case_size(&ls.elem),
        CelType::Map(ms) => worst_case_size(&ms.value),
        CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 1,
    }
}

fn type_max_nested_size(ty: &CelType, depth: usize) -> u64 {
    if depth > 16 {
        return MAX_K8S_OBJECT_BYTES;
    }
    let cur = unwrap_optional_type(ty);
    let direct = worst_case_size(cur);
    let deeper = match cur {
        CelType::List(ls) => type_max_nested_size(&ls.elem, depth + 1),
        CelType::Map(ms) => {
            type_max_nested_size(&ms.value, depth + 1).max(worst_case_size(&ms.key))
        }
        CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 0,
    };
    direct.max(deeper)
}

/// Worst-case size of any descendant (element, map value, or map key) nested at depth `>= 1`
/// inside `ty`, used when `ty` is placed as an untracked schema element inside a parent container.
fn type_any_descendant_worst_case_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::List(ls) => type_max_nested_size(&ls.elem, 1),
        CelType::Map(ms) => type_max_nested_size(&ms.value, 1).max(worst_case_size(&ms.key)),
        CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 1,
    }
}

fn type_deep_elem_worst_case_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::List(ls) => match unwrap_optional_type(&ls.elem) {
            CelType::List(inner) => type_max_nested_size(&inner.elem, 1),
            CelType::Map(inner) => {
                type_max_nested_size(&inner.value, 1).max(worst_case_size(&inner.key))
            }
            CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
            _ => 1,
        },
        CelType::Map(ms) => match unwrap_optional_type(&ms.value) {
            CelType::List(inner) => type_max_nested_size(&inner.elem, 1),
            CelType::Map(inner) => {
                type_max_nested_size(&inner.value, 1).max(worst_case_size(&inner.key))
            }
            CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
            _ => 1,
        },
        CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 1,
    }
}

fn type_key_worst_case_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::Map(ms) => worst_case_size(&ms.key),
        CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 1,
    }
}

/// Result of a URL accessor on `url(s)`, `s` being at most `source` bytes (v1.38
/// `library/cost.go`): no longer than the URL, but for the percent-encoding of
/// the path, which makes up to three bytes of one.
fn url_component_size(func: &str, source: u64, res_ty: &CelType) -> NodeSize {
    let factor = if func == "getEscapedPath" { 3 } else { 1 };
    let mut out = NodeSize::from_type(res_ty);
    out.size = out.size.min(source.saturating_mul(factor));
    out
}

fn type_iter_worst_case_size(ty: &CelType) -> u64 {
    match unwrap_optional_type(ty) {
        CelType::List(ls) => worst_case_size(&ls.elem),
        CelType::Map(ms) => worst_case_size(&ms.key),
        CelType::Object(_) | CelType::Dyn => MAX_K8S_OBJECT_BYTES,
        _ => 1,
    }
}

fn merge_opt_bound(
    a: Option<u64>,
    a_fallback: impl FnOnce() -> u64,
    b: Option<u64>,
    b_fallback: impl FnOnce() -> u64,
) -> Option<u64> {
    match (a, b) {
        (None, None) => None,
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x.max(b_fallback())),
        (None, Some(y)) => Some(a_fallback().max(y)),
    }
}

/// Returns `true` when `ty` is `Dyn` or erases a nested container type parameter to `Dyn`
/// (e.g. `List<Dyn>`, `Map<K, Dyn>`, `Map<Dyn, V>`, `Optional<List<Dyn>>`, `List<Map<K, Dyn>>`),
/// meaning schema-derived nested bounds from concrete branch types must be materialized onto
/// [`NodeSize`] before static type erasure loses them.
fn type_contains_dyn(ty: &CelType, depth: usize) -> bool {
    if depth > 16 {
        return true;
    }
    match ty {
        CelType::Dyn => true,
        CelType::Optional(inner) => type_contains_dyn(inner, depth + 1),
        CelType::List(ls) => type_contains_dyn(&ls.elem, depth + 1),
        CelType::Map(ms) => {
            type_contains_dyn(&ms.key, depth + 1) || type_contains_dyn(&ms.value, depth + 1)
        }
        _ => false,
    }
}

impl NodeSize {
    #[inline]
    const fn leaf(size: u64) -> Self {
        Self {
            size,
            elem_max: 0,
            deep_elem_max: 0,
            key_max: 0,
            iter_max: 0,
            list_elem_max: 0,
            deep_list_elem_max: 0,
            flags: 0,
            list_depth: 0,
            elem_list_depth: 0,
            deep_list_depth: 0,
            opt_list_depth: 0,
            nested_opt_list_depth: 0,
        }
    }

    fn from_type(ty: &CelType) -> Self {
        let list_depth = type_list_depth(ty, 0);
        let (elem_list_depth, deep_list_depth) = type_elem_and_deep_list_depth(ty, 0);
        let opt_list_depth = type_opt_list_depth(ty, 0);
        let nested_opt_list_depth = type_nested_opt_list_depth(ty, 0);
        let flags = type_hidden_obj_flags(ty, 0);
        Self {
            size: worst_case_size(ty),
            elem_max: 0,
            deep_elem_max: 0,
            key_max: 0,
            iter_max: 0,
            list_elem_max: 0,
            deep_list_elem_max: 0,
            flags,
            list_depth,
            elem_list_depth,
            deep_list_depth,
            opt_list_depth,
            nested_opt_list_depth,
        }
    }

    /// Builds a [`NodeSize`] from a schema type whose static type is being erased to `Dyn`
    /// (e.g., computed object indexing), materializing nested element/iterator/list bounds.
    fn from_type_erased(ty: &CelType) -> Self {
        Self::from_type(ty).materialize_type_bounds(ty)
    }

    /// Materializes schema-derived element/key/iterator/list bounds for any unset bound flag
    /// before this [`NodeSize`] loses its static [`CelType`] (e.g., when unified into `Dyn`).
    fn materialize_type_bounds(mut self, ty: &CelType) -> Self {
        if self.is_empty() {
            return self;
        }
        if (self.flags & NODE_SIZE_HAS_ELEM_MAX) == 0 {
            self.flags |= NODE_SIZE_HAS_ELEM_MAX;
            self.elem_max = type_elem_worst_case_size(ty);
        }
        if (self.flags & NODE_SIZE_HAS_DEEP_MAX) == 0 {
            self.flags |= NODE_SIZE_HAS_DEEP_MAX;
            self.deep_elem_max = type_deep_elem_worst_case_size(ty);
        }
        if (self.flags & NODE_SIZE_HAS_KEY_MAX) == 0 {
            self.flags |= NODE_SIZE_HAS_KEY_MAX;
            self.key_max = type_key_worst_case_size(ty);
        }
        if (self.flags & NODE_SIZE_HAS_ITER_MAX) == 0 {
            self.flags |= NODE_SIZE_HAS_ITER_MAX;
            self.iter_max = type_iter_worst_case_size(ty);
        }
        if (self.flags & NODE_SIZE_HAS_LIST_ELEM_MAX) == 0 {
            self.flags |= NODE_SIZE_HAS_LIST_ELEM_MAX;
            self.list_elem_max = type_list_elem_worst_case_size(ty);
        }
        if (self.flags & NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX) == 0 {
            self.flags |= NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX;
            self.deep_list_elem_max = type_deep_list_elem_worst_case_size(ty);
        }
        self
    }

    /// Unions `self` and `other`, materializing schema-derived nested bounds whenever the unified
    /// static result type `res_ty` erases concrete branch schemas (either at top level or inside
    /// container type parameters such as `List<Dyn>` / `Map<K, Dyn>`) into `Dyn`.
    fn union_for_type(
        self,
        self_ty: &CelType,
        other: Self,
        other_ty: &CelType,
        res_ty: &CelType,
    ) -> Self {
        if type_contains_dyn(res_ty, 0) {
            self.materialize_type_bounds(self_ty).union(
                self_ty,
                other.materialize_type_bounds(other_ty),
                other_ty,
            )
        } else {
            self.union(self_ty, other, other_ty)
        }
    }

    #[inline]
    const fn empty() -> Self {
        Self {
            size: 0,
            elem_max: 0,
            deep_elem_max: 0,
            key_max: 0,
            iter_max: 0,
            list_elem_max: 0,
            deep_list_elem_max: 0,
            flags: NODE_SIZE_IS_EMPTY,
            list_depth: 0,
            elem_list_depth: 0,
            deep_list_depth: 0,
            opt_list_depth: 0,
            nested_opt_list_depth: 0,
        }
    }

    #[inline]
    const fn empty_list() -> Self {
        Self {
            size: 0,
            elem_max: 0,
            deep_elem_max: 0,
            key_max: 0,
            iter_max: 0,
            list_elem_max: 0,
            deep_list_elem_max: 0,
            flags: NODE_SIZE_IS_EMPTY
                | NODE_SIZE_HAS_LIST_ELEM_MAX
                | NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX,
            list_depth: 1,
            elem_list_depth: 0,
            deep_list_depth: 0,
            opt_list_depth: 0,
            nested_opt_list_depth: 0,
        }
    }

    #[inline]
    const fn with_meta(
        mut self,
        hidden_flags: u16,
        list_depth: u8,
        elem_list_depth: u8,
        deep_list_depth: u8,
    ) -> Self {
        self.flags =
            (self.flags & !NODE_SIZE_HIDDEN_OBJ_MASK) | (hidden_flags & NODE_SIZE_HIDDEN_OBJ_MASK);
        self.list_depth = list_depth;
        self.elem_list_depth = elem_list_depth;
        self.deep_list_depth = deep_list_depth;
        self
    }

    #[inline]
    const fn with_opt_depths(mut self, opt_list_depth: u8, nested_opt_list_depth: u8) -> Self {
        self.opt_list_depth = opt_list_depth;
        self.nested_opt_list_depth = nested_opt_list_depth;
        self
    }

    #[inline]
    const fn with_list_bounds(
        mut self,
        list_elem_max_size: Option<u64>,
        deep_list_elem_max_size: Option<u64>,
    ) -> Self {
        self.flags &= !(NODE_SIZE_HAS_LIST_ELEM_MAX | NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX);
        match list_elem_max_size {
            Some(v) => {
                self.flags |= NODE_SIZE_HAS_LIST_ELEM_MAX;
                self.list_elem_max = v;
            }
            None => {
                self.list_elem_max = 0;
            }
        }
        match deep_list_elem_max_size {
            Some(v) => {
                self.flags |= NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX;
                self.deep_list_elem_max = v;
            }
            None => {
                self.deep_list_elem_max = 0;
            }
        }
        self
    }

    /// Wraps `self` in an `Optional<T>`: an `Optional` is NOT a `List` (`list_depth = 0`) so
    /// outer `flatten()` never descends into it, while preserving its payload's list depth in
    /// `opt_list_depth` for `.value()` / `.orValue()` unwrapping.
    #[inline]
    const fn wrap_optional(mut self) -> Self {
        let opt_ld = if self.list_depth > self.opt_list_depth {
            self.list_depth
        } else {
            self.opt_list_depth
        };
        let mut nested = if self.elem_list_depth > self.deep_list_depth {
            self.elem_list_depth
        } else {
            self.deep_list_depth
        };
        if self.nested_opt_list_depth > nested {
            nested = self.nested_opt_list_depth;
        }
        self.list_depth = 0;
        self.opt_list_depth = opt_ld;
        self.nested_opt_list_depth = nested;
        self
    }

    /// Unwraps one layer of `Optional<T>` (`.value()` or `.orValue()` receiver), restoring
    /// `opt_list_depth` into `list_depth` clamped by `res_ty`.
    fn unwrap_optional(mut self, res_ty: &CelType) -> Self {
        self.list_depth = self.opt_list_depth.min(type_list_depth(res_ty, 0));
        self.opt_list_depth = self.opt_list_depth.min(type_opt_list_depth(res_ty, 0));
        self.nested_opt_list_depth = self
            .nested_opt_list_depth
            .min(type_nested_opt_list_depth(res_ty, 0));
        self
    }

    #[inline]
    const fn hidden_obj_flags(self) -> u16 {
        self.flags & NODE_SIZE_HIDDEN_OBJ_MASK
    }

    #[inline]
    const fn may_have_hidden_obj(self) -> bool {
        (self.flags & NODE_SIZE_MAY_HAVE_HIDDEN_OBJ) != 0
    }

    const fn container(
        size: u64,
        elem_max_size: Option<u64>,
        deep_elem_max_size: Option<u64>,
        key_max_size: Option<u64>,
        iter_max_size: Option<u64>,
    ) -> Self {
        let mut flags = 0u16;
        let elem_max = match elem_max_size {
            Some(v) => {
                flags |= NODE_SIZE_HAS_ELEM_MAX;
                v
            }
            None => 0,
        };
        let deep_elem_max = match deep_elem_max_size {
            Some(v) => {
                flags |= NODE_SIZE_HAS_DEEP_MAX;
                v
            }
            None => 0,
        };
        let key_max = match key_max_size {
            Some(v) => {
                flags |= NODE_SIZE_HAS_KEY_MAX;
                v
            }
            None => 0,
        };
        let iter_max = match iter_max_size {
            Some(v) => {
                flags |= NODE_SIZE_HAS_ITER_MAX;
                v
            }
            None => 0,
        };
        Self {
            size,
            elem_max,
            deep_elem_max,
            key_max,
            iter_max,
            list_elem_max: 0,
            deep_list_elem_max: 0,
            flags,
            list_depth: 0,
            elem_list_depth: 0,
            deep_list_depth: 0,
            opt_list_depth: 0,
            nested_opt_list_depth: 0,
        }
    }

    #[inline]
    const fn list(size: u64, elem_max_size: Option<u64>, deep_elem_max_size: Option<u64>) -> Self {
        Self::container(size, elem_max_size, deep_elem_max_size, None, elem_max_size)
            .with_meta(0, 1, 0, 0)
            .with_list_bounds(Some(0), Some(0))
    }

    #[inline]
    const fn map(
        size: u64,
        val_max_size: Option<u64>,
        deep_elem_max_size: Option<u64>,
        key_max_size: Option<u64>,
    ) -> Self {
        Self::container(
            size,
            val_max_size,
            deep_elem_max_size,
            key_max_size,
            key_max_size,
        )
    }

    #[inline]
    const fn is_empty(self) -> bool {
        (self.flags & NODE_SIZE_IS_EMPTY) != 0
    }

    #[inline]
    const fn elem_max_size(self) -> Option<u64> {
        if (self.flags & NODE_SIZE_HAS_ELEM_MAX) != 0 {
            Some(self.elem_max)
        } else {
            None
        }
    }

    #[inline]
    const fn deep_elem_max_size(self) -> Option<u64> {
        if (self.flags & NODE_SIZE_HAS_DEEP_MAX) != 0 {
            Some(self.deep_elem_max)
        } else {
            None
        }
    }

    #[inline]
    const fn key_max_size(self) -> Option<u64> {
        if (self.flags & NODE_SIZE_HAS_KEY_MAX) != 0 {
            Some(self.key_max)
        } else {
            None
        }
    }

    #[inline]
    const fn iter_max_size(self) -> Option<u64> {
        if (self.flags & NODE_SIZE_HAS_ITER_MAX) != 0 {
            Some(self.iter_max)
        } else {
            None
        }
    }

    #[inline]
    const fn list_elem_max_size(self) -> Option<u64> {
        if (self.flags & NODE_SIZE_HAS_LIST_ELEM_MAX) != 0 {
            Some(self.list_elem_max)
        } else {
            None
        }
    }

    #[inline]
    const fn deep_list_elem_max_size(self) -> Option<u64> {
        if (self.flags & NODE_SIZE_HAS_DEEP_LIST_ELEM_MAX) != 0 {
            Some(self.deep_list_elem_max)
        } else {
            None
        }
    }

    fn union(self, self_ty: &CelType, other: Self, other_ty: &CelType) -> Self {
        let hidden_flags = self.hidden_obj_flags() | other.hidden_obj_flags();
        let list_depth = self.list_depth.max(other.list_depth);
        let elem_list_depth = self.elem_list_depth.max(other.elem_list_depth);
        let deep_list_depth = self.deep_list_depth.max(other.deep_list_depth);
        let opt_list_depth = self.opt_list_depth.max(other.opt_list_depth);
        let nested_opt_list_depth = self.nested_opt_list_depth.max(other.nested_opt_list_depth);
        if self.is_empty() {
            return other
                .with_meta(hidden_flags, list_depth, elem_list_depth, deep_list_depth)
                .with_opt_depths(opt_list_depth, nested_opt_list_depth);
        }
        if other.is_empty() {
            return self
                .with_meta(hidden_flags, list_depth, elem_list_depth, deep_list_depth)
                .with_opt_depths(opt_list_depth, nested_opt_list_depth);
        }
        Self::container(
            self.size.max(other.size),
            merge_opt_bound(
                self.elem_max_size(),
                || type_elem_worst_case_size(self_ty),
                other.elem_max_size(),
                || type_elem_worst_case_size(other_ty),
            ),
            merge_opt_bound(
                self.deep_elem_max_size(),
                || type_deep_elem_worst_case_size(self_ty),
                other.deep_elem_max_size(),
                || type_deep_elem_worst_case_size(other_ty),
            ),
            merge_opt_bound(
                self.key_max_size(),
                || type_key_worst_case_size(self_ty),
                other.key_max_size(),
                || type_key_worst_case_size(other_ty),
            ),
            merge_opt_bound(
                self.iter_max_size(),
                || type_iter_worst_case_size(self_ty),
                other.iter_max_size(),
                || type_iter_worst_case_size(other_ty),
            ),
        )
        .with_meta(hidden_flags, list_depth, elem_list_depth, deep_list_depth)
        .with_opt_depths(opt_list_depth, nested_opt_list_depth)
        .with_list_bounds(
            merge_opt_bound(
                self.list_elem_max_size(),
                || type_list_elem_worst_case_size(self_ty),
                other.list_elem_max_size(),
                || type_list_elem_worst_case_size(other_ty),
            ),
            merge_opt_bound(
                self.deep_list_elem_max_size(),
                || type_deep_list_elem_worst_case_size(self_ty),
                other.deep_list_elem_max_size(),
                || type_deep_list_elem_worst_case_size(other_ty),
            ),
        )
    }

    /// Size metadata for an element extracted from this container via indexing or map selection.
    fn index_elem(self, res_ty: &CelType) -> Self {
        let deep = self.deep_elem_max_size();
        let deep_list = self.deep_list_elem_max_size();
        let ty_list_depth = type_list_depth(res_ty, 0);
        let (ty_elem_ld, ty_deep_ld) = type_elem_and_deep_list_depth(res_ty, 0);
        let ty_opt_ld = type_opt_list_depth(res_ty, 0);
        let ty_nested_opt_ld = type_nested_opt_list_depth(res_ty, 0);
        let hidden_flags = shift_index_hidden_flags(self.flags) & type_hidden_obj_flags(res_ty, 0);
        let list_depth = self.elem_list_depth.min(ty_list_depth);
        let elem_list_depth = self.deep_list_depth.min(ty_elem_ld);
        let deep_list_depth = self.deep_list_depth.min(ty_deep_ld);
        let opt_list_depth = self.nested_opt_list_depth.min(ty_opt_ld);
        let nested_opt_list_depth = self.nested_opt_list_depth.min(ty_nested_opt_ld);
        let size = clamp_size_by_type(
            self.elem_max_size()
                .unwrap_or_else(|| worst_case_size(res_ty)),
            res_ty,
        );
        Self::container(size, deep, deep, deep, deep)
            .with_meta(hidden_flags, list_depth, elem_list_depth, deep_list_depth)
            .with_opt_depths(opt_list_depth, nested_opt_list_depth)
            .with_list_bounds(deep_list, deep_list)
    }

    /// Tighter element `NodeSize` for equality estimation: when `res_ty` is a direct `List`,
    /// uses `list_elem_max` so sibling non-list elements (e.g. strings) do not inflate list length.
    fn index_elem_for_eq(self, res_ty: &CelType) -> Self {
        let mut out = self.index_elem(res_ty);
        if matches!(res_ty, CelType::List(_)) {
            if let Some(lm) = self.list_elem_max_size() {
                out.size = clamp_size_by_type(lm, res_ty);
            }
        }
        out
    }

    /// Element `NodeSize` for equality comparisons against a [`ReachableType`], honoring its
    /// per-branch `size_bound` when present so concatenated lists are never clamped to one
    /// operand's `maxItems` nor inflated by a sibling branch's size.
    fn index_elem_for_reachable(self, rt: ReachableType<'_>) -> Self {
        let mut out = self.index_elem(rt.ty);
        if let Some(b) = rt.size_bound {
            out.size = b;
        } else if rt.opt_depth == 0 && matches!(rt.ty, CelType::List(_)) {
            if let Some(lm) = self.list_elem_max_size() {
                out.size = clamp_size_by_type(lm, rt.ty);
            }
        }
        out
    }

    /// Upper bound on any element or map key nested inside `self` when `self` is placed inside a
    /// parent container. Returns `None` when `self` has no tracked bounds (raw schema leaf).
    fn nested_bound(self, elem_ty: &CelType) -> Option<u64> {
        let vals = merge_opt_bound(
            self.elem_max_size(),
            || type_elem_worst_case_size(elem_ty),
            self.deep_elem_max_size(),
            || type_deep_elem_worst_case_size(elem_ty),
        );
        let with_keys = merge_opt_bound(
            vals,
            || type_any_descendant_worst_case_size(elem_ty),
            self.key_max_size(),
            || type_key_worst_case_size(elem_ty),
        );
        merge_opt_bound(
            with_keys,
            || type_any_descendant_worst_case_size(elem_ty),
            self.iter_max_size(),
            || type_iter_worst_case_size(elem_ty),
        )
    }

    /// Upper bound on any `List` nested inside `self` when `self` is placed inside a parent
    /// container. Returns `None` when `self` has no tracked list bounds (raw schema leaf).
    fn nested_list_bound(self, elem_ty: &CelType) -> Option<u64> {
        merge_opt_bound(
            self.list_elem_max_size(),
            || type_list_elem_worst_case_size(elem_ty),
            self.deep_list_elem_max_size(),
            || type_deep_list_elem_worst_case_size(elem_ty),
        )
    }
}

/// Unions [`NodeSize`] across either the statically reachable literal `keys` (when known) or
/// every declared property, implicit embedded-resource field, and `additionalProperties` of `obj`
/// for computed object indexing `obj[expr]`.
fn object_computed_index_size(obj: &ObjectSchema, keys: Option<&[&str]>) -> NodeSize {
    if let Some(keys) = keys {
        let mut acc: Option<(NodeSize, &CelType)> = None;
        for &key in keys {
            if let Some(ft) = object_cel_field_type(obj, key) {
                let ns = NodeSize::from_type_erased(ft);
                acc = Some(match acc {
                    None => (ns, ft),
                    Some((cur_ns, cur_ty)) => (cur_ns.union(cur_ty, ns, ft), cur_ty),
                });
            }
        }
        return acc.map_or_else(|| NodeSize::from_type(&CelType::Dyn), |(ns, _)| ns);
    }
    let mut acc: Option<(NodeSize, &CelType)> = None;
    let mut merge = |ft: &'static CelType| {
        let ns = NodeSize::from_type_erased(ft);
        acc = Some(match acc {
            None => (ns, ft),
            Some((cur_ns, cur_ty)) => (cur_ns.union(cur_ty, ns, ft), cur_ty),
        });
    };
    if obj.is_embedded_resource() {
        for k in ["apiVersion", "kind", "metadata"] {
            if obj.field(k).is_none() {
                if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                    merge(ft);
                }
            }
        }
    }
    let mut acc_size = acc.map(|(ns, _)| ns);
    let mut acc_ty: Option<&CelType> = acc.map(|(_, ty)| ty);
    for (_name, ft) in obj.fields() {
        let ns = NodeSize::from_type_erased(ft);
        match (acc_size, acc_ty) {
            (None, _) => {
                acc_size = Some(ns);
                acc_ty = Some(ft);
            }
            (Some(cur_ns), Some(cur_ty)) => {
                acc_size = Some(cur_ns.union(cur_ty, ns, ft));
            }
            _ => {}
        }
    }
    if let Some(ap) = obj.additional_properties() {
        let ns = NodeSize::from_type_erased(ap);
        match (acc_size, acc_ty) {
            (None, _) => {
                acc_size = Some(ns);
            }
            (Some(cur_ns), Some(cur_ty)) => {
                acc_size = Some(cur_ns.union(cur_ty, ns, ap));
            }
            _ => {}
        }
    }
    acc_size.unwrap_or_else(|| NodeSize::from_type(&CelType::Dyn))
}

#[derive(Copy, Clone, Debug)]
struct ScopeVar {
    name_idx: u32,
    size: NodeSize,
}

struct StaticCostEstimator<'a> {
    arena: &'a ExprArena,
    env: &'a CompileEnv,
    node_types: &'a [CelType],
    node_costs: Vec<Option<CostEstimate>>,
    node_sizes: Vec<Option<NodeSize>>,
    compiled_regexes: &'a [(ExprId, NfaRegex)],
    max_depth: usize,
    scopes: Vec<ScopeVar>,
    zero_pass_var: Option<u32>,
    used_input_byte_conservation: bool,
}

impl<'a> StaticCostEstimator<'a> {
    fn type_of(&self, id: ExprId) -> &'a CelType {
        self.node_types.get(id.as_usize()).unwrap_or(&CelType::Dyn)
    }

    fn cost_of(&self, id: ExprId) -> Option<CostEstimate> {
        self.node_costs.get(id.as_usize()).copied().flatten()
    }

    fn size_of(&self, id: ExprId) -> Option<NodeSize> {
        self.node_sizes.get(id.as_usize()).copied().flatten()
    }

    fn find_compiled_regex(&self, call_id: ExprId) -> Option<&'a NfaRegex> {
        for (cid, re) in self.compiled_regexes {
            if *cid == call_id {
                return Some(re);
            }
        }
        None
    }

    /// Upper bound on runtime cost charged by PikeVM capture search (`find`, `findAll`,
    /// `extract`, `extractAll`, `regex.replace`), accounting for entry charges, byte-chunk
    /// traversal, unanchored fresh-thread slot allocations, and per-step `Split` slot clones.
    fn regex_capture_cost(
        &self,
        call_id: ExprId,
        text_len: u64,
        multi_match: bool,
        max_matches_opt: Option<u64>,
    ) -> u64 {
        if max_matches_opt == Some(0) {
            return 1u64.saturating_add(string_traversal_cost(text_len));
        }
        let (states, splits, slots, anchored, matches_empty) =
            if let Some(re) = self.find_compiled_regex(call_id) {
                (
                    (re.state_count() as u64).max(1),
                    re.split_count() as u64,
                    (re.capture_slot_count() as u64).max(1),
                    re.is_anchored_start(),
                    re.matches_empty_unconditionally(),
                )
            } else {
                // Dynamic regex pattern: conservative upper bound up to `MAX_REGEX_STATES`
                // and `MAX_CAPTURE_GROUPS`.
                let max_states = MAX_REGEX_STATES as u64;
                (
                    max_states,
                    max_states,
                    u64::from(MAX_CAPTURE_GROUPS)
                        .saturating_add(1)
                        .saturating_mul(2),
                    false,
                    false,
                )
            };

        let entry_per_call = states.max(slots);
        if !multi_match || anchored {
            let entry_calls = if multi_match {
                // Anchored `findAll`/`extractAll`/`regex.replace` may perform an offset-0 match
                // plus an offset-1 entry rejection check before returning `None`.
                max_matches_opt.map_or(2, |m| m.saturating_add(1).min(2))
            } else {
                1
            };
            let byte_cost = (text_len.saturating_mul(4) / 10).saturating_mul(states);
            let split_cost = text_len
                .saturating_add(1)
                .saturating_mul(splits)
                .saturating_mul(slots);
            let unanchored_starts = if anchored || matches_empty {
                0
            } else {
                text_len.saturating_mul(slots)
            };
            return 1u64
                .saturating_add(entry_calls.saturating_mul(entry_per_call))
                .saturating_add(byte_cost)
                .saturating_add(split_cost)
                .saturating_add(unanchored_starts);
        }

        let max_calls = text_len
            .saturating_add(1)
            .min(max_matches_opt.map_or(u64::MAX, |m| m.saturating_add(1)));
        let entry_cost = max_calls.saturating_mul(entry_per_call);
        let init_splits = max_calls.saturating_mul(splits).saturating_mul(slots);
        if matches_empty {
            return 1u64.saturating_add(entry_cost).saturating_add(init_splits);
        }
        let step_budget = text_len.saturating_mul(3);
        let step_splits = step_budget.saturating_mul(splits).saturating_mul(slots);
        let unanchored_starts = text_len.saturating_mul(slots);
        let byte_cost = (step_budget.saturating_mul(4) / 10)
            .saturating_add(1)
            .saturating_mul(states);
        1u64.saturating_add(entry_cost)
            .saturating_add(init_splits)
            .saturating_add(step_splits)
            .saturating_add(unanchored_starts)
            .saturating_add(byte_cost)
    }

    /// Upper bound on materialized `CelValue::Map` entry count for a single element expression.
    fn elem_map_entries_bound(&self, elem_id: ExprId, depth: usize) -> u64 {
        if depth > self.max_depth {
            return u64::MAX;
        }
        match self.arena.node(elem_id) {
            Some(Expr::Map { len, .. }) => u64::from(len),
            Some(Expr::Ternary {
                then_br, else_br, ..
            }) => self
                .elem_map_entries_bound(then_br, depth + 1)
                .max(self.elem_map_entries_bound(else_br, depth + 1)),
            Some(Expr::Call {
                target,
                func,
                args_start,
                args_len,
            }) if target.is_present() => {
                let func_name = self.arena.str_at(func);
                let arg_ids = self.arena.arg_slice(args_start, args_len);
                if self.is_optional_ns(target) {
                    if matches!(func_name, "of" | "ofNonZeroValue") {
                        if let Some(&arg0) = arg_ids.first() {
                            return self.elem_map_entries_bound(arg0, depth + 1);
                        }
                    } else if func_name == "none" {
                        return 0;
                    }
                } else {
                    match func_name {
                        "value" if arg_ids.is_empty() => {
                            return self.elem_map_entries_bound(target, depth + 1);
                        }
                        "or" | "orValue" if arg_ids.len() == 1 => {
                            let recv_ov = self.elem_map_entries_bound(target, depth + 1);
                            let fb_ov = arg_ids
                                .first()
                                .map_or(0, |&fb| self.elem_map_entries_bound(fb, depth + 1));
                            return recv_ov.max(fb_ov);
                        }
                        _ => {}
                    }
                }
                type_map_lookup_overhead(self.type_of(elem_id))
            }
            _ => type_map_lookup_overhead(self.type_of(elem_id)),
        }
    }

    /// Upper bound on per-key entry-scan charges in `extract_map_key_field` for elements of `list_id`.
    /// `DocRef(Object)` elements use direct field lookup (`0` extra scan charges), while materialized
    /// `CelValue::Map` elements (including `Dyn` operands that may select a map literal at runtime)
    /// scan up to their entry count per key lookup.
    fn map_key_lookup_overhead(&mut self, list_id: ExprId, list_ty: &CelType, depth: usize) -> u64 {
        if depth > self.max_depth {
            return u64::MAX;
        }
        match self.arena.node(list_id) {
            Some(Expr::List { start, len }) => {
                let mut max_entries = 0u64;
                for &elem_id in self.arena.arg_slice(start, len) {
                    let elem_entries = self.elem_map_entries_bound(elem_id, depth + 1);
                    if elem_entries > max_entries {
                        max_entries = elem_entries;
                    }
                }
                return max_entries;
            }
            Some(Expr::Ternary {
                then_br, else_br, ..
            }) => {
                return self
                    .map_key_lookup_overhead(then_br, self.type_of(then_br), depth + 1)
                    .max(self.map_key_lookup_overhead(else_br, self.type_of(else_br), depth + 1));
            }
            Some(Expr::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            }) => {
                return self
                    .map_key_lookup_overhead(lhs, self.type_of(lhs), depth + 1)
                    .max(self.map_key_lookup_overhead(rhs, self.type_of(rhs), depth + 1));
            }
            Some(Expr::Call {
                target,
                func,
                args_start,
                args_len,
            }) if target.is_present() => {
                let func_name = self.arena.str_at(func);
                let arg_ids = self.arena.arg_slice(args_start, args_len);
                if self.is_optional_ns(target) {
                    if matches!(func_name, "of" | "ofNonZeroValue") {
                        if let Some(&arg0) = arg_ids.first() {
                            return self.map_key_lookup_overhead(
                                arg0,
                                self.type_of(arg0),
                                depth + 1,
                            );
                        }
                    } else if func_name == "none" {
                        return 0;
                    }
                } else {
                    match func_name {
                        "value"
                        | "reverse"
                        | "slice"
                        | "distinct"
                        | "sort"
                        | "@sortByAssociatedKeys" => {
                            return self.map_key_lookup_overhead(
                                target,
                                self.type_of(target),
                                depth + 1,
                            );
                        }
                        "or" | "orValue" => {
                            let recv_ov = self.map_key_lookup_overhead(
                                target,
                                self.type_of(target),
                                depth + 1,
                            );
                            let fb_ov = arg_ids.first().map_or(0, |&fb| {
                                self.map_key_lookup_overhead(fb, self.type_of(fb), depth + 1)
                            });
                            return recv_ov.max(fb_ov);
                        }
                        _ => {}
                    }
                }
            }
            Some(Expr::Comprehension {
                kind: CompKind::Map | CompKind::MapFilter,
                iter_var,
                body,
                ..
            }) => {
                self.scopes.push(ScopeVar {
                    name_idx: iter_var,
                    size: NodeSize::leaf(1),
                });
                let ov = self.elem_map_entries_bound(body, depth + 1);
                self.scopes.pop();
                return ov;
            }
            Some(Expr::Comprehension {
                kind: CompKind::Filter,
                iter_range,
                ..
            }) => {
                return self.map_key_lookup_overhead(
                    iter_range,
                    self.type_of(iter_range),
                    depth + 1,
                );
            }
            _ => {}
        }
        match list_ty {
            CelType::List(ls) => type_map_lookup_overhead(&ls.elem),
            CelType::Optional(inner) => match inner.as_ref() {
                CelType::List(ls) => type_map_lookup_overhead(&ls.elem),
                CelType::Dyn => type_map_lookup_overhead(&CelType::Dyn),
                _ => 0,
            },
            CelType::Dyn => type_map_lookup_overhead(&CelType::Dyn),
            _ => 0,
        }
    }

    fn is_bound_var(&self, idx: u32, name: &str) -> bool {
        self.scopes.iter().any(|s| s.name_idx == idx) || self.env.vars.contains_key(name)
    }

    fn lookup_scope_size(&self, idx: u32) -> Option<NodeSize> {
        for s in self.scopes.iter().rev() {
            if s.name_idx == idx {
                return Some(s.size);
            }
        }
        None
    }

    fn namespace_of(&self, target: ExprId) -> Option<&'a str> {
        if !target.is_present() {
            return None;
        }
        if let Some(Expr::Ident(ns_idx)) = self.arena.node(target) {
            let ns = self.arena.str_at(ns_idx);
            if !self.is_bound_var(ns_idx, ns) {
                return Some(ns);
            }
        }
        None
    }

    fn is_optional_ns(&self, target: ExprId) -> bool {
        self.namespace_of(target) == Some("optional")
    }

    /// Collects every statically reachable runtime [`CelType`] (with its `optional` wrapper depth
    /// and isolated per-branch size bound) for `id`, recursing through ternaries, `+`,
    /// `optional.of`, `optional.ofNonZeroValue`, `optional.none`, `.value()`, `.or()`, and
    /// `.orValue()`.
    fn reachable_types(&self, id: ExprId) -> Vec<ReachableType<'a>> {
        let mut out = Vec::with_capacity(2);
        self.collect_reachable_types(id, 0, 0, 0, &mut out);
        out
    }

    fn collect_reachable_types(
        &self,
        id: ExprId,
        unwrap_opt: u8,
        wrap_opt: u8,
        depth: usize,
        out: &mut Vec<ReachableType<'a>>,
    ) {
        if depth > self.max_depth {
            push_reachable(out, wrap_opt, &CelType::Dyn, None);
            return;
        }
        match self.arena.node(id) {
            Some(Expr::Ternary {
                then_br, else_br, ..
            }) => {
                self.collect_reachable_types(then_br, unwrap_opt, wrap_opt, depth + 1, out);
                self.collect_reachable_types(else_br, unwrap_opt, wrap_opt, depth + 1, out);
                return;
            }
            Some(Expr::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            }) => {
                if unwrap_opt > 0 {
                    return;
                }
                let ty = self.type_of(id);
                match ty {
                    CelType::Dyn
                    | CelType::List(_)
                    | CelType::String { .. }
                    | CelType::Bytes { .. }
                    | CelType::IntOrString => {
                        self.collect_add_reachable_types(ty, lhs, rhs, wrap_opt, depth, out);
                    }
                    _ => {
                        push_reachable(out, wrap_opt, ty, self.size_of(id).map(|ns| ns.size));
                    }
                }
                return;
            }
            Some(Expr::Index {
                operand,
                index,
                optional,
            }) if !matches!(self.arena.node(index), Some(Expr::StringLit(_)))
                && self.collect_object_index_reachable_types(
                    operand, index, optional, unwrap_opt, wrap_opt, out,
                ) =>
            {
                return;
            }
            Some(Expr::Call {
                target,
                func,
                args_start,
                args_len,
            }) if target.is_present()
                && self.collect_call_reachable_types(
                    id, target, func, args_start, args_len, unwrap_opt, wrap_opt, depth, out,
                ) =>
            {
                return;
            }
            _ => {}
        }

        let node_bound = self.size_of(id).map(|ns| ns.size);
        let mut ty_opt = 0u8;
        let mut cur = self.type_of(id);
        while let CelType::Optional(inner) = cur {
            ty_opt = ty_opt.saturating_add(1);
            cur = inner.as_ref();
        }
        if ty_opt >= unwrap_opt {
            push_reachable(
                out,
                wrap_opt.saturating_add(ty_opt - unwrap_opt),
                cur,
                node_bound,
            );
        } else if matches!(cur, CelType::Dyn) {
            push_reachable(out, wrap_opt, &CelType::Dyn, node_bound);
        }
    }

    fn collect_add_reachable_types(
        &self,
        ty: &'a CelType,
        lhs: ExprId,
        rhs: ExprId,
        wrap_opt: u8,
        depth: usize,
        out: &mut Vec<ReachableType<'a>>,
    ) {
        let mut lhs_rts = Vec::with_capacity(2);
        let mut rhs_rts = Vec::with_capacity(2);
        self.collect_reachable_types(lhs, 0, 0, depth + 1, &mut lhs_rts);
        self.collect_reachable_types(rhs, 0, 0, depth + 1, &mut rhs_rts);

        let lhs_fb = self.size_of(lhs).map(|ns| ns.size);
        let rhs_fb = self.size_of(rhs).map(|ns| ns.size);
        let both_have_dyn = has_unwrapped_dyn(&lhs_rts) && has_unwrapped_dyn(&rhs_rts);

        push_add_category(
            ty,
            &lhs_rts,
            lhs_fb,
            &rhs_rts,
            rhs_fb,
            wrap_opt,
            true,
            |t| matches!(t, CelType::List(_)),
            out,
        );
        push_add_category(
            ty,
            &lhs_rts,
            lhs_fb,
            &rhs_rts,
            rhs_fb,
            wrap_opt,
            both_have_dyn,
            |t| matches!(t, CelType::String { .. } | CelType::IntOrString),
            out,
        );
        push_add_category(
            ty,
            &lhs_rts,
            lhs_fb,
            &rhs_rts,
            rhs_fb,
            wrap_opt,
            both_have_dyn,
            |t| matches!(t, CelType::Bytes { .. }),
            out,
        );

        if matches!(ty, CelType::Dyn) {
            for rt in lhs_rts.iter().chain(&rhs_rts) {
                if rt.opt_depth == 0
                    && matches!(
                        rt.ty,
                        CelType::Int
                            | CelType::Uint
                            | CelType::Double
                            | CelType::Duration
                            | CelType::Timestamp
                    )
                {
                    push_reachable(out, wrap_opt, rt.ty, Some(1));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_object_index_reachable_types(
        &self,
        operand: ExprId,
        index: ExprId,
        optional: bool,
        unwrap_opt: u8,
        wrap_opt: u8,
        out: &mut Vec<ReachableType<'a>>,
    ) -> bool {
        let operand_ty = self.type_of(operand);
        let CelType::Object(obj) = unwrap_optional_type(operand_ty) else {
            return false;
        };
        let extra_opt = u8::from(optional || matches!(operand_ty, CelType::Optional(_)));
        let push_field = |ft: &'a CelType, out: &mut Vec<ReachableType<'a>>| {
            let mut ty_opt = extra_opt;
            let mut cur = ft;
            while let CelType::Optional(inner) = cur {
                ty_opt = ty_opt.saturating_add(1);
                cur = inner.as_ref();
            }
            if ty_opt >= unwrap_opt {
                push_reachable(
                    out,
                    wrap_opt.saturating_add(ty_opt - unwrap_opt),
                    cur,
                    Some(worst_case_size(cur)),
                );
            } else if matches!(cur, CelType::Dyn) {
                push_reachable(out, wrap_opt, &CelType::Dyn, Some(MAX_K8S_OBJECT_BYTES));
            }
        };
        if let Some(keys) = self
            .arena
            .collect_reachable_string_literals(index, self.max_depth)
        {
            for key in keys {
                if let Some(ft) = object_cel_field_type(obj, key) {
                    push_field(ft, out);
                }
            }
        } else {
            for (_name, ft) in obj.fields() {
                push_field(ft, out);
            }
            if obj.is_embedded_resource() {
                for k in ["apiVersion", "kind", "metadata"] {
                    if obj.field(k).is_none() {
                        if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                            push_field(ft, out);
                        }
                    }
                }
            }
            if let Some(ap) = obj.additional_properties() {
                push_field(ap, out);
            }
        }
        true
    }

    /// Collects every statically reachable element [`CelType`] (with its `optional` wrapper depth)
    /// produced when `id` evaluates to a `List` (e.g. receiver of `indexOf`, `lastIndexOf`, or
    /// `distinct`), looking directly into list literals, ternaries, `+`, `optional` combinators,
    /// `reverse`/`slice`/`distinct`, and `filter`/`map` comprehensions so heterogeneous list
    /// elements like `[(true ? optional.of([1]) : 0).orValue([1])]` retain concrete element types.
    fn reachable_list_elem_types(&self, id: ExprId) -> Vec<ReachableType<'a>> {
        let mut out = Vec::with_capacity(2);
        self.collect_list_elem_reachable_types(id, 0, 0, &mut out);
        out
    }

    fn collect_list_elem_reachable_types(
        &self,
        id: ExprId,
        unwrap_opt: u8,
        depth: usize,
        out: &mut Vec<ReachableType<'a>>,
    ) {
        if depth > self.max_depth {
            push_reachable(out, 0, &CelType::Dyn, None);
            return;
        }
        match self.arena.node(id) {
            Some(Expr::Ternary {
                then_br, else_br, ..
            }) => {
                self.collect_list_elem_reachable_types(then_br, unwrap_opt, depth + 1, out);
                self.collect_list_elem_reachable_types(else_br, unwrap_opt, depth + 1, out);
                return;
            }
            Some(Expr::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            }) => {
                if unwrap_opt == 0 {
                    self.collect_list_elem_reachable_types(lhs, 0, depth + 1, out);
                    self.collect_list_elem_reachable_types(rhs, 0, depth + 1, out);
                }
                return;
            }
            Some(Expr::List { start, len }) => {
                if unwrap_opt == 0 {
                    for &elem_id in self.arena.arg_slice(start, len) {
                        self.collect_reachable_types(elem_id, 0, 0, depth + 1, out);
                    }
                }
                return;
            }
            Some(Expr::Comprehension {
                kind: CompKind::Filter,
                iter_range,
                ..
            }) => {
                if unwrap_opt == 0 {
                    self.collect_list_elem_reachable_types(iter_range, 0, depth + 1, out);
                }
                return;
            }
            Some(Expr::Comprehension {
                kind: CompKind::Map | CompKind::MapFilter,
                body,
                ..
            }) => {
                if unwrap_opt == 0 {
                    self.collect_reachable_types(body, 0, 0, depth + 1, out);
                }
                return;
            }
            Some(Expr::Call {
                target,
                func,
                args_start,
                args_len,
            }) if target.is_present()
                && self.collect_call_list_elem_reachable_types(
                    target, func, args_start, args_len, unwrap_opt, depth, out,
                ) =>
            {
                return;
            }
            _ => {}
        }

        let mut list_rts = Vec::with_capacity(2);
        self.collect_reachable_types(id, unwrap_opt, 0, depth + 1, &mut list_rts);
        for rt in list_rts {
            if rt.opt_depth > 0 {
                continue;
            }
            match rt.ty {
                CelType::List(ls) => {
                    let mut elem_opt = 0u8;
                    let mut cur = &ls.elem;
                    while let CelType::Optional(inner) = cur {
                        elem_opt = elem_opt.saturating_add(1);
                        cur = inner.as_ref();
                    }
                    push_reachable(out, elem_opt, cur, None);
                }
                CelType::Dyn => push_reachable(out, 0, &CelType::Dyn, None),
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_call_list_elem_reachable_types(
        &self,
        target: ExprId,
        func: u32,
        args_start: u32,
        args_len: u32,
        unwrap_opt: u8,
        depth: usize,
        out: &mut Vec<ReachableType<'a>>,
    ) -> bool {
        let func_name = self.arena.str_at(func);
        let arg_ids = self.arena.arg_slice(args_start, args_len);
        if self.is_optional_ns(target) {
            match func_name {
                "of" | "ofNonZeroValue" => {
                    if unwrap_opt > 0 {
                        if let Some(&arg0) = arg_ids.first() {
                            self.collect_list_elem_reachable_types(
                                arg0,
                                unwrap_opt - 1,
                                depth + 1,
                                out,
                            );
                        }
                    }
                    return true;
                }
                "none" => return true,
                _ => return false,
            }
        }
        match func_name {
            "value" if arg_ids.is_empty() => {
                self.collect_list_elem_reachable_types(
                    target,
                    unwrap_opt.saturating_add(1),
                    depth + 1,
                    out,
                );
                true
            }
            "or" if arg_ids.len() == 1 => {
                self.collect_list_elem_reachable_types(target, unwrap_opt, depth + 1, out);
                if let Some(&other) = arg_ids.first() {
                    self.collect_list_elem_reachable_types(other, unwrap_opt, depth + 1, out);
                }
                true
            }
            "orValue" if arg_ids.len() == 1 => {
                self.collect_list_elem_reachable_types(
                    target,
                    unwrap_opt.saturating_add(1),
                    depth + 1,
                    out,
                );
                if let Some(&fallback) = arg_ids.first() {
                    self.collect_list_elem_reachable_types(fallback, unwrap_opt, depth + 1, out);
                }
                true
            }
            "reverse" | "slice" | "distinct" | "sort" | "@sortByAssociatedKeys"
                if unwrap_opt == 0 =>
            {
                self.collect_list_elem_reachable_types(target, 0, depth + 1, out);
                true
            }
            _ => false,
        }
    }

    fn reachable_pair_elem_eq_cost(
        a: ReachableType<'a>,
        a_ns: Option<NodeSize>,
        b: ReachableType<'a>,
        b_ns: Option<NodeSize>,
    ) -> u64 {
        if (a.opt_depth != b.opt_depth)
            && !matches!(a.ty, CelType::Dyn)
            && !matches!(b.ty, CelType::Dyn)
        {
            return 0;
        }
        eq_cost_pair_ext(a.ty, a_ns, a.size_bound, b.ty, b_ns, b.size_bound, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_call_reachable_types(
        &self,
        id: ExprId,
        target: ExprId,
        func: u32,
        args_start: u32,
        args_len: u32,
        unwrap_opt: u8,
        wrap_opt: u8,
        depth: usize,
        out: &mut Vec<ReachableType<'a>>,
    ) -> bool {
        let func_name = self.arena.str_at(func);
        let arg_ids = self.arena.arg_slice(args_start, args_len);
        if self.is_optional_ns(target) {
            match func_name {
                "of" | "ofNonZeroValue" => {
                    if let Some(&arg0) = arg_ids.first() {
                        if unwrap_opt > 0 {
                            self.collect_reachable_types(
                                arg0,
                                unwrap_opt - 1,
                                wrap_opt,
                                depth + 1,
                                out,
                            );
                        } else {
                            self.collect_reachable_types(
                                arg0,
                                0,
                                wrap_opt.saturating_add(1),
                                depth + 1,
                                out,
                            );
                        }
                    }
                    return true;
                }
                "none" => {
                    if unwrap_opt == 0 {
                        push_reachable(out, wrap_opt.saturating_add(1), &CelType::Null, Some(0));
                    }
                    return true;
                }
                _ => return false,
            }
        }
        match func_name {
            "value" if arg_ids.is_empty() => {
                self.collect_reachable_types(
                    target,
                    unwrap_opt.saturating_add(1),
                    wrap_opt,
                    depth + 1,
                    out,
                );
                true
            }
            "or" if arg_ids.len() == 1 => {
                self.collect_reachable_types(target, unwrap_opt, wrap_opt, depth + 1, out);
                if let Some(&other) = arg_ids.first() {
                    self.collect_reachable_types(other, unwrap_opt, wrap_opt, depth + 1, out);
                }
                true
            }
            "orValue" if arg_ids.len() == 1 => {
                self.collect_reachable_types(
                    target,
                    unwrap_opt.saturating_add(1),
                    wrap_opt,
                    depth + 1,
                    out,
                );
                if let Some(&fallback) = arg_ids.first() {
                    self.collect_reachable_types(fallback, unwrap_opt, wrap_opt, depth + 1, out);
                }
                true
            }
            "reverse" | "slice" | "distinct" | "sort" | "@sortByAssociatedKeys"
                if unwrap_opt == 0 && matches!(self.type_of(id), CelType::Dyn) =>
            {
                self.collect_reachable_types(target, 0, wrap_opt, depth + 1, out);
                true
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn list_pair_eq_cost(
        &mut self,
        la: &ListSchema,
        lhs_bound: Option<u64>,
        lb: &ListSchema,
        rhs_bound: Option<u64>,
        lhs: ExprId,
        rhs: ExprId,
        ls: NodeSize,
        rs: NodeSize,
        lhs_ty: &CelType,
        rhs_ty: &CelType,
    ) -> u64 {
        let lhs_n = match lhs_bound {
            Some(b) => b,
            None if la.max_items != UNBOUNDED => ls.size.min(la.max_items),
            None => ls.size,
        };
        let rhs_n = match rhs_bound {
            Some(b) => b,
            None if lb.max_items != UNBOUNDED => rs.size.min(lb.max_items),
            None => rs.size,
        };
        let elem_eq = if lhs_n == 0 || rhs_n == 0 {
            0
        } else {
            eq_cost_pair(
                &la.elem,
                Some(ls.index_elem_for_eq(&la.elem)),
                &lb.elem,
                Some(rs.index_elem_for_eq(&lb.elem)),
                0,
            )
        };
        let n = lhs_n.min(rhs_n);
        let has_special =
            la.list_type != CelListType::Atomic || lb.list_type != CelListType::Atomic;
        let materialize = if has_special {
            lhs_n.saturating_add(rhs_n)
        } else {
            n.saturating_mul(2)
        };
        let mut max_scan = 0u64;
        for lschema in [la, lb] {
            let scan_cost = match lschema.list_type {
                CelListType::Atomic => n.saturating_mul(1u64.saturating_add(elem_eq)),
                CelListType::Set => n
                    .saturating_mul(n)
                    .saturating_mul(2)
                    .saturating_mul(1u64.saturating_add(elem_eq)),
                CelListType::Map => {
                    let keys = (lschema.map_keys().len() as u64).max(1);
                    let lhs_lookup = self.map_key_lookup_overhead(lhs, lhs_ty, 0);
                    let rhs_lookup = self.map_key_lookup_overhead(rhs, rhs_ty, 0);
                    let per_key = 1u64.saturating_add(lhs_lookup).saturating_add(rhs_lookup);
                    let per_pair = 1u64.saturating_add(keys.saturating_mul(per_key));
                    let key_scans = n
                        .saturating_mul(n)
                        .saturating_mul(2)
                        .saturating_mul(per_pair);
                    let matched_eq = n.saturating_mul(2).saturating_mul(elem_eq);
                    key_scans.saturating_add(matched_eq)
                }
            };
            max_scan = max_scan.max(scan_cost);
        }
        1u64.saturating_add(materialize).saturating_add(max_scan)
    }

    #[allow(clippy::too_many_arguments)]
    fn pair_eq_cost(
        &mut self,
        a: ReachableType<'a>,
        b: ReachableType<'a>,
        lhs: ExprId,
        rhs: ExprId,
        ls: NodeSize,
        rs: NodeSize,
    ) -> u64 {
        if (a.opt_depth > b.opt_depth && !matches!(b.ty, CelType::Dyn))
            || (b.opt_depth > a.opt_depth && !matches!(a.ty, CelType::Dyn))
        {
            let mat_a = materialize_list_bound(a, ls.size);
            let mat_b = materialize_list_bound(b, rs.size);
            return 1u64.saturating_add(mat_a).saturating_add(mat_b);
        }
        match (a.ty, b.ty) {
            (CelType::List(la), CelType::List(lb)) => self.list_pair_eq_cost(
                la,
                a.size_bound,
                lb,
                b.size_bound,
                lhs,
                rhs,
                ls,
                rs,
                a.ty,
                b.ty,
            ),
            (CelType::Object(_) | CelType::Map(_), CelType::Object(_) | CelType::Map(_)) => {
                let obj_eq = eq_cost_pair_ext(
                    a.ty,
                    Some(ls),
                    a.size_bound,
                    b.ty,
                    Some(rs),
                    b.size_bound,
                    0,
                );
                1u64.saturating_add(obj_eq)
            }
            (
                CelType::List(_) | CelType::Object(_) | CelType::Map(_) | CelType::Dyn,
                CelType::Dyn,
            )
            | (CelType::Dyn, CelType::List(_) | CelType::Object(_) | CelType::Map(_)) => u64::MAX,
            (
                CelType::String { .. } | CelType::Bytes { .. } | CelType::IntOrString,
                CelType::String { .. }
                | CelType::Bytes { .. }
                | CelType::IntOrString
                | CelType::Dyn,
            )
            | (
                CelType::Dyn,
                CelType::String { .. } | CelType::Bytes { .. } | CelType::IntOrString,
            ) => {
                let l_sz = a
                    .size_bound
                    .unwrap_or_else(|| clamp_size_by_type(ls.size, a.ty));
                let r_sz = b
                    .size_bound
                    .unwrap_or_else(|| clamp_size_by_type(rs.size, b.ty));
                string_traversal_cost(l_sz.min(r_sz))
            }
            (CelType::List(lschema), _) if lschema.list_type != CelListType::Atomic => {
                let n = a
                    .size_bound
                    .unwrap_or_else(|| clamp_size_by_type(ls.size, a.ty));
                1u64.saturating_add(n)
            }
            (_, CelType::List(lschema)) if lschema.list_type != CelListType::Atomic => {
                let n = b
                    .size_bound
                    .unwrap_or_else(|| clamp_size_by_type(rs.size, b.ty));
                1u64.saturating_add(n)
            }
            _ => 1,
        }
    }

    /// Returns `(cost_estimate, worst_case_result_size_metadata)`.
    fn eval_node(
        &mut self,
        id: ExprId,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let next_depth = depth.saturating_add(1);
        if next_depth > self.max_depth {
            return Err(err_depth_limit(self.max_depth));
        }
        // During an input-byte-conservation zero-size pass for `var_idx`, any subexpression
        // that does not reference `var_idx` (including nested/shadowed comprehensions) has
        // the exact same cost and size already computed in the full-size pass — reuse in O(1)
        // so nested comprehensions never trigger O(2^d) re-traversals.
        if let Some(var_idx) = self.zero_pass_var {
            if !self.expr_uses_var(id, var_idx, 0) {
                if let (Some(c), Some(s)) = (self.cost_of(id), self.size_of(id)) {
                    return Ok((c, s));
                }
            }
        }
        let Some(expr) = self.arena.node(id) else {
            return Ok((CostEstimate::constant(1), NodeSize::leaf(1)));
        };
        let ty = self.type_of(id);
        let res = match expr {
            Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Uint(_) | Expr::Double(_) => {
                Ok((CostEstimate::constant(0), NodeSize::leaf(1)))
            }
            Expr::StringLit(idx) => {
                let len = self.arena.str_at(idx).len() as u64;
                Ok((CostEstimate::constant(0), NodeSize::leaf(len)))
            }
            Expr::BytesLit(idx) => {
                let len = self.arena.bytes_at(idx).len() as u64;
                Ok((CostEstimate::constant(0), NodeSize::leaf(len)))
            }
            Expr::Ident(idx) => {
                let sz = if let Some(scoped) = self.lookup_scope_size(idx) {
                    scoped
                } else {
                    if type_relies_on_object_size_cap(ty, 0) {
                        self.used_input_byte_conservation = true;
                    }
                    NodeSize::from_type(ty)
                };
                Ok((CostEstimate::constant(1), sz))
            }
            Expr::List { start, len } => self.eval_list_lit(start, len, next_depth),
            Expr::Map { start, len } => self.eval_map_lit(start, len, ty, next_depth),
            Expr::Unary { operand, .. } => {
                let (c, _) = self.eval_node(operand, next_depth)?;
                Ok((c.add(CostEstimate::constant(1)), NodeSize::leaf(1)))
            }
            Expr::Binary { op, lhs, rhs } => self.eval_binary(op, lhs, rhs, ty, next_depth),
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => {
                let (cc, _) = self.eval_node(cond, next_depth)?;
                let (tc, ts) = self.eval_node(then_br, next_depth)?;
                let (ec, es) = self.eval_node(else_br, next_depth)?;
                Ok((
                    cc.add(tc.union(ec)).add(CostEstimate::constant(1)),
                    ts.union_for_type(self.type_of(then_br), es, self.type_of(else_br), ty),
                ))
            }
            Expr::Select {
                operand,
                field,
                flags,
            } => self.eval_select(operand, field, flags, ty, next_depth),
            Expr::Index {
                operand,
                index,
                optional,
            } => self.eval_index(operand, index, optional, ty, next_depth),
            Expr::Call {
                target,
                func,
                args_start,
                args_len,
            } => self.eval_call(id, target, func, args_start, args_len, ty, next_depth),
            Expr::Comprehension {
                iter_range,
                iter_var,
                kind,
                filter,
                body,
            } => self.eval_comprehension(iter_range, iter_var, kind, filter, body, next_depth),
            Expr::Comprehension2(idx) => {
                let Some(comp) = self.arena.two_var_comp(idx) else {
                    return Ok((CostEstimate::constant(1), NodeSize::leaf(1)));
                };
                self.eval_comprehension2(comp, next_depth)
            }
            Expr::Bind { var, init, body } => self.eval_bind(var, init, body, next_depth),
        }?;
        if self.zero_pass_var.is_none() {
            if let Some(slot) = self.node_costs.get_mut(id.as_usize()) {
                *slot = Some(res.0);
            }
            if let Some(slot) = self.node_sizes.get_mut(id.as_usize()) {
                *slot = Some(res.1);
            }
        }
        Ok(res)
    }

    fn eval_select(
        &mut self,
        operand: ExprId,
        field: u32,
        flags: u8,
        ty: &CelType,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let (oc, os) = self.eval_node(operand, depth)?;
        let out = if (flags & SELECT_TEST_ONLY) != 0 {
            NodeSize::leaf(1)
        } else {
            let operand_ty = self.type_of(operand);
            let is_opt_result =
                (flags & SELECT_OPTIONAL) != 0 || matches!(operand_ty, CelType::Optional(_));
            let base_res_ty = if is_opt_result {
                unwrap_one_optional(ty)
            } else {
                ty
            };
            let mut elem = if let CelType::Object(obj) = unwrap_one_optional(operand_ty) {
                let field_name = self.arena.str_at(field);
                if let Some(declared_ty) = object_cel_field_type(obj, field_name) {
                    if type_relies_on_object_size_cap(declared_ty, 0) {
                        self.used_input_byte_conservation = true;
                    }
                    NodeSize::from_type(declared_ty)
                } else {
                    if type_relies_on_object_size_cap(base_res_ty, 0) {
                        self.used_input_byte_conservation = true;
                    }
                    os.index_elem(base_res_ty)
                }
            } else {
                if type_relies_on_object_size_cap(base_res_ty, 0) {
                    self.used_input_byte_conservation = true;
                }
                os.index_elem(base_res_ty)
            };
            if is_opt_result {
                elem = elem.wrap_optional();
            }
            elem
        };
        Ok((oc.add(CostEstimate::constant(1)), out))
    }

    fn eval_index(
        &mut self,
        operand: ExprId,
        index: ExprId,
        optional: bool,
        ty: &CelType,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let (oc, os) = self.eval_node(operand, depth)?;
        let (ic, _) = self.eval_node(index, depth)?;
        let operand_ty = self.type_of(operand);
        let is_opt_result = optional || matches!(operand_ty, CelType::Optional(_));
        let base_res_ty = if is_opt_result {
            unwrap_one_optional(ty)
        } else {
            ty
        };
        let mut out = if let CelType::Object(obj) = unwrap_one_optional(operand_ty) {
            if let Some(Expr::StringLit(s_idx)) = self.arena.node(index) {
                let key = self.arena.str_at(s_idx);
                if let Some(declared_ty) = object_cel_field_type(obj, key) {
                    if type_relies_on_object_size_cap(declared_ty, 0) {
                        self.used_input_byte_conservation = true;
                    }
                    NodeSize::from_type(declared_ty)
                } else {
                    if type_relies_on_object_size_cap(base_res_ty, 0) {
                        self.used_input_byte_conservation = true;
                    }
                    os.index_elem(base_res_ty)
                }
            } else {
                if type_relies_on_object_size_cap(operand_ty, 0) {
                    self.used_input_byte_conservation = true;
                }
                let keys = self
                    .arena
                    .collect_reachable_string_literals(index, self.max_depth);
                object_computed_index_size(obj, keys.as_deref())
            }
        } else {
            if type_relies_on_object_size_cap(base_res_ty, 0) {
                self.used_input_byte_conservation = true;
            }
            os.index_elem(base_res_ty)
        };
        if is_opt_result {
            out = out.wrap_optional();
        }
        Ok((oc.add(ic).add(CostEstimate::constant(1)), out))
    }

    fn eval_list_lit(
        &mut self,
        start: u32,
        len: u32,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let mut cost = CostEstimate::constant(10);
        if len == 0 {
            return Ok((cost, NodeSize::empty_list()));
        }
        let mut max_elem = 0u64;
        let mut max_list_elem = 0u64;
        let mut deep_bound: Option<u64> = None;
        let mut has_untracked_deep = false;
        let mut untracked_deep_max = 0u64;
        let mut deep_list_bound: Option<u64> = None;
        let mut has_untracked_deep_list = false;
        let mut untracked_deep_list_max = 0u64;
        let mut max_elem_ld = 0u8;
        let mut max_deep_ld = 0u8;
        let mut max_nested_opt_ld = 0u8;
        let mut hidden_flags = 0u16;
        for &elem in self.arena.arg_slice(start, len) {
            let (ec, es) = self.eval_node(elem, depth)?;
            cost = cost.add(ec);
            max_elem = max_elem.max(es.size);
            if es.list_depth > 0 {
                max_list_elem = max_list_elem.max(es.size);
            }
            max_elem_ld = max_elem_ld.max(es.list_depth);
            max_deep_ld = max_deep_ld.max(es.elem_list_depth).max(es.deep_list_depth);
            max_nested_opt_ld = max_nested_opt_ld
                .max(es.opt_list_depth)
                .max(es.nested_opt_list_depth);
            hidden_flags |= promote_child_hidden_flags(es.hidden_obj_flags());
            if !es.is_empty() {
                let elem_ty = self.type_of(elem);
                if let Some(d) = es.nested_bound(elem_ty) {
                    deep_bound = Some(deep_bound.map_or(d, |cur| cur.max(d)));
                } else {
                    has_untracked_deep = true;
                    untracked_deep_max =
                        untracked_deep_max.max(type_any_descendant_worst_case_size(elem_ty));
                }
                if let Some(dl) = es.nested_list_bound(elem_ty) {
                    deep_list_bound = Some(deep_list_bound.map_or(dl, |cur| cur.max(dl)));
                } else {
                    has_untracked_deep_list = true;
                    untracked_deep_list_max =
                        untracked_deep_list_max.max(type_any_descendant_list_size(elem_ty));
                }
            }
        }
        let deep_elem_max_size = match (deep_bound, has_untracked_deep) {
            (Some(d), true) => Some(d.max(untracked_deep_max)),
            (Some(d), false) => Some(d),
            (None, true) => Some(untracked_deep_max),
            (None, false) => None,
        };
        let deep_list_elem_max_size = match (deep_list_bound, has_untracked_deep_list) {
            (Some(d), true) => Some(d.max(untracked_deep_list_max)),
            (Some(d), false) => Some(d),
            (None, true) => Some(untracked_deep_list_max),
            (None, false) => None,
        };
        Ok((
            cost,
            NodeSize::list(u64::from(len), Some(max_elem), deep_elem_max_size)
                .with_meta(
                    hidden_flags,
                    inc_list_depth(max_elem_ld),
                    max_elem_ld,
                    max_deep_ld,
                )
                .with_opt_depths(0, max_nested_opt_ld)
                .with_list_bounds(Some(max_list_elem), deep_list_elem_max_size),
        ))
    }

    fn eval_map_lit(
        &mut self,
        start: u32,
        len: u32,
        ty: &CelType,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        if len == 0 {
            return Ok((CostEstimate::constant(30), NodeSize::empty()));
        }
        let mut child_cost = CostEstimate::constant(0);
        let mut max_key = 0u64;
        let mut max_val = 0u64;
        let mut max_list_val = 0u64;
        let mut deep_bound: Option<u64> = None;
        let mut has_untracked_deep = false;
        let mut untracked_deep_max = 0u64;
        let mut deep_list_bound: Option<u64> = None;
        let mut has_untracked_deep_list = false;
        let mut untracked_deep_list_max = 0u64;
        let mut max_val_ld = 0u8;
        let mut max_deep_ld = 0u8;
        let mut max_nested_opt_ld = 0u8;
        let mut hidden_flags = 0u16;
        for entry in self.arena.map_slice(start, len) {
            let (kc, ks) = self.eval_node(entry.key, depth)?;
            let (vc, vs) = self.eval_node(entry.value, depth)?;
            child_cost = child_cost.add(kc).add(vc);
            max_key = max_key.max(ks.size);
            max_val = max_val.max(vs.size);
            if vs.list_depth > 0 {
                max_list_val = max_list_val.max(vs.size);
            }
            max_val_ld = max_val_ld.max(vs.list_depth);
            max_deep_ld = max_deep_ld.max(vs.elem_list_depth).max(vs.deep_list_depth);
            max_nested_opt_ld = max_nested_opt_ld
                .max(vs.opt_list_depth)
                .max(vs.nested_opt_list_depth);
            hidden_flags |= promote_child_hidden_flags(vs.hidden_obj_flags());
            if !vs.is_empty() {
                let val_ty = self.type_of(entry.value);
                if let Some(d) = vs.nested_bound(val_ty) {
                    deep_bound = Some(deep_bound.map_or(d, |cur| cur.max(d)));
                } else {
                    has_untracked_deep = true;
                    untracked_deep_max =
                        untracked_deep_max.max(type_any_descendant_worst_case_size(val_ty));
                }
                if let Some(dl) = vs.nested_list_bound(val_ty) {
                    deep_list_bound = Some(deep_list_bound.map_or(dl, |cur| cur.max(dl)));
                } else {
                    has_untracked_deep_list = true;
                    untracked_deep_list_max =
                        untracked_deep_list_max.max(type_any_descendant_list_size(val_ty));
                }
            }
        }
        let mut key_eq = 1u64;
        if let CelType::Map(ms) = ty {
            if len > 1 {
                key_eq = key_eq.max(map_key_eq_cost(&ms.key, MAX_K8S_OBJECT_BYTES.max(max_key)));
            }
        }
        let dup_checks = (u64::from(len).saturating_mul(u64::from(len).saturating_sub(1)) / 2)
            .saturating_mul(key_eq);
        let cost = CostEstimate::constant(30u64.saturating_add(dup_checks)).add(child_cost);
        let deep_elem_max_size = match (deep_bound, has_untracked_deep) {
            (Some(d), true) => Some(d.max(untracked_deep_max)),
            (Some(d), false) => Some(d),
            (None, true) => Some(untracked_deep_max),
            (None, false) => None,
        };
        let deep_list_elem_max_size = match (deep_list_bound, has_untracked_deep_list) {
            (Some(d), true) => Some(d.max(untracked_deep_list_max)),
            (Some(d), false) => Some(d),
            (None, true) => Some(untracked_deep_list_max),
            (None, false) => None,
        };
        Ok((
            cost,
            NodeSize::map(
                u64::from(len),
                Some(max_val),
                deep_elem_max_size,
                Some(max_key),
            )
            .with_meta(hidden_flags, 0, max_val_ld, max_deep_ld)
            .with_opt_depths(0, max_nested_opt_ld)
            .with_list_bounds(Some(max_list_val), deep_list_elem_max_size),
        ))
    }

    fn eval_binary(
        &mut self,
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
        res_ty: &CelType,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let (lc, ls) = self.eval_node(lhs, depth)?;
        let (rc, rs) = self.eval_node(rhs, depth)?;
        match op {
            BinaryOp::Or | BinaryOp::And => {
                // Short-circuit: min is lhs alone, max is lhs + rhs.
                let cost = CostEstimate {
                    min: lc.min.saturating_add(1),
                    max: lc.max.saturating_add(rc.max).saturating_add(1),
                };
                Ok((cost, NodeSize::leaf(1)))
            }
            BinaryOp::In => {
                let op_cost = CostEstimate {
                    min: 1,
                    max: self.estimate_in_op(lhs, rhs, ls, rs),
                };
                Ok((lc.add(rc).add(op_cost), NodeSize::leaf(1)))
            }
            BinaryOp::Eq | BinaryOp::Ne => {
                let lhs_types = self.reachable_types(lhs);
                let rhs_types = self.reachable_types(rhs);
                let mut cmp_max = 1u64;
                for &a in &lhs_types {
                    for &b in &rhs_types {
                        cmp_max = cmp_max.max(self.pair_eq_cost(a, b, lhs, rhs, ls, rs));
                    }
                }
                Ok((
                    lc.add(rc).add(CostEstimate {
                        min: 1,
                        max: cmp_max,
                    }),
                    NodeSize::leaf(1),
                ))
            }
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                let lhs_types = self.reachable_types(lhs);
                let rhs_types = self.reachable_types(rhs);
                let mut cmp_max = 1u64;
                for &a in &lhs_types {
                    for &b in &rhs_types {
                        let c = match (a.ty, b.ty) {
                            (
                                CelType::String { .. }
                                | CelType::Bytes { .. }
                                | CelType::IntOrString,
                                CelType::String { .. }
                                | CelType::Bytes { .. }
                                | CelType::IntOrString
                                | CelType::Dyn,
                            )
                            | (
                                CelType::Dyn,
                                CelType::String { .. }
                                | CelType::Bytes { .. }
                                | CelType::IntOrString
                                | CelType::Dyn,
                            ) => {
                                let l_sz = a.size_bound.unwrap_or(ls.size);
                                let r_sz = b.size_bound.unwrap_or(rs.size);
                                string_traversal_cost(l_sz.min(r_sz))
                            }
                            _ => 1,
                        };
                        cmp_max = cmp_max.max(c);
                    }
                }
                Ok((
                    lc.add(rc).add(CostEstimate {
                        min: 1,
                        max: cmp_max,
                    }),
                    NodeSize::leaf(1),
                ))
            }
            BinaryOp::Add => {
                let combined_size = ls.size.saturating_add(rs.size);
                let op_cost = self.estimate_add_cost(lhs, rhs, ls, rs, res_ty);
                let mut out_size =
                    ls.union_for_type(self.type_of(lhs), rs, self.type_of(rhs), res_ty);
                out_size.size = combined_size;
                Ok((
                    lc.add(rc).add(CostEstimate {
                        min: 1,
                        max: op_cost,
                    }),
                    out_size,
                ))
            }
            BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => {
                Ok((lc.add(rc).add(CostEstimate::constant(1)), NodeSize::leaf(1)))
            }
        }
    }

    fn estimate_add_cost(
        &mut self,
        lhs: ExprId,
        rhs: ExprId,
        ls: NodeSize,
        rs: NodeSize,
        res_ty: &CelType,
    ) -> u64 {
        let combined_size = ls.size.saturating_add(rs.size);
        let lhs_types = self.reachable_types(lhs);
        let rhs_types = self.reachable_types(rhs);
        let res_list = match res_ty {
            CelType::List(ls_res) => Some(ls_res.as_ref()),
            _ => None,
        };
        let mut max_cost = match res_ty {
            CelType::String { .. } | CelType::Bytes { .. } => {
                1u64.saturating_add(string_traversal_cost(combined_size))
            }
            _ => 1,
        };
        for &a in &lhs_types {
            for &b in &rhs_types {
                if a.opt_depth > 0 || b.opt_depth > 0 {
                    continue;
                }
                let pair_cost = match (a.ty, b.ty) {
                    (CelType::List(la), CelType::List(lb)) => {
                        let lhs_n = a
                            .size_bound
                            .unwrap_or_else(|| clamp_size_by_type(ls.size, a.ty));
                        let rhs_n = b
                            .size_bound
                            .unwrap_or_else(|| clamp_size_by_type(rs.size, b.ty));
                        let list_combined = lhs_n.saturating_add(rhs_n);
                        // Runtime `eval_binary` (+1), `append_list_items` (<= M.max(1) + N.max(1)),
                        // and final output charge ((M+N).max(1)) are strictly bounded by `10 + 2*(M+N)`.
                        let base_cost = 10u64.saturating_add(list_combined.saturating_mul(2));
                        let la_elem_ns = Some(ls.index_elem_for_eq(&la.elem));
                        let lb_elem_ns = Some(rs.index_elem_for_eq(&lb.elem));
                        let mut elem_eq = 0u64;
                        if lhs_n > 0 {
                            elem_eq = elem_eq
                                .max(eq_cost_pair(&la.elem, la_elem_ns, &la.elem, la_elem_ns, 0));
                        }
                        if rhs_n > 0 {
                            elem_eq = elem_eq
                                .max(eq_cost_pair(&lb.elem, lb_elem_ns, &lb.elem, lb_elem_ns, 0));
                        }
                        if lhs_n > 0 && rhs_n > 0 {
                            elem_eq = elem_eq
                                .max(eq_cost_pair(&la.elem, la_elem_ns, &lb.elem, lb_elem_ns, 0));
                        }
                        let mut max_scan = 0u64;
                        for lschema in [Some(la.as_ref()), Some(lb.as_ref()), res_list]
                            .into_iter()
                            .flatten()
                        {
                            let scan_cost = match lschema.list_type {
                                CelListType::Set => list_combined
                                    .saturating_mul(list_combined)
                                    .saturating_mul(1u64.saturating_add(elem_eq)),
                                CelListType::Map => {
                                    let keys = (lschema.map_keys().len() as u64).max(1);
                                    let lhs_lookup = self.map_key_lookup_overhead(lhs, a.ty, 0);
                                    let rhs_lookup = self.map_key_lookup_overhead(rhs, b.ty, 0);
                                    let per_key = 1u64
                                        .saturating_add(lhs_lookup.max(rhs_lookup))
                                        .saturating_add(rhs_lookup);
                                    let per_pair =
                                        1u64.saturating_add(keys.saturating_mul(per_key));
                                    let pairs = lhs_n.saturating_mul(rhs_n).saturating_add(
                                        rhs_n.saturating_mul(rhs_n.saturating_sub(1)) / 2,
                                    );
                                    pairs.saturating_mul(per_pair)
                                }
                                CelListType::Atomic => 0,
                            };
                            max_scan = max_scan.max(scan_cost);
                        }
                        base_cost.saturating_add(max_scan)
                    }
                    (CelType::List(_) | CelType::Dyn, CelType::Dyn)
                    | (CelType::Dyn, CelType::List(_)) => u64::MAX,
                    (
                        CelType::String { .. } | CelType::Bytes { .. } | CelType::IntOrString,
                        CelType::String { .. }
                        | CelType::Bytes { .. }
                        | CelType::IntOrString
                        | CelType::Dyn,
                    )
                    | (
                        CelType::Dyn,
                        CelType::String { .. } | CelType::Bytes { .. } | CelType::IntOrString,
                    ) => {
                        let str_combined = a
                            .size_bound
                            .unwrap_or(ls.size)
                            .saturating_add(b.size_bound.unwrap_or(rs.size));
                        1u64.saturating_add(string_traversal_cost(str_combined))
                    }
                    _ => 1,
                };
                max_cost = max_cost.max(pair_cost);
            }
        }
        max_cost
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_call(
        &mut self,
        call_id: ExprId,
        target: ExprId,
        func_idx: u32,
        args_start: u32,
        args_len: u32,
        res_ty: &CelType,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let func = self.arena.str_at(func_idx);
        let target_ns = self.namespace_of(target);
        let (mut total, recv_size) = if target.is_present() {
            self.eval_node(target, depth)?
        } else {
            (CostEstimate::constant(0), NodeSize::leaf(0))
        };
        let arg_ids = self.arena.arg_slice(args_start, args_len);
        let mut arg0_size = NodeSize::leaf(0);
        let mut arg1_size = NodeSize::leaf(0);
        let mut arg2_size = NodeSize::leaf(0);
        for (i, &aid) in arg_ids.iter().enumerate() {
            let (ac, asize) = self.eval_node(aid, depth)?;
            total = total.add(ac);
            if i == 0 {
                arg0_size = asize;
            } else if i == 1 {
                arg1_size = asize;
            } else if i == 2 {
                arg2_size = asize;
            }
        }

        let (op_max, out_size) = self.estimate_call_op(
            call_id,
            target,
            target_ns,
            func,
            arg_ids,
            [recv_size, arg0_size, arg1_size, arg2_size],
            res_ty,
        );
        Ok((
            total.add(CostEstimate {
                min: 1,
                max: op_max,
            }),
            out_size,
        ))
    }

    fn const_nonneg_int_arg(&self, arg_ids: &[ExprId], idx: usize) -> Option<u64> {
        arg_ids.get(idx).and_then(|&id| match self.arena.node(id) {
            Some(Expr::Int(n)) if n >= 0 => u64::try_from(n).ok(),
            _ => None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn estimate_regex_or_replace(
        &self,
        call_id: ExprId,
        target: ExprId,
        target_ns: Option<&str>,
        func: &str,
        arg_ids: &[ExprId],
        sizes: [NodeSize; 4],
    ) -> (u64, NodeSize) {
        let [recv_ns, arg0_ns, arg1_ns, arg2_ns] = sizes;
        let text_len = if target.is_present() && target_ns != Some("regex") {
            recv_ns.size
        } else {
            arg0_ns.size
        };
        match func {
            "matches" => {
                let pat_arg_idx = if target.is_present() && target_ns != Some("regex") {
                    0
                } else {
                    1
                };
                let pat_id = arg_ids.get(pat_arg_idx).copied();
                let pat_ns = if pat_arg_idx == 0 { arg0_ns } else { arg1_ns };
                let pat_len = match pat_id.and_then(|id| self.arena.node(id)) {
                    Some(Expr::StringLit(idx)) => self.arena.str_at(idx).len() as u64,
                    _ => match pat_id.map(|id| self.type_of(id)) {
                        Some(CelType::String { max_length }) if *max_length != UNBOUNDED => {
                            string_byte_bound(*max_length, MAX_REGEX_BYTES as u64).max(pat_ns.size)
                        }
                        _ => MAX_REGEX_BYTES as u64,
                    },
                };
                let re_factor = regex_pattern_cost(pat_len);
                (
                    1u64.saturating_add(string_traversal_cost(text_len).saturating_mul(re_factor)),
                    NodeSize::leaf(1),
                )
            }
            "find" | "extract" => (
                self.regex_capture_cost(call_id, text_len, false, None),
                NodeSize::leaf(text_len),
            ),
            "findAll" | "extractAll" => {
                let limit_opt = if func == "findAll" {
                    self.const_nonneg_int_arg(arg_ids, 1)
                } else {
                    None
                };
                let max_items = text_len
                    .saturating_add(1)
                    .min(limit_opt.unwrap_or(u64::MAX));
                let out = if max_items == 0 {
                    NodeSize::empty_list()
                } else {
                    NodeSize::list(max_items, Some(text_len), None)
                };
                (
                    self.regex_capture_cost(call_id, text_len, true, limit_opt),
                    out,
                )
            }
            _ => {
                // Runtime `eval_str_replace` and `eval_regex_replace` enforce
                // `out_len <= MAX_STRING_OUTPUT_BYTES == MAX_K8S_OBJECT_BYTES` (fatal
                // `CostBudgetExceeded` otherwise), so any returned string is bounded by 3 MiB.
                let repl_len = if target_ns == Some("regex") {
                    if arg_ids.len() > 2 { arg2_ns.size } else { 1 }
                } else {
                    arg1_ns.size
                };
                let est_out = text_len
                    .saturating_add(1)
                    .saturating_mul(repl_len.max(1))
                    .min(MAX_K8S_OBJECT_BYTES);
                let cost = if target_ns == Some("regex") {
                    let limit_opt = self.const_nonneg_int_arg(arg_ids, 3);
                    if limit_opt == Some(0) {
                        1u64.saturating_add(string_traversal_cost(text_len))
                    } else {
                        self.regex_capture_cost(call_id, text_len, true, limit_opt)
                            .saturating_add(string_traversal_cost(est_out))
                    }
                } else {
                    string_traversal_cost(text_len.saturating_add(est_out)).saturating_add(1)
                };
                (cost, NodeSize::leaf(est_out))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn estimate_call_op(
        &self,
        call_id: ExprId,
        target: ExprId,
        target_ns: Option<&str>,
        func: &str,
        arg_ids: &[ExprId],
        sizes: [NodeSize; 4],
        res_ty: &CelType,
    ) -> (u64, NodeSize) {
        let [recv_ns, arg0_ns, arg1_ns, _] = sizes;
        let is_sets_call = target_ns == Some("sets")
            || (func == "contains"
                && arg_ids.len() == 2
                && !matches!(self.type_of(target), CelType::String { .. }));

        if target_ns == Some("optional") {
            return match func {
                "none" => (1, NodeSize::empty()),
                "of" | "ofNonZeroValue" => (1, arg0_ns.wrap_optional()),
                _ => (1, NodeSize::from_type(res_ty)),
            };
        }

        if is_sets_call {
            let cost = match func {
                "contains" | "intersects" => {
                    arg0_ns.size.saturating_mul(arg1_ns.size.max(1)).max(1)
                }
                "equivalent" => arg0_ns
                    .size
                    .saturating_mul(arg1_ns.size.max(1))
                    .saturating_mul(2)
                    .max(1),
                _ => 1,
            };
            return (cost, NodeSize::leaf(1));
        }

        match func {
            "matches" | "find" | "extract" | "findAll" | "extractAll" | "replace" => {
                self.estimate_regex_or_replace(call_id, target, target_ns, func, arg_ids, sizes)
            }
            "size" => self.estimate_size_op(target, arg_ids, recv_ns, arg0_ns),
            "startsWith" | "endsWith" | "substring" | "lowerAscii" | "upperAscii" | "trim"
            | "charAt" | "contains" | "indexOf" | "lastIndexOf" | "split" | "format" => {
                self.estimate_string_method_op(target, func, arg_ids, recv_ns, arg0_ns)
            }
            "includes" => self.estimate_includes_op(target, arg_ids, recv_ns, arg0_ns),
            "join"
            | "distinct"
            | "reverse"
            | "slice"
            | "min"
            | "max"
            | "flatten"
            | "isSorted"
            | "sum"
            | "range"
            | "sort"
            | "@sortByAssociatedKeys" => {
                self.estimate_list_method_op(target, func, arg_ids, recv_ns, arg0_ns, res_ty)
            }
            "value" if target.is_present() && arg_ids.is_empty() => {
                (1, recv_ns.unwrap_optional(res_ty))
            }
            "or" if target.is_present() && arg_ids.len() == 1 => {
                let arg0_ty = arg_ids
                    .first()
                    .map_or(&CelType::Dyn, |&id| self.type_of(id));
                (
                    1,
                    recv_ns.union_for_type(self.type_of(target), arg0_ns, arg0_ty, res_ty),
                )
            }
            "orValue" if target.is_present() && arg_ids.len() == 1 => {
                let arg0_ty = arg_ids
                    .first()
                    .map_or(&CelType::Dyn, |&id| self.type_of(id));
                let target_unwrapped_ty = unwrap_one_optional(self.type_of(target));
                let recv_unwrapped = recv_ns.unwrap_optional(target_unwrapped_ty);
                (
                    1,
                    recv_unwrapped.union_for_type(target_unwrapped_ty, arg0_ns, arg0_ty, res_ty),
                )
            }
            "string" if !target.is_present() && arg_ids.len() == 1 => {
                let arg0_ty = arg_ids
                    .first()
                    .map_or(&CelType::Dyn, |&id| self.type_of(id));
                let out_len = match arg0_ty {
                    CelType::String { .. } | CelType::Bytes { .. } | CelType::Url => arg0_ns.size,
                    CelType::Quantity | CelType::Semver => arg0_ns.size.max(64),
                    CelType::Bool => 5,
                    CelType::Int | CelType::Uint => 20,
                    CelType::Timestamp => 35,
                    CelType::Duration | CelType::Ip | CelType::Cidr => 64,
                    CelType::Double => MAX_SCALAR_STRING_BYTES,
                    _ => arg0_ns.size.max(MAX_SCALAR_STRING_BYTES),
                };
                (1, NodeSize::leaf(out_len))
            }
            "quantity" if !target.is_present() && arg_ids.len() == 1 => {
                let out_len = arg0_ns
                    .size
                    .saturating_add(QUANTITY_PARSE_STRING_HEADROOM)
                    .max(64);
                (1, NodeSize::leaf(out_len))
            }
            "add" | "sub"
                if target.is_present()
                    && arg_ids.len() == 1
                    && matches!(res_ty, CelType::Quantity) =>
            {
                let out_len = recv_ns
                    .size
                    .max(arg0_ns.size)
                    .max(MAX_QUANTITY_ARITH_STRING_BYTES);
                (1, NodeSize::leaf(out_len))
            }
            "bytes" | "url" if !target.is_present() && arg_ids.len() == 1 => {
                (1, NodeSize::leaf(arg0_ns.size))
            }
            "getScheme" | "getHost" | "getHostname" | "getPort" | "getEscapedPath" | "getQuery"
                if self.is_url_call(target) =>
            {
                (1, url_component_size(func, recv_ns.size, res_ty))
            }
            _ => (1, NodeSize::from_type(res_ty)),
        }
    }

    /// Whether `id` is `url(...)` itself. Any other URL (a list element, an
    /// optional) may have the size of its opaque type, which bounds nothing.
    fn is_url_call(&self, id: ExprId) -> bool {
        matches!(
            self.arena.node(id),
            Some(Expr::Call { target, func, .. })
                if !target.is_present() && self.arena.str_at(func) == "url"
        )
    }

    fn estimate_size_op(
        &self,
        target: ExprId,
        arg_ids: &[ExprId],
        recv_ns: NodeSize,
        arg0_ns: NodeSize,
    ) -> (u64, NodeSize) {
        let (sized_expr, sized_ty, sized_ns) = if target.is_present() {
            (Some(target), self.type_of(target), recv_ns)
        } else if let Some(&arg0) = arg_ids.first() {
            (Some(arg0), self.type_of(arg0), arg0_ns)
        } else {
            (None, &CelType::Null, NodeSize::leaf(0))
        };
        let scan_cost = match sized_ty {
            CelType::Object(obj) => worst_case_object_raw_entries(obj, MAX_K8S_OBJECT_BYTES),
            CelType::Dyn => {
                let mut scan = 0u64;
                if let Some(expr_id) = sized_expr {
                    for rt in self.reachable_types(expr_id) {
                        if rt.opt_depth > 0 {
                            continue;
                        }
                        match rt.ty {
                            CelType::Object(obj) => {
                                scan = scan
                                    .max(worst_case_object_raw_entries(obj, MAX_K8S_OBJECT_BYTES));
                            }
                            CelType::Dyn => {
                                let dyn_scan = if sized_ns.may_have_hidden_obj() {
                                    MAX_K8S_OBJECT_BYTES / 6
                                } else {
                                    sized_ns.size.min(MAX_K8S_OBJECT_BYTES / 6)
                                };
                                scan = scan.max(dyn_scan);
                            }
                            _ => {}
                        }
                    }
                }
                scan
            }
            _ => 0,
        };
        (1u64.saturating_add(scan_cost), NodeSize::leaf(1))
    }

    fn list_elem_eq_cost(
        elem_types: &[ReachableType<'a>],
        recv_ns: NodeSize,
        needle_types: &[ReachableType<'a>],
        arg0_ns: NodeSize,
        needle_is_scalar: bool,
        needle_first: bool,
    ) -> u64 {
        if needle_is_scalar || elem_types.is_empty() || recv_ns.size == 0 {
            return 0;
        }
        let mut eq = 0u64;
        for &et in elem_types {
            let elem_ns = recv_ns.index_elem_for_reachable(et);
            for &nt in needle_types {
                let pair = if needle_first {
                    Self::reachable_pair_elem_eq_cost(nt, Some(arg0_ns), et, Some(elem_ns))
                } else {
                    Self::reachable_pair_elem_eq_cost(et, Some(elem_ns), nt, Some(arg0_ns))
                };
                eq = eq.max(pair);
            }
        }
        eq
    }

    fn estimate_in_op(&self, lhs: ExprId, rhs: ExprId, ls: NodeSize, rs: NodeSize) -> u64 {
        let rhs_ty = unwrap_optional_type(self.type_of(rhs));
        let needle_types = self.reachable_types(lhs);
        let needle_is_scalar = !needle_types.is_empty()
            && needle_types
                .iter()
                .all(|rt| rt.opt_depth == 0 && is_scalar_eq_type(rt.ty));
        match rhs_ty {
            CelType::List(_) => {
                let elem_types = self.reachable_list_elem_types(rhs);
                // Runtime `eval_in` calls `cel_eq_metered(needle, elem)` (needle first).
                let eq = Self::list_elem_eq_cost(
                    &elem_types,
                    rs,
                    &needle_types,
                    ls,
                    needle_is_scalar,
                    true,
                );
                1u64.saturating_add(rs.size.saturating_mul(1u64.saturating_add(eq)))
            }
            CelType::Object(_) => 2,
            CelType::Dyn => {
                let rhs_types = self.reachable_types(rhs);
                let mut max_cost = 1u64;
                let mut matched_any = false;
                let mut has_list_or_dyn = false;
                let mut list_len = 0u64;
                for rt in &rhs_types {
                    if rt.opt_depth > 0 {
                        continue;
                    }
                    let branch_sz = rt.size_bound.unwrap_or(rs.size);
                    match rt.ty {
                        CelType::List(_) => {
                            matched_any = true;
                            has_list_or_dyn = true;
                            list_len = list_len.max(branch_sz);
                        }
                        CelType::Map(_) => {
                            matched_any = true;
                            max_cost = max_cost.max(1u64.saturating_add(branch_sz.max(1)));
                        }
                        CelType::Object(_) => {
                            matched_any = true;
                            max_cost = max_cost.max(2);
                        }
                        CelType::Dyn => {
                            matched_any = true;
                            has_list_or_dyn = true;
                            list_len = list_len.max(branch_sz);
                            max_cost = max_cost.max(1u64.saturating_add(branch_sz.max(1))).max(2);
                        }
                        _ => {}
                    }
                }
                if has_list_or_dyn {
                    let elem_types = self.reachable_list_elem_types(rhs);
                    // Runtime `eval_in` calls `cel_eq_metered(needle, elem)` (needle first).
                    let eq = Self::list_elem_eq_cost(
                        &elem_types,
                        rs,
                        &needle_types,
                        ls,
                        needle_is_scalar,
                        true,
                    );
                    let list_cost =
                        1u64.saturating_add(list_len.saturating_mul(1u64.saturating_add(eq)));
                    max_cost = max_cost.max(list_cost);
                }
                if !matched_any {
                    max_cost = 1u64.saturating_add(rs.size.max(1));
                }
                max_cost
            }
            _ => 1u64.saturating_add(rs.size.max(1)),
        }
    }

    fn estimate_index_of_op(
        &self,
        target: ExprId,
        arg_ids: &[ExprId],
        recv_ns: NodeSize,
        arg0_ns: NodeSize,
    ) -> (u64, NodeSize) {
        if !target.is_present() {
            return (
                string_traversal_cost(arg0_ns.size).saturating_add(1),
                NodeSize::leaf(1),
            );
        }
        let recv_ty = unwrap_optional_type(self.type_of(target));
        let needle_types = arg_ids.first().map_or_else(
            || {
                vec![ReachableType {
                    opt_depth: 0,
                    size_bound: None,
                    ty: &CelType::Dyn,
                }]
            },
            |&id| self.reachable_types(id),
        );
        let needle_is_scalar = !needle_types.is_empty()
            && needle_types
                .iter()
                .all(|rt| rt.opt_depth == 0 && is_scalar_eq_type(rt.ty));
        let str_cost = string_traversal_cost(recv_ns.size).saturating_add(1);
        match recv_ty {
            CelType::List(_) => {
                let elem_types = self.reachable_list_elem_types(target);
                // Runtime `eval_list_index_of` calls `cel_eq_metered(item, target)` (element first).
                let eq = Self::list_elem_eq_cost(
                    &elem_types,
                    recv_ns,
                    &needle_types,
                    arg0_ns,
                    needle_is_scalar,
                    false,
                );
                let list_cost = 1u64
                    .saturating_add(recv_ns.size.max(1))
                    .saturating_add(recv_ns.size.saturating_mul(eq));
                (list_cost, NodeSize::leaf(1))
            }
            CelType::Dyn => {
                let recv_types = self.reachable_types(target);
                let mut cost = 0u64;
                let mut matched_any = false;
                let mut has_list_or_dyn = false;
                let mut list_len = 0u64;
                for rt in &recv_types {
                    if rt.opt_depth > 0 {
                        continue;
                    }
                    let branch_sz = rt.size_bound.unwrap_or(recv_ns.size);
                    match rt.ty {
                        CelType::String { .. } | CelType::IntOrString => {
                            matched_any = true;
                            cost = cost.max(string_traversal_cost(branch_sz).saturating_add(1));
                        }
                        CelType::List(_) => {
                            matched_any = true;
                            has_list_or_dyn = true;
                            list_len = list_len.max(branch_sz);
                        }
                        CelType::Dyn => {
                            matched_any = true;
                            has_list_or_dyn = true;
                            list_len = list_len.max(branch_sz);
                            cost = cost.max(string_traversal_cost(branch_sz).saturating_add(1));
                        }
                        _ => {}
                    }
                }
                if has_list_or_dyn {
                    let elem_types = self.reachable_list_elem_types(target);
                    // Runtime `eval_list_index_of` calls `cel_eq_metered(item, target)` (element first).
                    let eq = Self::list_elem_eq_cost(
                        &elem_types,
                        recv_ns,
                        &needle_types,
                        arg0_ns,
                        needle_is_scalar,
                        false,
                    );
                    let list_cost = 1u64
                        .saturating_add(list_len.max(1))
                        .saturating_add(list_len.saturating_mul(eq));
                    cost = cost.max(list_cost);
                }
                if !matched_any {
                    cost = str_cost;
                }
                (cost, NodeSize::leaf(1))
            }
            _ => (str_cost, NodeSize::leaf(1)),
        }
    }

    /// `includes`: a scan like `indexOf` when the receiver is a list, one
    /// equality comparison otherwise.
    fn estimate_includes_op(
        &self,
        target: ExprId,
        arg_ids: &[ExprId],
        recv_ns: NodeSize,
        arg0_ns: NodeSize,
    ) -> (u64, NodeSize) {
        let (scan, _) = self.estimate_index_of_op(target, arg_ids, recv_ns, arg0_ns);
        let mut eq = 0u64;
        if let Some(&wanted) = arg_ids.first() {
            let wanted_types = self.reachable_types(wanted);
            for recv in self.reachable_types(target) {
                for &w in &wanted_types {
                    eq = eq.max(Self::reachable_pair_elem_eq_cost(
                        recv,
                        Some(recv_ns),
                        w,
                        Some(arg0_ns),
                    ));
                }
            }
        }
        (scan.max(eq.saturating_add(2)), NodeSize::leaf(1))
    }

    fn estimate_string_method_op(
        &self,
        target: ExprId,
        func: &str,
        arg_ids: &[ExprId],
        recv_ns: NodeSize,
        arg0_ns: NodeSize,
    ) -> (u64, NodeSize) {
        match func {
            "startsWith" | "endsWith" => (
                string_traversal_cost(arg0_ns.size).saturating_add(1),
                NodeSize::leaf(1),
            ),
            "substring" | "lowerAscii" | "upperAscii" | "trim" => (
                string_traversal_cost(recv_ns.size).saturating_add(1),
                NodeSize::leaf(recv_ns.size),
            ),
            "charAt" => (1, NodeSize::leaf(4)),
            "contains" => {
                let n = if target.is_present() {
                    recv_ns.size
                } else {
                    arg0_ns.size
                };
                (
                    string_traversal_cost(n).saturating_add(1),
                    NodeSize::leaf(1),
                )
            }
            "indexOf" | "lastIndexOf" => {
                self.estimate_index_of_op(target, arg_ids, recv_ns, arg0_ns)
            }
            "split" => {
                let limit_opt = self.const_nonneg_int_arg(arg_ids, 1);
                let out_len = recv_ns
                    .size
                    .saturating_add(1)
                    .min(limit_opt.unwrap_or(u64::MAX));
                let out = if out_len == 0 {
                    NodeSize::empty_list()
                } else {
                    NodeSize::list(out_len, Some(recv_ns.size), None)
                };
                (string_traversal_cost(recv_ns.size).saturating_add(1), out)
            }
            "format" => {
                let arg0_elem = arg0_ns.elem_max_size().unwrap_or_else(|| {
                    arg_ids
                        .first()
                        .map_or(1, |&id| type_elem_worst_case_size(self.type_of(id)))
                });
                let out_len = recv_ns.size.saturating_add(
                    arg0_ns
                        .size
                        .saturating_mul(arg0_elem.max(MAX_SCALAR_STRING_BYTES)),
                );
                (
                    string_traversal_cost(recv_ns.size).saturating_add(1),
                    NodeSize::leaf(out_len),
                )
            }
            _ => (1, NodeSize::leaf(1)),
        }
    }

    fn estimate_list_method_op(
        &self,
        target: ExprId,
        func: &str,
        arg_ids: &[ExprId],
        recv_ns: NodeSize,
        arg0_ns: NodeSize,
        res_ty: &CelType,
    ) -> (u64, NodeSize) {
        match func {
            "join" => {
                let elem_len = recv_ns
                    .elem_max_size()
                    .unwrap_or_else(|| type_elem_worst_case_size(self.type_of(target)));
                let sep_len = if arg_ids.is_empty() { 0 } else { arg0_ns.size };
                let out_len = recv_ns
                    .size
                    .saturating_mul(elem_len)
                    .saturating_add(recv_ns.size.saturating_sub(1).saturating_mul(sep_len));
                (
                    recv_ns.size.max(1).saturating_add(1),
                    NodeSize::leaf(out_len),
                )
            }
            "distinct" => {
                let elem_types = self.reachable_list_elem_types(target);
                let is_hashable_elem = !elem_types.is_empty()
                    && elem_types
                        .iter()
                        .all(|rt| rt.opt_depth == 0 && is_hashable_scalar_type(rt.ty));
                let loop_cost = if is_hashable_elem {
                    recv_ns.size
                } else {
                    let pairs = recv_ns.size.saturating_mul(recv_ns.size.saturating_sub(1)) / 2;
                    let mut elem_eq = 0u64;
                    if pairs > 0 {
                        for &ea in &elem_types {
                            let a_ns = recv_ns.index_elem_for_reachable(ea);
                            for &eb in &elem_types {
                                let b_ns = recv_ns.index_elem_for_reachable(eb);
                                elem_eq = elem_eq.max(Self::reachable_pair_elem_eq_cost(
                                    ea,
                                    Some(a_ns),
                                    eb,
                                    Some(b_ns),
                                ));
                            }
                        }
                    }
                    // Exact tight max of `k + h*(h-1)/2 + (m*(m-1)/2)*(1+elem_eq)` over
                    // `k + h + m = n` (NaN O(1) charges + hashable + unhashable pairwise scans)
                    // is `max(n, pairs * (1 + elem_eq))`, covering `n = 1` (`[NaN]`) and `n = 2`
                    // (`[NaN, NaN]`) where linear NaN charges exceed `n*(n-1)/2`.
                    pairs
                        .saturating_mul(1u64.saturating_add(elem_eq))
                        .max(recv_ns.size)
                };
                let cost = 1u64
                    .saturating_add(recv_ns.size.max(1))
                    .saturating_add(loop_cost);
                (cost, recv_ns)
            }
            "reverse" | "slice" => (1u64.saturating_add(recv_ns.size.max(1)), recv_ns),
            "sort" | "@sortByAssociatedKeys" => {
                let pairs = recv_ns.size.saturating_mul(recv_ns.size.saturating_sub(1)) / 2;
                let cost = 1u64
                    .saturating_add(recv_ns.size.max(1))
                    .saturating_add(pairs);
                (cost, recv_ns)
            }
            "min" | "max" => (
                1u64.saturating_add(recv_ns.size.max(1)),
                recv_ns.index_elem(res_ty),
            ),
            "flatten" => self.estimate_flatten_op(target, arg_ids, recv_ns, res_ty),
            "range" => {
                // `lists.range(n)`: align non-constant upper bound with runtime `MAX_LIST_RANGE_LEN`.
                let sz = if let Some(&first) = arg_ids.first() {
                    if let Some(Expr::Int(n)) = self.arena.node(first) {
                        u64::try_from(n).unwrap_or(0)
                    } else {
                        MAX_LIST_RANGE_LEN
                    }
                } else {
                    1
                };
                let out = if sz == 0 {
                    NodeSize::empty_list()
                } else {
                    NodeSize::list(sz, Some(1), None)
                };
                (1u64.saturating_add(sz.max(1)), out)
            }
            _ => (1u64.saturating_add(recv_ns.size.max(1)), NodeSize::leaf(1)),
        }
    }

    fn estimate_flatten_op(
        &self,
        target: ExprId,
        arg_ids: &[ExprId],
        recv_ns: NodeSize,
        _res_ty: &CelType,
    ) -> (u64, NodeSize) {
        let max_depth_cap = u64::try_from(MAX_FLATTEN_DEPTH).unwrap_or(32);
        // Omitted depth (`flatten()`) is guaranteed depth 1; a supplied non-literal depth
        // expression (`flatten(self.d)`) can flatten up to `MAX_FLATTEN_DEPTH` levels at runtime.
        let const_depth = if arg_ids.is_empty() {
            Some(1u64)
        } else {
            self.const_nonneg_int_arg(arg_ids, 0)
                .map(|d| d.min(max_depth_cap))
        };
        let depth_bound = const_depth.unwrap_or(max_depth_cap);
        if depth_bound == 0 {
            return (
                1u64.saturating_add(recv_ns.size.max(1))
                    .saturating_add(recv_ns.size),
                recv_ns,
            );
        }
        // Clamp walk depth by the maximum reachable list nesting depth of the receiver so
        // non-list scalar/map elements (e.g. strings whose byte length is stored in `deep_elem_max`)
        // are never expanded as nested lists at unreachable depths.
        let max_list_steps = if recv_ns.list_depth == u8::MAX {
            max_depth_cap
        } else {
            u64::from(recv_ns.list_depth.saturating_sub(1))
        };
        let effective_depth = depth_bound.min(max_list_steps);
        let recv_ty = unwrap_optional_type(self.type_of(target));
        let mut level_count = recv_ns.size;
        let mut total_visits = level_count;
        let mut max_out_len = level_count;
        let mut cur_elem_ty = match recv_ty {
            CelType::List(ls) => &ls.elem,
            _ => &CelType::Dyn,
        };
        for step in 1..=effective_depth {
            if level_count == 0 {
                break;
            }
            match cur_elem_ty {
                CelType::List(inner_ls) => {
                    let branch_len = if step == 1 {
                        recv_ns
                            .list_elem_max_size()
                            .or_else(|| recv_ns.elem_max_size())
                            .unwrap_or_else(|| worst_case_size(cur_elem_ty))
                    } else {
                        recv_ns
                            .deep_list_elem_max_size()
                            .or_else(|| recv_ns.deep_elem_max_size())
                            .unwrap_or_else(|| worst_case_size(cur_elem_ty))
                    };
                    level_count = level_count.saturating_mul(branch_len);
                    total_visits = total_visits.saturating_add(level_count);
                    max_out_len = max_out_len.max(level_count);
                    cur_elem_ty = &inner_ls.elem;
                }
                CelType::Dyn => {
                    let branch_len = if step == 1 {
                        recv_ns
                            .list_elem_max_size()
                            .or_else(|| recv_ns.elem_max_size())
                            .unwrap_or(MAX_K8S_OBJECT_BYTES)
                    } else {
                        recv_ns
                            .deep_list_elem_max_size()
                            .or_else(|| recv_ns.deep_elem_max_size())
                            .unwrap_or(MAX_K8S_OBJECT_BYTES)
                    };
                    level_count = level_count.saturating_mul(branch_len);
                    total_visits = total_visits.saturating_add(level_count);
                    max_out_len = max_out_len.max(level_count);
                }
                _ => break,
            }
        }
        let out = Self::flatten_out_size(recv_ns, recv_ty, max_out_len, const_depth);
        let cost = 1u64
            .saturating_add(recv_ns.size.max(1))
            .saturating_add(total_visits);
        (cost, out)
    }

    fn flatten_out_size(
        recv_ns: NodeSize,
        recv_ty: &CelType,
        max_out_len: u64,
        const_depth: Option<u64>,
    ) -> NodeSize {
        if max_out_len == 0 {
            return NodeSize::empty_list();
        }
        let flat_elem = merge_opt_bound(
            recv_ns.elem_max_size(),
            || type_elem_worst_case_size(recv_ty),
            recv_ns.deep_elem_max_size(),
            || type_deep_elem_worst_case_size(recv_ty),
        );
        let flat_list_elem = merge_opt_bound(
            recv_ns.list_elem_max_size(),
            || type_list_elem_worst_case_size(recv_ty),
            recv_ns.deep_list_elem_max_size(),
            || type_deep_list_elem_worst_case_size(recv_ty),
        );
        let out_list_depth = if recv_ns.list_depth == u8::MAX {
            u8::MAX
        } else if let Some(cd) = const_depth {
            let cd_u8 = u8::try_from(cd).unwrap_or(u8::MAX);
            if recv_ns.list_depth <= 1 {
                recv_ns.list_depth
            } else {
                recv_ns.list_depth.saturating_sub(cd_u8).max(1)
            }
        } else {
            // Dynamic depth argument could be 0 at runtime, preserving original nesting.
            recv_ns.list_depth
        };
        let out_elem_ld = if out_list_depth == u8::MAX {
            u8::MAX
        } else {
            out_list_depth
                .saturating_sub(1)
                .max(recv_ns.deep_list_depth)
        };
        let out_deep_ld = if out_list_depth == u8::MAX {
            u8::MAX
        } else {
            recv_ns.deep_list_depth
        };
        let mut out_hidden = 0u16;
        if (recv_ns.flags
            & (NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ | NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ))
            != 0
        {
            out_hidden |= NODE_SIZE_ELEM_MAY_HAVE_HIDDEN_OBJ;
        }
        if (recv_ns.flags & NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ) != 0 {
            out_hidden |= NODE_SIZE_DEEP_MAY_HAVE_HIDDEN_OBJ;
        }
        NodeSize::list(max_out_len, flat_elem, recv_ns.deep_elem_max_size())
            .with_meta(out_hidden, out_list_depth, out_elem_ld, out_deep_ld)
            .with_opt_depths(0, recv_ns.nested_opt_list_depth)
            .with_list_bounds(flat_list_elem, recv_ns.deep_list_elem_max_size())
    }

    fn eval_comprehension(
        &mut self,
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let (rc, range_ns) = self.eval_node(iter_range, depth)?;
        let range_ty = self.type_of(iter_range);
        let (iter_var_ty, iter_var_ns) = match range_ty {
            CelType::List(ls) => (&ls.elem, range_ns.index_elem(&ls.elem)),
            CelType::Map(ms) => (
                &ms.key,
                NodeSize::leaf(
                    range_ns
                        .key_max_size()
                        .unwrap_or_else(|| worst_case_size(&ms.key)),
                ),
            ),
            CelType::Object(_) => (
                &CelType::Dyn,
                NodeSize::leaf(
                    range_ns
                        .key_max_size()
                        .unwrap_or_else(|| worst_case_size(&CelType::string())),
                ),
            ),
            CelType::Dyn => {
                let deep = range_ns.deep_elem_max_size();
                let deep_list = range_ns.deep_list_elem_max_size();
                let iter_sz = range_ns.iter_max_size().unwrap_or(MAX_K8S_OBJECT_BYTES);
                (
                    &CelType::Dyn,
                    NodeSize::container(iter_sz, deep, deep, deep, deep)
                        .with_meta(
                            shift_index_hidden_flags(range_ns.flags),
                            range_ns.elem_list_depth,
                            range_ns.deep_list_depth,
                            range_ns.deep_list_depth,
                        )
                        .with_opt_depths(
                            range_ns.nested_opt_list_depth,
                            range_ns.nested_opt_list_depth,
                        )
                        .with_list_bounds(deep_list, deep_list),
                )
            }
            _ => (&CelType::Dyn, NodeSize::leaf(MAX_K8S_OBJECT_BYTES)),
        };
        self.scopes.push(ScopeVar {
            name_idx: iter_var,
            size: iter_var_ns,
        });
        let inner_res = (|| {
            let (fc, _) = if filter.is_present() {
                self.eval_node(filter, depth)?
            } else {
                (CostEstimate::constant(0), NodeSize::leaf(1))
            };
            let (bc, body_ns) = self.eval_node(body, depth)?;
            Ok((fc, bc, body_ns))
        })();
        self.scopes.pop();
        let (fc, bc, body_ns) = inner_res?;

        let per_iter_zero_opt = self.conserved_zero_iter_cost(
            iter_range,
            range_ty,
            range_ns,
            iter_var,
            iter_var_ty,
            iter_var_ns,
            filter,
            body,
            depth,
        )?;

        let per_iter_max = 1u64.saturating_add(fc.max).saturating_add(bc.max).max(1);
        // Runtime object comprehensions charge 1 unit per hidden/preserved raw entry scanned
        // without evaluating the predicate/body (`eval.rs`). Only charge hidden-entry scan units
        // when the range can actually reach a schema `Object` with `preserve_unknown_fields`
        // (tracked via `NodeSize::may_have_hidden_obj`) or directly via `reachable_types`.
        let mut raw_obj_entries = 0u64;
        for rt in self.reachable_types(iter_range) {
            if let CelType::Object(obj) = rt.ty {
                raw_obj_entries =
                    raw_obj_entries.max(worst_case_object_raw_entries(obj, MAX_K8S_OBJECT_BYTES));
            }
        }
        if range_ns.may_have_hidden_obj() {
            self.used_input_byte_conservation = true;
            raw_obj_entries = raw_obj_entries.max(MAX_K8S_OBJECT_BYTES / 6);
        }
        let hidden_scan_max = raw_obj_entries.saturating_sub(range_ns.size);
        let naive_loop = range_ns.size.saturating_mul(per_iter_max);
        let bounded_loop = if let Some(per_iter_zero) = per_iter_zero_opt {
            // Extreme point of {0 <= x_i <= M, sum x_i <= B}: at most ceil(B / M) iterations
            // can reach full size M; the remaining iterations are bounded by `per_iter_zero`.
            let full_iters = MAX_K8S_OBJECT_BYTES
                .div_ceil(iter_var_ns.size.max(1))
                .min(range_ns.size);
            let zero_iters = range_ns.size.saturating_sub(full_iters);
            let conserved = zero_iters
                .saturating_mul(per_iter_zero)
                .saturating_add(full_iters.saturating_mul(per_iter_max));
            if conserved < naive_loop {
                self.used_input_byte_conservation = true;
                conserved
            } else {
                naive_loop
            }
        } else {
            naive_loop
        };
        let loop_max = bounded_loop.saturating_add(hidden_scan_max);
        let alloc_overhead = match kind {
            CompKind::Filter | CompKind::Map | CompKind::MapFilter => 10u64,
            CompKind::All | CompKind::Exists | CompKind::ExistsOne => 1u64,
        };
        let total = CostEstimate {
            min: rc.min.saturating_add(alloc_overhead),
            max: rc
                .max
                .saturating_add(alloc_overhead)
                .saturating_add(loop_max),
        };
        let out_size =
            self.comprehension_out_size(kind, range_ns, iter_var_ty, iter_var_ns, body, body_ns);
        Ok((total, out_size))
    }

    fn eval_bind(
        &mut self,
        var: u32,
        init: ExprId,
        body: ExprId,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let (ic, init_ns) = self.eval_node(init, depth)?;
        self.scopes.push(ScopeVar {
            name_idx: var,
            size: init_ns,
        });
        let body_res = self.eval_node(body, depth);
        self.scopes.pop();
        let (bc, body_ns) = body_res?;
        Ok((
            CostEstimate {
                min: bc.min,
                max: ic.max.saturating_add(bc.max),
            },
            body_ns,
        ))
    }

    fn eval_comprehension2(
        &mut self,
        comp: TwoVarComp,
        depth: usize,
    ) -> Result<(CostEstimate, NodeSize), CelError> {
        let (rc, range_ns) = self.eval_node(comp.iter_range, depth)?;
        let range_ty = self.type_of(comp.iter_range);
        let (var1_ns, var2_ns) = match range_ty {
            CelType::List(ls) => (NodeSize::leaf(1), range_ns.index_elem(&ls.elem)),
            CelType::Map(ms) => (
                NodeSize::leaf(
                    range_ns
                        .key_max_size()
                        .unwrap_or_else(|| worst_case_size(&ms.key)),
                ),
                range_ns.index_elem(&ms.value),
            ),
            CelType::Object(_) => (
                NodeSize::leaf(
                    range_ns
                        .key_max_size()
                        .unwrap_or_else(|| worst_case_size(&CelType::string())),
                ),
                range_ns.index_elem(&CelType::Dyn),
            ),
            _ => (
                NodeSize::leaf(range_ns.key_max_size().unwrap_or(MAX_K8S_OBJECT_BYTES)),
                range_ns.index_elem(&CelType::Dyn),
            ),
        };
        self.scopes.push(ScopeVar {
            name_idx: comp.iter_var1,
            size: var1_ns,
        });
        self.scopes.push(ScopeVar {
            name_idx: comp.iter_var2,
            size: var2_ns,
        });
        let inner_res = (|| {
            let (fc, _) = if comp.filter.is_present() {
                self.eval_node(comp.filter, depth)?
            } else {
                (CostEstimate::constant(0), NodeSize::leaf(1))
            };
            let (bc, body_ns) = self.eval_node(comp.body, depth)?;
            Ok((fc, bc, body_ns))
        })();
        self.scopes.pop();
        self.scopes.pop();
        let (fc, bc, body_ns) = inner_res?;

        let per_iter_max = 1u64.saturating_add(fc.max).saturating_add(bc.max).max(1);
        let loop_max = range_ns.size.saturating_mul(per_iter_max);
        let alloc_overhead = match comp.kind {
            CompKind2::All | CompKind2::Exists | CompKind2::ExistsOne => 1u64,
            CompKind2::TransformList | CompKind2::TransformListFilter => 10u64,
            CompKind2::TransformMap
            | CompKind2::TransformMapFilter
            | CompKind2::TransformMapEntry
            | CompKind2::TransformMapEntryFilter => 30u64,
        };
        // `transformMapEntry` merges every entry of each per-item body map into the output, and
        // the evaluator (`insert_map_entry_value`) charges one unit per merged entry, so the
        // static insertion bound is `outer_size * body_map_size`, not one per outer item.
        let body_map_size = body_ns.size.max(1);
        let entry_insertions = range_ns.size.saturating_mul(body_map_size);
        let dup_check_max = match comp.kind {
            CompKind2::TransformMap | CompKind2::TransformMapFilter => range_ns.size,
            CompKind2::TransformMapEntry | CompKind2::TransformMapEntryFilter => entry_insertions,
            _ => 0,
        };
        let total = CostEstimate {
            min: rc.min.saturating_add(alloc_overhead),
            max: rc
                .max
                .saturating_add(alloc_overhead)
                .saturating_add(loop_max)
                .saturating_add(dup_check_max),
        };
        let out_size = match comp.kind {
            CompKind2::All | CompKind2::Exists | CompKind2::ExistsOne => NodeSize::leaf(1),
            CompKind2::TransformList | CompKind2::TransformListFilter => {
                if range_ns.is_empty() || range_ns.size == 0 {
                    NodeSize::empty_list()
                } else {
                    let body_ty = self.type_of(comp.body);
                    NodeSize::list(
                        range_ns.size,
                        Some(body_ns.size),
                        body_ns.nested_bound(body_ty),
                    )
                }
            }
            CompKind2::TransformMap | CompKind2::TransformMapFilter => {
                if range_ns.is_empty() || range_ns.size == 0 {
                    NodeSize::leaf(0)
                } else {
                    NodeSize::container(
                        range_ns.size,
                        Some(body_ns.size),
                        Some(MAX_K8S_OBJECT_BYTES),
                        Some(var1_ns.size),
                        Some(var1_ns.size),
                    )
                }
            }
            CompKind2::TransformMapEntry | CompKind2::TransformMapEntryFilter => {
                if range_ns.is_empty() || range_ns.size == 0 {
                    NodeSize::leaf(0)
                } else {
                    // Output entries/keys/values come from the body maps, not the range.
                    NodeSize::container(
                        entry_insertions,
                        body_ns.elem_max_size(),
                        Some(MAX_K8S_OBJECT_BYTES),
                        body_ns.key_max_size(),
                        body_ns.key_max_size(),
                    )
                }
            }
        };
        Ok((total, out_size))
    }

    #[allow(clippy::too_many_arguments)]
    fn conserved_zero_iter_cost(
        &mut self,
        iter_range: ExprId,
        range_ty: &CelType,
        range_ns: NodeSize,
        iter_var: u32,
        iter_var_ty: &CelType,
        iter_var_ns: NodeSize,
        filter: ExprId,
        body: ExprId,
        depth: usize,
    ) -> Result<Option<u64>, CelError> {
        let uses_iter_var =
            self.expr_uses_var(filter, iter_var, 0) || self.expr_uses_var(body, iter_var, 0);
        let can_conserve = self.zero_pass_var.is_none()
            && uses_iter_var
            && matches!(range_ty, CelType::Map(_) | CelType::List(_))
            && matches!(iter_var_ty, CelType::String { .. })
            && range_ns.size > 1
            && iter_var_ns.size > 0
            && range_ns.size.saturating_mul(iter_var_ns.size) > MAX_K8S_OBJECT_BYTES
            && self.is_direct_input_container(iter_range, 0)
            && self.is_strictly_affine_in_var(filter, iter_var, 0)
            && self.is_strictly_affine_in_var(body, iter_var, 0);
        if !can_conserve {
            return Ok(None);
        }
        self.scopes.push(ScopeVar {
            name_idx: iter_var,
            size: NodeSize::leaf(0),
        });
        self.zero_pass_var = Some(iter_var);
        let zero_res = (|| {
            let (fc0, _) = if filter.is_present() {
                self.eval_node(filter, depth)?
            } else {
                (CostEstimate::constant(0), NodeSize::leaf(1))
            };
            let (bc0, _) = self.eval_node(body, depth)?;
            Ok::<_, CelError>((fc0, bc0))
        })();
        self.zero_pass_var = None;
        self.scopes.pop();
        let (fc0, bc0) = zero_res?;
        Ok(Some(
            1u64.saturating_add(fc0.max).saturating_add(bc0.max).max(1),
        ))
    }

    /// Returns `true` when `id` evaluates strictly to a container whose elements/keys are
    /// disjoint slices of the raw input Kubernetes object (`<= MAX_K8S_OBJECT_BYTES`), so
    /// the sum of element/key byte lengths across all iterations cannot exceed `3 MiB`.
    fn is_direct_input_container(&self, id: ExprId, depth: usize) -> bool {
        if !id.is_present() || depth > self.max_depth {
            return false;
        }
        let Some(expr) = self.arena.node(id) else {
            return false;
        };
        match expr {
            Expr::Ident(idx) => {
                self.lookup_scope_size(idx).is_none()
                    && matches!(self.arena.str_at(idx), "self" | "oldSelf")
            }
            Expr::Select { operand, flags, .. } => {
                (flags & SELECT_TEST_ONLY) == 0
                    && self.is_direct_input_container(operand, depth + 1)
            }
            Expr::Index { operand, .. } => self.is_direct_input_container(operand, depth + 1),
            Expr::Comprehension {
                iter_range,
                kind: CompKind::Filter,
                ..
            } => self.is_direct_input_container(iter_range, depth + 1),
            _ => false,
        }
    }

    /// Returns `true` if `id` references `var_idx` outside any shadowing comprehension scope.
    fn expr_uses_var(&self, id: ExprId, var_idx: u32, depth: usize) -> bool {
        if !id.is_present() || depth > self.max_depth {
            return true;
        }
        let Some(expr) = self.arena.node(id) else {
            return false;
        };
        match expr {
            Expr::Ident(idx) => idx == var_idx,
            Expr::Unary { operand, .. } | Expr::Select { operand, .. } => {
                self.expr_uses_var(operand, var_idx, depth + 1)
            }
            Expr::Binary { lhs, rhs, .. } => {
                self.expr_uses_var(lhs, var_idx, depth + 1)
                    || self.expr_uses_var(rhs, var_idx, depth + 1)
            }
            Expr::Index { operand, index, .. } => {
                self.expr_uses_var(operand, var_idx, depth + 1)
                    || self.expr_uses_var(index, var_idx, depth + 1)
            }
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => {
                self.expr_uses_var(cond, var_idx, depth + 1)
                    || self.expr_uses_var(then_br, var_idx, depth + 1)
                    || self.expr_uses_var(else_br, var_idx, depth + 1)
            }
            Expr::Call {
                target,
                args_start,
                args_len,
                ..
            } => {
                if target.is_present() && self.expr_uses_var(target, var_idx, depth + 1) {
                    return true;
                }
                self.arena
                    .arg_slice(args_start, args_len)
                    .iter()
                    .any(|&arg| self.expr_uses_var(arg, var_idx, depth + 1))
            }
            Expr::List { start, len } => self
                .arena
                .arg_slice(start, len)
                .iter()
                .any(|&e| self.expr_uses_var(e, var_idx, depth + 1)),
            Expr::Map { start, len } => self.arena.map_slice(start, len).iter().any(|entry| {
                self.expr_uses_var(entry.key, var_idx, depth + 1)
                    || self.expr_uses_var(entry.value, var_idx, depth + 1)
            }),
            Expr::Comprehension {
                iter_range,
                iter_var,
                filter,
                body,
                ..
            } => {
                if self.expr_uses_var(iter_range, var_idx, depth + 1) {
                    return true;
                }
                if iter_var == var_idx {
                    return false;
                }
                self.expr_uses_var(filter, var_idx, depth + 1)
                    || self.expr_uses_var(body, var_idx, depth + 1)
            }
            Expr::Comprehension2(idx) => {
                let Some(c) = self.arena.two_var_comp(idx) else {
                    return false;
                };
                if self.expr_uses_var(c.iter_range, var_idx, depth + 1) {
                    return true;
                }
                if c.iter_var1 == var_idx || c.iter_var2 == var_idx {
                    return false;
                }
                self.expr_uses_var(c.filter, var_idx, depth + 1)
                    || self.expr_uses_var(c.body, var_idx, depth + 1)
            }
            Expr::Bind { var, init, body } => {
                if self.expr_uses_var(init, var_idx, depth + 1) {
                    return true;
                }
                if var == var_idx {
                    return false;
                }
                self.expr_uses_var(body, var_idx, depth + 1)
            }
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Uint(_)
            | Expr::Double(_)
            | Expr::StringLit(_)
            | Expr::BytesLit(_) => false,
        }
    }

    /// Returns `true` when every runtime cost contribution of `var_idx` in `id` is
    /// provably affine (non-decreasing, non-concave `c0 + c1 * len(var)`) so total cost
    /// over `N` disjoint input elements with `sum len(x_i) <= B` is bounded by
    /// `(N - 1) * cost(0) + cost(B)`.
    fn is_strictly_affine_in_var(&self, id: ExprId, var_idx: u32, depth: usize) -> bool {
        if !id.is_present() {
            return true;
        }
        if depth > self.max_depth {
            return false;
        }
        if !self.expr_uses_var(id, var_idx, depth) {
            return true;
        }
        let Some(expr) = self.arena.node(id) else {
            return false;
        };
        match expr {
            Expr::Ident(idx) => idx == var_idx,
            Expr::Unary { operand, .. } => {
                self.is_strictly_affine_in_var(operand, var_idx, depth + 1)
            }
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => {
                self.is_strictly_affine_in_var(cond, var_idx, depth + 1)
                    && self.is_strictly_affine_in_var(then_br, var_idx, depth + 1)
                    && self.is_strictly_affine_in_var(else_br, var_idx, depth + 1)
            }
            Expr::Binary { op, lhs, rhs } => match op {
                BinaryOp::And | BinaryOp::Or => {
                    self.is_strictly_affine_in_var(lhs, var_idx, depth + 1)
                        && self.is_strictly_affine_in_var(rhs, var_idx, depth + 1)
                }
                BinaryOp::Eq
                | BinaryOp::Ne
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge => {
                    // Reject string/bytes/list/map comparisons where `min(lhs, rhs)` is concave.
                    let scalar_cmp = matches!(
                        self.type_of(lhs),
                        CelType::Int
                            | CelType::Uint
                            | CelType::Double
                            | CelType::Bool
                            | CelType::Null
                    ) && matches!(
                        self.type_of(rhs),
                        CelType::Int
                            | CelType::Uint
                            | CelType::Double
                            | CelType::Bool
                            | CelType::Null
                    );
                    scalar_cmp
                        && self.is_strictly_affine_in_var(lhs, var_idx, depth + 1)
                        && self.is_strictly_affine_in_var(rhs, var_idx, depth + 1)
                }
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => {
                    let numeric = matches!(
                        self.type_of(lhs),
                        CelType::Int | CelType::Uint | CelType::Double
                    ) && matches!(
                        self.type_of(rhs),
                        CelType::Int | CelType::Uint | CelType::Double
                    );
                    numeric
                        && self.is_strictly_affine_in_var(lhs, var_idx, depth + 1)
                        && self.is_strictly_affine_in_var(rhs, var_idx, depth + 1)
                }
                BinaryOp::In => false,
            },
            Expr::Index { operand, index, .. } => {
                matches!(self.type_of(operand), CelType::List(_))
                    && !self.expr_uses_var(index, var_idx, depth + 1)
                    && self.is_strictly_affine_in_var(operand, var_idx, depth + 1)
            }
            Expr::Call {
                target,
                func,
                args_start,
                args_len,
            } => self.is_affine_call_in_var(target, func, args_start, args_len, var_idx, depth),
            _ => false,
        }
    }

    fn is_affine_call_in_var(
        &self,
        target: ExprId,
        func: u32,
        args_start: u32,
        args_len: u32,
        var_idx: u32,
        depth: usize,
    ) -> bool {
        let name = self.arena.str_at(func);
        let args = self.arena.arg_slice(args_start, args_len);
        let no_var_in_args = |slice: &[ExprId]| {
            slice
                .iter()
                .all(|&a| !self.expr_uses_var(a, var_idx, depth + 1))
        };
        match name {
            "matches" => {
                if target.is_present() {
                    args.len() == 1
                        && self.is_strictly_affine_in_var(target, var_idx, depth + 1)
                        && no_var_in_args(args)
                } else if let [text_arg, pat_arg] = args {
                    self.is_strictly_affine_in_var(*text_arg, var_idx, depth + 1)
                        && !self.expr_uses_var(*pat_arg, var_idx, depth + 1)
                } else {
                    false
                }
            }
            "contains" | "startsWith" | "endsWith" => {
                target.is_present()
                    && matches!(self.type_of(target), CelType::String { .. })
                    && args.len() == 1
                    && self.is_strictly_affine_in_var(target, var_idx, depth + 1)
                    && no_var_in_args(args)
            }
            "lowerAscii" | "upperAscii" | "trim" => {
                target.is_present()
                    && args.is_empty()
                    && self.is_strictly_affine_in_var(target, var_idx, depth + 1)
            }
            "split" | "substring" => {
                target.is_present()
                    && matches!(self.type_of(target), CelType::String { .. })
                    && self.is_strictly_affine_in_var(target, var_idx, depth + 1)
                    && no_var_in_args(args)
            }
            "size" => {
                if target.is_present() {
                    args.is_empty()
                        && matches!(
                            self.type_of(target),
                            CelType::String { .. } | CelType::List(_)
                        )
                        && self.is_strictly_affine_in_var(target, var_idx, depth + 1)
                } else if let [arg0] = args {
                    matches!(
                        self.type_of(*arg0),
                        CelType::String { .. } | CelType::List(_)
                    ) && self.is_strictly_affine_in_var(*arg0, var_idx, depth + 1)
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn comprehension_out_size(
        &self,
        kind: CompKind,
        range_ns: NodeSize,
        iter_var_ty: &CelType,
        iter_var_ns: NodeSize,
        body: ExprId,
        body_ns: NodeSize,
    ) -> NodeSize {
        match kind {
            CompKind::Filter => {
                if range_ns.is_empty() || range_ns.size == 0 {
                    NodeSize::empty_list()
                } else {
                    let fallback_list_elem = if iter_var_ns.list_depth > 0 {
                        iter_var_ns.size
                    } else {
                        0
                    };
                    NodeSize::list(
                        range_ns.size,
                        Some(iter_var_ns.size),
                        iter_var_ns.nested_bound(iter_var_ty),
                    )
                    .with_meta(
                        promote_child_hidden_flags(iter_var_ns.hidden_obj_flags()),
                        inc_list_depth(iter_var_ns.list_depth),
                        iter_var_ns.list_depth,
                        iter_var_ns.elem_list_depth.max(iter_var_ns.deep_list_depth),
                    )
                    .with_opt_depths(
                        0,
                        iter_var_ns
                            .opt_list_depth
                            .max(iter_var_ns.nested_opt_list_depth),
                    )
                    .with_list_bounds(
                        range_ns.list_elem_max_size().or(Some(fallback_list_elem)),
                        range_ns
                            .deep_list_elem_max_size()
                            .or_else(|| iter_var_ns.nested_list_bound(iter_var_ty)),
                    )
                }
            }
            CompKind::Map | CompKind::MapFilter => {
                if range_ns.is_empty() || range_ns.size == 0 {
                    NodeSize::empty_list()
                } else {
                    let body_ty = self.type_of(body);
                    NodeSize::list(
                        range_ns.size,
                        Some(body_ns.size),
                        body_ns.nested_bound(body_ty),
                    )
                    .with_meta(
                        promote_child_hidden_flags(body_ns.hidden_obj_flags()),
                        inc_list_depth(body_ns.list_depth),
                        body_ns.list_depth,
                        body_ns.elem_list_depth.max(body_ns.deep_list_depth),
                    )
                    .with_opt_depths(0, body_ns.opt_list_depth.max(body_ns.nested_opt_list_depth))
                    .with_list_bounds(
                        Some(if body_ns.list_depth > 0 {
                            body_ns.size
                        } else {
                            0
                        }),
                        body_ns.nested_list_bound(body_ty),
                    )
                }
            }
            CompKind::All | CompKind::Exists | CompKind::ExistsOne => NodeSize::leaf(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::ObjectSchema;

    #[test]
    fn min_serialized_bytes_exact_required_and_nullable() {
        // Empty object `{}` = 2 B.
        assert_eq!(
            min_serialized_bytes(&CelType::object(ObjectSchema::new()), 0),
            2
        );

        // Single required int field `{"a":0}` = 7 B (0 commas, NOT 8 B!).
        let single_int =
            CelType::object(ObjectSchema::new().with_required_field("a", CelType::Int));
        assert_eq!(min_serialized_bytes(&single_int, 0), 7);

        // Two required int fields `{"a":0,"b":0}` = 13 B (1 comma).
        let two_ints = CelType::object(
            ObjectSchema::new()
                .with_required_field("a", CelType::Int)
                .with_required_field("b", CelType::Int),
        );
        assert_eq!(min_serialized_bytes(&two_ints, 0), 13);

        // Required nullable Timestamp (`inner = 12`) uses min(4, 12) = 4 (`{"t":null}` = 10 B).
        let mut req_nullable_ts = ObjectSchema::new().with_required_field("t", CelType::Timestamp);
        req_nullable_ts.mark_field_nullable("t");
        assert_eq!(
            min_serialized_bytes(&CelType::object(req_nullable_ts), 0),
            10
        );

        // Required nullable Int (`inner = 1`) uses min(4, 1) = 1 (`{"a":0}` = 7 B).
        let mut req_nullable_int = ObjectSchema::new().with_required_field("a", CelType::Int);
        req_nullable_int.mark_field_nullable("a");
        assert_eq!(
            min_serialized_bytes(&CelType::object(req_nullable_int), 0),
            7
        );

        // Required nullable Object with large inner required fields uses min(4, inner) = 4 (`{"o":null}` = 10 B).
        let big_inner = CelType::object(
            ObjectSchema::new()
                .with_required_field("longPropertyName", CelType::Timestamp)
                .with_nullable(true),
        );
        let req_nullable_obj =
            CelType::object(ObjectSchema::new().with_required_field("o", big_inner));
        assert_eq!(min_serialized_bytes(&req_nullable_obj, 0), 10);

        // OpenAPI JSON schema round-trip for required nullable field.
        let from_json = CelType::from_openapi_json(
            r#"{
                "type": "object",
                "required": ["ts", "n"],
                "properties": {
                    "ts": { "type": "string", "format": "date-time", "nullable": true },
                    "n": { "type": "integer", "nullable": true }
                }
            }"#,
        )
        .expect("parse schema");
        // `{"n":0,"ts":null}` = 2 + (1+1+3) + (2+4+3) + 1 comma = 17 B.
        assert_eq!(min_serialized_bytes(&from_json, 0), 17);

        // R3 P1-3: `Dyn` and depth-fallback both have 1-byte minimum (JSON `0`).
        assert_eq!(min_serialized_bytes(&CelType::Dyn, 0), 1);
        assert_eq!(min_serialized_bytes(&CelType::Dyn, 33), 1);
        let req_dyn = CelType::object(ObjectSchema::new().with_required_field("x", CelType::Dyn));
        // `{"x":0}` = 7 B (not 8 B); list element stride = 8 B -> 393,216 >= 360,000.
        assert_eq!(min_serialized_bytes(&req_dyn, 0), 7);

        // R3 P1-3: Embedded resource with zero declared fields still relies on 3 MiB cap
        // via its unshadowed implicit `metadata`/`apiVersion`/`kind` fields.
        let bare_embedded = CelType::object(ObjectSchema::new().with_embedded_resource(true));
        assert!(type_relies_on_object_size_cap(&bare_embedded, 0));
    }
}
