//! Direct zero-JSON-roundtrip CEL evaluator over [`rk_dyndoc::ValueRef`].
//!
//! Features:
//! * Zero-copy reads directly from `DynDoc` (`self` & optional `oldSelf`).
//! * CEL error-absorbing short-circuit logic (`true || err == true`, `err || true == true`,
//!   `false && err == false`, `err && false == false`, `all`, `exists`), while NEVER
//!   absorbing fatal [`CelErrorKind::CostBudgetExceeded`] or [`CelErrorKind::DepthLimitExceeded`].
//! * Deterministic runtime cost accounting via [`CostTracker`].
//! * Reusable [`EvalScratch`] eliminating steady-state heap allocations for common validation rules.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;

use rk_api_meta::{Duration, Time};
use rk_dyndoc::{DynNode, ValueRef};

use crate::ast::{
    BinaryOp, CompKind, CompKind2, Expr, ExprArena, ExprId, SELECT_OPTIONAL, SELECT_TEST_ONLY,
    TwoVarComp, UnaryOp,
};
use crate::authz::{
    AUTHORIZER_IDENT, CelAuthorizer, authz_root, authz_stage, err_no_authorizer, eval_authz_method,
};
use crate::cost::{CostTracker, MAX_K8S_OBJECT_BYTES};
use crate::error::{CelError, CelErrorKind, err_cold, err_cost_budget, err_depth_limit, err_msg1};
use crate::regex_nfa::{NfaRegex, NfaScratch};
use crate::schema::{CelListType, CelType, ObjectSchema};
use crate::stdlib::{eval_global, eval_method, eval_namespaced};
use crate::typecheck::is_builtin_namespace;
use crate::value::{
    CelTypeKind, CelValue, EvalValue, cel_cmp, cel_eq_metered, cel_eq_with_hint_metered,
    is_visible_object_entry, map_list_keys_match_metered,
};

const MAX_EVAL_DEPTH: usize = 128;

#[cfg(test)]
thread_local! {
    /// Test-only probe: nodes visited by the canonical-JSON input-size walk on this thread.
    static INPUT_WALK_NODES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Reusable scratch space for zero-allocation steady-state CEL evaluations (`AGENTS.md` §3(4)).
#[derive(Default)]
pub struct EvalScratch {
    pub(crate) regex: NfaScratch,
    pub(crate) bytes_buf: Vec<u8>,
}

const _: () = assert!(core::mem::size_of::<EvalScratch>() <= 128);

impl EvalScratch {
    /// Creates an empty reusable evaluation scratch buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears scratch buffers and shrinks oversized allocations (`> 64 KiB` rule).
    pub fn reset(&mut self) {
        self.regex.reset_if_large();
        self.bytes_buf.clear();
        if self.bytes_buf.capacity() > 64 * 1024 {
            self.bytes_buf = Vec::new();
        }
    }

    /// Current allocated capacity in bytes of the reusable base64 scratch buffer.
    #[must_use]
    pub fn bytes_buf_capacity(&self) -> usize {
        self.bytes_buf.capacity()
    }
}

/// Extra variable binding supplied alongside `self` and `oldSelf`.
#[derive(Copy, Clone, Debug)]
pub struct ExtraVar<'a> {
    /// Variable name in scope.
    pub name: &'a str,
    /// Borrowed `DynDoc` subtree bound to `name`.
    pub value: ValueRef<'a>,
    /// Runtime schema overriding the variable's compile-time declared type for
    /// value projection (e.g. per-device DRA attribute types so `version`
    /// attributes surface as `kubernetes.Semver`); `None` uses the declared type.
    pub schema: Option<&'a CelType>,
}

const _: () = assert!(core::mem::size_of::<ExtraVar<'_>>() <= 40);

/// Evaluation input bindings for [`crate::CompiledProgram::eval_with_context`].
#[derive(Copy, Clone)]
pub struct EvalContext<'a> {
    /// Required `self` object/value view.
    pub self_val: ValueRef<'a>,
    /// Optional `oldSelf` object/value view (present on `UPDATE`, `None` on `CREATE`).
    pub old_self: Option<ValueRef<'a>>,
    /// Additional named `DynDoc` variable bindings.
    pub extra_vars: &'a [ExtraVar<'a>],
    /// Runtime cost budget override (`0` means use program's default runtime budget).
    pub runtime_cost_budget: u64,
    /// Host authorizer backing the Kubernetes CEL `authorizer` library (`None` = unavailable).
    pub authorizer: Option<&'a dyn CelAuthorizer>,
}

const _: () = assert!(core::mem::size_of::<EvalContext<'_>>() <= 80);

impl<'a> EvalContext<'a> {
    /// Creates an evaluation context with `self` and optional `oldSelf`.
    #[must_use]
    pub const fn new(self_val: ValueRef<'a>, old_self: Option<ValueRef<'a>>) -> Self {
        Self {
            self_val,
            old_self,
            extra_vars: &[],
            runtime_cost_budget: 0,
            authorizer: None,
        }
    }

    /// Attaches extra named variable bindings.
    #[must_use]
    pub const fn with_extra_vars(mut self, vars: &'a [ExtraVar<'a>]) -> Self {
        self.extra_vars = vars;
        self
    }

    /// Overrides the per-evaluation runtime cost budget.
    #[must_use]
    pub const fn with_cost_budget(mut self, budget: u64) -> Self {
        self.runtime_cost_budget = budget;
        self
    }

    /// Binds the host authorizer (without one, `.check()` fails with an evaluation error
    /// "authorizer is not available in this context").
    ///
    /// When the identifier `authorizer` is not bound as a local or extra variable, it
    /// evaluates to the Kubernetes CEL authorizer object backed by `authz`.
    #[must_use]
    pub const fn with_authorizer(mut self, authz: &'a dyn CelAuthorizer) -> Self {
        self.authorizer = Some(authz);
        self
    }
}

/// Evaluation result including the produced [`EvalValue`] and exact runtime cost consumed.
#[derive(Clone, Debug, PartialEq)]
pub struct EvalOutcome {
    /// Resulting CEL value.
    pub value: EvalValue,
    /// Runtime KEP-2876 cost units charged during this evaluation.
    pub cost_used: u64,
}

const _: () = assert!(core::mem::size_of::<EvalOutcome>() <= 64);

/// Exact canonical JSON byte length of a quoted and escaped string (zero allocations).
#[inline]
fn json_escaped_str_bytes(s: &str) -> u64 {
    let mut len = (s.len() as u64).saturating_add(2);
    for &b in s.as_bytes() {
        match b {
            b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => {
                len = len.saturating_add(1);
            }
            0x00..=0x1f => {
                len = len.saturating_add(5);
            }
            _ => {}
        }
    }
    len
}

#[inline]
const fn u64_decimal_len(mut v: u64) -> u64 {
    let mut n = 1u64;
    while v >= 10 {
        v /= 10;
        n += 1;
    }
    n
}

#[inline]
const fn i64_decimal_len(v: i64) -> u64 {
    let sign = if v < 0 { 1u64 } else { 0u64 };
    sign + u64_decimal_len(v.unsigned_abs())
}

struct CountingFmtWriter {
    len: u64,
    has_dot_or_exp: bool,
}

impl std::fmt::Write for CountingFmtWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.len = self.len.saturating_add(s.len() as u64);
        if !self.has_dot_or_exp && s.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) {
            self.has_dot_or_exp = true;
        }
        Ok(())
    }
}

/// Exact canonical JSON byte length of `f64` matching `rk_dyndoc::encode::write_f64`
/// with zero heap allocations.
fn f64_canonical_json_bytes(v: f64) -> u64 {
    use std::fmt::Write as _;
    if !v.is_finite() {
        return 4; // "null"
    }
    let bits = v.to_bits();
    if bits == 0 {
        return 3; // "0.0"
    }
    if bits == (-0.0f64).to_bits() {
        return 4; // "-0.0"
    }
    let abs = v.abs();
    let use_exp = !(1e-6..1e21).contains(&abs);
    let mut cw = CountingFmtWriter {
        len: 0,
        has_dot_or_exp: false,
    };
    let res = if use_exp {
        write!(cw, "{v:e}")
    } else {
        write!(cw, "{v}")
    };
    if res.is_err() {
        return 32;
    }
    if cw.has_dot_or_exp {
        cw.len
    } else {
        cw.len.saturating_add(2)
    }
}

/// Enforces that `val`'s canonical JSON serialized byte length does not exceed `limit`
/// (3 MiB for KEP-2876 object-size bounds & input-byte conservation), with zero heap
/// allocations and immediate early exit as soon as `limit` is exceeded.
fn check_input_bytes_limit(val: ValueRef<'_>, limit: u64) -> Result<(), CelError> {
    let mut total = 0u64;
    accumulate_canonical_json_bytes(val, limit, 0, &mut total)
}

fn accumulate_canonical_json_bytes(
    val: ValueRef<'_>,
    limit: u64,
    depth: usize,
    total: &mut u64,
) -> Result<(), CelError> {
    #[cfg(test)]
    INPUT_WALK_NODES.with(|c| c.set(c.get().saturating_add(1)));
    if depth > MAX_EVAL_DEPTH {
        return Err(err_depth_limit(MAX_EVAL_DEPTH));
    }
    let add = match val.raw() {
        DynNode::Null | DynNode::Bool(true) => 4,
        DynNode::Bool(false) => 5,
        DynNode::Int(v) => i64_decimal_len(v),
        DynNode::Uint(v) => u64_decimal_len(v),
        DynNode::Float(v) => f64_canonical_json_bytes(v),
        DynNode::String(_) => json_escaped_str_bytes(val.as_str().unwrap_or("")),
        DynNode::Array(_) => {
            let n = val.len() as u64;
            let overhead = 2u64.saturating_add(n.saturating_sub(1));
            *total = total.saturating_add(overhead);
            if *total > limit {
                return Err(err_cost_budget(*total, limit));
            }
            for elem in val.array_iter() {
                accumulate_canonical_json_bytes(elem, limit, depth + 1, total)?;
            }
            return Ok(());
        }
        DynNode::Object(_) => {
            let n = val.len() as u64;
            let overhead = 2u64.saturating_add(n.saturating_sub(1));
            *total = total.saturating_add(overhead);
            if *total > limit {
                return Err(err_cost_budget(*total, limit));
            }
            for (k, v) in val.object_entries() {
                *total = total.saturating_add(json_escaped_str_bytes(k).saturating_add(1));
                if *total > limit {
                    return Err(err_cost_budget(*total, limit));
                }
                accumulate_canonical_json_bytes(v, limit, depth + 1, total)?;
            }
            return Ok(());
        }
    };
    *total = total.saturating_add(add);
    if *total > limit {
        return Err(err_cost_budget(*total, limit));
    }
    Ok(())
}

/// `true` if `a` and `b` are the very same node of the very same borrowed [`rk_dyndoc::DynDoc`].
#[inline]
fn same_value_ref(a: ValueRef<'_>, b: ValueRef<'_>) -> bool {
    core::ptr::eq(a.doc(), b.doc()) && a.node_id() == b.node_id()
}

/// Enforces the 3 MiB canonical-JSON bound on every evaluation input in binding order
/// (`self`, `oldSelf`, then each extra variable), returning the first failure.
///
/// The bound is a pure function of the (immutably borrowed) node, so an input that is the
/// very same node as an input already checked in this call (e.g. the ValidatingAdmissionPolicy
/// `object` variable aliasing `self`) is skipped: it passed, or this call already returned.
/// Outcomes and error messages are identical to checking every binding.
pub(crate) fn check_eval_inputs(ctx: &EvalContext<'_>) -> Result<(), CelError> {
    check_input_bytes_limit(ctx.self_val, MAX_K8S_OBJECT_BYTES)?;
    if let Some(old) = ctx.old_self {
        if !same_value_ref(old, ctx.self_val) {
            check_input_bytes_limit(old, MAX_K8S_OBJECT_BYTES)?;
        }
    }
    for (i, extra) in ctx.extra_vars.iter().enumerate() {
        let v = extra.value;
        let seen = same_value_ref(v, ctx.self_val)
            || ctx.old_self.is_some_and(|old| same_value_ref(v, old))
            || ctx
                .extra_vars
                .get(..i)
                .is_some_and(|prev| prev.iter().any(|p| same_value_ref(v, p.value)));
        if !seen {
            check_input_bytes_limit(v, MAX_K8S_OBJECT_BYTES)?;
        }
    }
    Ok(())
}

/// Evaluates `arena` against `ctx`, threading an explicit [`CostTracker`] so consumed
/// cost is preserved on BOTH `Ok` and `Err` outcomes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_with_cost<'a>(
    arena: &'a ExprArena,
    node_types: &'a [CelType],
    compiled_regexes: &'a [(ExprId, NfaRegex)],
    optional_old_self: bool,
    enforce_input_byte_limit: bool,
    ctx: &EvalContext<'a>,
    cost: &mut CostTracker,
    scratch: &mut EvalScratch,
) -> Result<CelValue<'a>, CelError> {
    if enforce_input_byte_limit {
        check_eval_inputs(ctx)?;
    }
    scratch.bytes_buf.clear();
    let mut ev = Evaluator {
        arena,
        node_types,
        compiled_regexes,
        optional_old_self,
        ctx: *ctx,
        cost,
        scratch,
        depth: 0,
        locals: [const { None }; MAX_LOCAL_SCOPES],
        local_len: 0,
        active_local: NO_LOCAL_SCOPE,
    };
    ev.eval(arena.root)
}

const MAX_LOCAL_SCOPES: usize = 32;
const NO_LOCAL_SCOPE: usize = usize::MAX;

struct LocalSlot<'a> {
    var_idx: u32,
    prev: usize,
    binding: LocalBinding<'a>,
}

enum LocalBinding<'a> {
    Value(CelValue<'a>),
    Lazy {
        init: ExprId,
        env_head: usize,
        cached: Option<Result<CelValue<'a>, CelError>>,
    },
}

fn detach_scratch_bytes(val: &mut CelValue<'_>, buf: &[u8]) {
    match val {
        CelValue::ScratchBytes(start, len) => {
            let bytes = if *len == 0 {
                Vec::new()
            } else {
                buf.get(*start..start.saturating_add(*len))
                    .unwrap_or(&[])
                    .to_vec()
            };
            *val = CelValue::OwnedBytes(bytes);
        }
        CelValue::List(items) => {
            for item in items {
                detach_scratch_bytes(item, buf);
            }
        }
        CelValue::Map(entries) => {
            for (k, v) in entries {
                detach_scratch_bytes(k, buf);
                detach_scratch_bytes(v, buf);
            }
        }
        CelValue::Optional(Some(inner)) => detach_scratch_bytes(inner, buf),
        _ => {}
    }
}

struct Evaluator<'a, 'c, 's> {
    arena: &'a ExprArena,
    node_types: &'a [CelType],
    compiled_regexes: &'a [(ExprId, NfaRegex)],
    optional_old_self: bool,
    ctx: EvalContext<'a>,
    cost: &'c mut CostTracker,
    scratch: &'s mut EvalScratch,
    depth: usize,
    locals: [Option<LocalSlot<'a>>; MAX_LOCAL_SCOPES],
    local_len: usize,
    active_local: usize,
}

impl<'a> Evaluator<'a, '_, '_> {
    #[inline]
    fn node_type(&self, id: ExprId) -> Option<&'a CelType> {
        self.node_types.get(id.as_usize())
    }
    fn find_precompiled_regex(&self, call_id: ExprId) -> Option<&'a NfaRegex> {
        for (cid, re) in self.compiled_regexes {
            if *cid == call_id {
                return Some(re);
            }
        }
        None
    }

    fn push_local(&mut self, var_idx: u32, val: CelValue<'a>) -> Result<(), CelError> {
        let idx = self.local_len;
        let Some(slot) = self.locals.get_mut(idx) else {
            return Err(err_depth_limit(MAX_LOCAL_SCOPES));
        };
        *slot = Some(LocalSlot {
            var_idx,
            prev: self.active_local,
            binding: LocalBinding::Value(val),
        });
        self.active_local = idx;
        self.local_len += 1;
        Ok(())
    }

    fn push_lazy_local(&mut self, var_idx: u32, init: ExprId) -> Result<(), CelError> {
        let idx = self.local_len;
        let Some(slot) = self.locals.get_mut(idx) else {
            return Err(err_depth_limit(MAX_LOCAL_SCOPES));
        };
        let env_head = self.active_local;
        *slot = Some(LocalSlot {
            var_idx,
            prev: env_head,
            binding: LocalBinding::Lazy {
                init,
                env_head,
                cached: None,
            },
        });
        self.active_local = idx;
        self.local_len += 1;
        Ok(())
    }

    fn pop_local(&mut self) {
        if self.local_len > 0 {
            self.local_len -= 1;
            if let Some(slot) = self.locals.get_mut(self.local_len).and_then(Option::take) {
                self.active_local = slot.prev;
            }
        }
    }

    fn has_local(&self, var_idx: u32) -> bool {
        let mut cur = self.active_local;
        while cur != NO_LOCAL_SCOPE {
            let Some(Some(slot)) = self.locals.get(cur) else {
                break;
            };
            if slot.var_idx == var_idx {
                return true;
            }
            cur = slot.prev;
        }
        false
    }

    fn eval_local(&mut self, var_idx: u32) -> Result<Option<CelValue<'a>>, CelError> {
        let mut cur = self.active_local;
        while cur != NO_LOCAL_SCOPE {
            let Some(Some(slot)) = self.locals.get(cur) else {
                break;
            };
            if slot.var_idx == var_idx {
                match &slot.binding {
                    LocalBinding::Value(v) => return Ok(Some(v.clone())),
                    LocalBinding::Lazy {
                        cached: Some(res), ..
                    } => return res.clone().map(Some),
                    LocalBinding::Lazy {
                        init,
                        env_head,
                        cached: None,
                    } => {
                        let init_expr = *init;
                        let saved_active = self.active_local;
                        self.active_local = *env_head;
                        let eval_res = self.eval(init_expr);
                        self.active_local = saved_active;
                        let cached_res = match eval_res {
                            Ok(mut v) => {
                                detach_scratch_bytes(&mut v, &self.scratch.bytes_buf);
                                Ok(v)
                            }
                            Err(e) => Err(e),
                        };
                        if let Some(Some(LocalSlot {
                            binding: LocalBinding::Lazy { cached, .. },
                            ..
                        })) = self.locals.get_mut(cur)
                        {
                            *cached = Some(cached_res.clone());
                        }
                        return cached_res.map(Some);
                    }
                }
            }
            cur = slot.prev;
        }
        Ok(None)
    }

    fn eval(&mut self, id: ExprId) -> Result<CelValue<'a>, CelError> {
        self.depth += 1;
        if self.depth > MAX_EVAL_DEPTH {
            self.depth -= 1;
            return Err(err_depth_limit(MAX_EVAL_DEPTH));
        }
        let res = self.eval_inner(id);
        self.depth -= 1;
        res
    }

    fn eval_inner(&mut self, id: ExprId) -> Result<CelValue<'a>, CelError> {
        let Some(expr) = self.arena.node(id) else {
            return Err(err_cold(CelErrorKind::RuntimeError, "invalid AST node id"));
        };
        match expr {
            Expr::Null => Ok(CelValue::Null),
            Expr::Bool(b) => Ok(CelValue::Bool(b)),
            Expr::Int(i) => Ok(CelValue::Int(i)),
            Expr::Uint(u) => Ok(CelValue::Uint(u)),
            Expr::Double(d) => Ok(CelValue::Double(d)),
            Expr::StringLit(idx) => Ok(CelValue::Str(self.arena.str_at(idx))),
            Expr::BytesLit(idx) => Ok(CelValue::Bytes(self.arena.bytes_at(idx))),
            Expr::Ident(idx) => self.eval_ident(id, idx),
            Expr::List { start, len } => self.eval_list_lit(start, len),
            Expr::Map { start, len } => self.eval_map_lit(start, len),
            Expr::Unary { op, operand } => self.eval_unary(op, operand),
            Expr::Binary { op, lhs, rhs } => self.eval_binary(id, op, lhs, rhs),
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => self.eval_ternary(cond, then_br, else_br),
            Expr::Select {
                operand,
                field,
                flags,
            } => self.eval_select(id, operand, field, flags),
            Expr::Index {
                operand,
                index,
                optional,
            } => self.eval_index(id, operand, index, optional),
            Expr::Call {
                target,
                func,
                args_start,
                args_len,
            } => self.eval_call(id, target, func, args_start, args_len),
            Expr::Comprehension {
                iter_range,
                iter_var,
                kind,
                filter,
                body,
            } => self.eval_comprehension(iter_range, iter_var, kind, filter, body),
            Expr::Comprehension2(idx) => {
                let comp = self.arena.two_var_comp(idx).ok_or_else(|| {
                    err_cold(
                        CelErrorKind::RuntimeError,
                        "invalid two-var comprehension id",
                    )
                })?;
                self.eval_comprehension2(comp)
            }
            Expr::Bind { var, init, body } => self.eval_bind(var, init, body),
        }
    }

    fn eval_bind(
        &mut self,
        var: u32,
        init: ExprId,
        body: ExprId,
    ) -> Result<CelValue<'a>, CelError> {
        self.push_lazy_local(var, init)?;
        let res = self.eval(body);
        self.pop_local();
        res
    }

    fn eval_ident(&mut self, id: ExprId, idx: u32) -> Result<CelValue<'a>, CelError> {
        self.cost.charge(1)?;
        if let Some(v) = self.eval_local(idx)? {
            return Ok(v);
        }
        let name = self.arena.str_at(idx);
        let schema_ty = self.node_type(id);
        if name == "self" {
            return CelValue::from_doc_typed_scratch(
                self.ctx.self_val,
                schema_ty,
                &mut self.scratch.bytes_buf,
            );
        }
        if name == "oldSelf" {
            if self.optional_old_self {
                let inner_ty = match schema_ty {
                    Some(CelType::Optional(inner)) => Some(inner.as_ref()),
                    other => other,
                };
                return match self.ctx.old_self {
                    Some(v) => Ok(CelValue::Optional(Some(Box::new(
                        CelValue::from_doc_typed_scratch(v, inner_ty, &mut self.scratch.bytes_buf)?,
                    )))),
                    None => Ok(CelValue::Optional(None)),
                };
            }
            return match self.ctx.old_self {
                Some(v) => {
                    CelValue::from_doc_typed_scratch(v, schema_ty, &mut self.scratch.bytes_buf)
                }
                None => Err(err_cold(
                    CelErrorKind::UnknownIdentifier,
                    "oldSelf is not bound in this evaluation context",
                )),
            };
        }
        for var in self.ctx.extra_vars {
            if var.name == name {
                return CelValue::from_doc_typed_scratch(
                    var.value,
                    var.schema.or(schema_ty),
                    &mut self.scratch.bytes_buf,
                );
            }
        }
        if name == AUTHORIZER_IDENT {
            return if self.ctx.authorizer.is_some() {
                Ok(authz_root())
            } else {
                Err(err_no_authorizer())
            };
        }
        if let Some(tk) = CelTypeKind::from_ident(name) {
            return Ok(CelValue::TypeVal(tk));
        }
        Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unbound identifier",
            name,
        ))
    }

    fn eval_list_lit(&mut self, start: u32, len: u32) -> Result<CelValue<'a>, CelError> {
        self.cost.charge(10)?;
        let elem_ids = self.arena.arg_slice(start, len);
        let mut out = Vec::with_capacity(elem_ids.len());
        for &eid in elem_ids {
            out.push(self.eval(eid)?);
        }
        Ok(CelValue::List(out))
    }

    fn eval_map_lit(&mut self, start: u32, len: u32) -> Result<CelValue<'a>, CelError> {
        self.cost.charge(30)?;
        let entries = self.arena.map_slice(start, len);
        let mut out: Vec<(CelValue<'a>, CelValue<'a>)> = Vec::with_capacity(entries.len());
        for entry in entries {
            let k = self.eval(entry.key)?;
            if !is_valid_map_key(&k) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "map keys must be int, uint, bool, or string",
                ));
            }
            let v = self.eval(entry.value)?;
            let Self { scratch, cost, .. } = self;
            for (ek, _) in &out {
                cost.charge(1)?;
                if cel_eq_metered(ek, &k, &mut scratch.bytes_buf, cost)? {
                    return Err(err_cold(
                        CelErrorKind::RuntimeError,
                        "duplicate key in CEL map literal",
                    ));
                }
            }
            out.push((k, v));
        }
        Ok(CelValue::Map(out))
    }

    fn eval_unary(&mut self, op: UnaryOp, operand: ExprId) -> Result<CelValue<'a>, CelError> {
        let bytes_mark = self.scratch.bytes_buf.len();
        let v = self.eval(operand);
        self.scratch.bytes_buf.truncate(bytes_mark);
        let v = v?;
        self.cost.charge(1)?;
        match op {
            UnaryOp::Not => match v {
                CelValue::Bool(b) => Ok(CelValue::Bool(!b)),
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "operator '!' requires bool",
                )),
            },
            UnaryOp::Neg => match v {
                CelValue::Int(i) => i
                    .checked_neg()
                    .map(CelValue::Int)
                    .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "unary '-' overflow")),
                CelValue::Double(d) => Ok(CelValue::Double(-d)),
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "unary '-' requires int or double",
                )),
            },
        }
    }

    fn eval_binary(
        &mut self,
        id: ExprId,
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
    ) -> Result<CelValue<'a>, CelError> {
        // Error-absorbing CEL short-circuit evaluation for `||` and `&&`.
        if op == BinaryOp::Or {
            return self.eval_or(lhs, rhs);
        }
        if op == BinaryOp::And {
            return self.eval_and(lhs, rhs);
        }

        let bytes_mark = self.scratch.bytes_buf.len();
        match self.eval_binary_strict(id, op, lhs, rhs) {
            Ok(mut val) => {
                compact_scratch_bytes(&mut val, bytes_mark, &mut self.scratch.bytes_buf);
                Ok(val)
            }
            Err(e) => {
                self.scratch.bytes_buf.truncate(bytes_mark);
                Err(e)
            }
        }
    }

    fn eval_binary_strict(
        &mut self,
        id: ExprId,
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
    ) -> Result<CelValue<'a>, CelError> {
        let lv = self.eval(lhs)?;
        let rv = self.eval(rhs)?;
        self.cost.charge(1)?;
        match op {
            BinaryOp::Eq | BinaryOp::Ne => {
                let eq = cel_eq_with_hint_metered(
                    &lv,
                    &rv,
                    self.node_type(lhs),
                    self.node_type(rhs),
                    &mut self.scratch.bytes_buf,
                    self.cost,
                )?;
                Ok(CelValue::Bool(if op == BinaryOp::Eq { eq } else { !eq }))
            }
            BinaryOp::Lt => Ok(CelValue::Bool(
                cel_cmp(&lv, &rv, &self.scratch.bytes_buf)? == Ordering::Less,
            )),
            BinaryOp::Le => Ok(CelValue::Bool(
                cel_cmp(&lv, &rv, &self.scratch.bytes_buf)? != Ordering::Greater,
            )),
            BinaryOp::Gt => Ok(CelValue::Bool(
                cel_cmp(&lv, &rv, &self.scratch.bytes_buf)? == Ordering::Greater,
            )),
            BinaryOp::Ge => Ok(CelValue::Bool(
                cel_cmp(&lv, &rv, &self.scratch.bytes_buf)? != Ordering::Less,
            )),
            BinaryOp::In => self.eval_in(&lv, &rv),
            BinaryOp::Add => self.eval_add(&lv, &rv, self.node_type(id)),
            BinaryOp::Sub => eval_sub(&lv, &rv),
            BinaryOp::Mul => eval_mul(&lv, &rv),
            BinaryOp::Div => eval_div(&lv, &rv),
            BinaryOp::Rem => eval_rem(&lv, &rv),
            BinaryOp::Or | BinaryOp::And => Ok(CelValue::Bool(false)),
        }
    }

    fn eval_or(&mut self, lhs: ExprId, rhs: ExprId) -> Result<CelValue<'a>, CelError> {
        self.cost.charge(1)?;
        let bytes_mark = self.scratch.bytes_buf.len();
        let lres = self.eval(lhs);
        self.scratch.bytes_buf.truncate(bytes_mark);
        let res = match lres {
            Ok(CelValue::Bool(true)) => Ok(CelValue::Bool(true)),
            Ok(CelValue::Bool(false)) => {
                let rv = self.eval(rhs)?;
                match rv {
                    CelValue::Bool(b) => Ok(CelValue::Bool(b)),
                    _ => Err(err_cold(CelErrorKind::TypeError, "'||' requires bool")),
                }
            }
            Ok(_) => match self.eval(rhs) {
                Ok(CelValue::Bool(true)) => Ok(CelValue::Bool(true)),
                Err(e2) if e2.is_fatal() => Err(e2),
                _ => Err(err_cold(CelErrorKind::TypeError, "'||' requires bool")),
            },
            Err(e1) if e1.is_fatal() => Err(e1),
            Err(e1) => match self.eval(rhs) {
                Ok(CelValue::Bool(true)) => Ok(CelValue::Bool(true)),
                Err(e2) if e2.is_fatal() => Err(e2),
                _ => Err(e1),
            },
        };
        self.scratch.bytes_buf.truncate(bytes_mark);
        res
    }

    fn eval_and(&mut self, lhs: ExprId, rhs: ExprId) -> Result<CelValue<'a>, CelError> {
        self.cost.charge(1)?;
        let bytes_mark = self.scratch.bytes_buf.len();
        let lres = self.eval(lhs);
        self.scratch.bytes_buf.truncate(bytes_mark);
        let res = match lres {
            Ok(CelValue::Bool(false)) => Ok(CelValue::Bool(false)),
            Ok(CelValue::Bool(true)) => {
                let rv = self.eval(rhs)?;
                match rv {
                    CelValue::Bool(b) => Ok(CelValue::Bool(b)),
                    _ => Err(err_cold(CelErrorKind::TypeError, "'&&' requires bool")),
                }
            }
            Ok(_) => match self.eval(rhs) {
                Ok(CelValue::Bool(false)) => Ok(CelValue::Bool(false)),
                Err(e2) if e2.is_fatal() => Err(e2),
                _ => Err(err_cold(CelErrorKind::TypeError, "'&&' requires bool")),
            },
            Err(e1) if e1.is_fatal() => Err(e1),
            Err(e1) => match self.eval(rhs) {
                Ok(CelValue::Bool(false)) => Ok(CelValue::Bool(false)),
                Err(e2) if e2.is_fatal() => Err(e2),
                _ => Err(e1),
            },
        };
        self.scratch.bytes_buf.truncate(bytes_mark);
        res
    }

    fn eval_ternary(
        &mut self,
        cond: ExprId,
        then_br: ExprId,
        else_br: ExprId,
    ) -> Result<CelValue<'a>, CelError> {
        self.cost.charge(1)?;
        let bytes_mark = self.scratch.bytes_buf.len();
        let cv = self.eval(cond);
        self.scratch.bytes_buf.truncate(bytes_mark);
        match cv? {
            CelValue::Bool(true) => self.eval(then_br),
            CelValue::Bool(false) => self.eval(else_br),
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "ternary condition must evaluate to bool",
            )),
        }
    }

    fn eval_in(
        &mut self,
        needle: &CelValue<'a>,
        haystack: &CelValue<'a>,
    ) -> Result<CelValue<'a>, CelError> {
        let Self { scratch, cost, .. } = self;
        let bytes_buf = &mut scratch.bytes_buf;
        match haystack {
            CelValue::List(items) => {
                for item in items {
                    cost.charge(1)?;
                    if cel_eq_metered(needle, item, bytes_buf, cost)? {
                        return Ok(CelValue::Bool(true));
                    }
                }
                Ok(CelValue::Bool(false))
            }
            CelValue::Map(entries) => {
                for (k, _) in entries {
                    cost.charge(1)?;
                    if cel_eq_metered(needle, k, bytes_buf, cost)? {
                        return Ok(CelValue::Bool(true));
                    }
                }
                Ok(CelValue::Bool(false))
            }
            CelValue::DocRef(v, ty) => match v.raw() {
                DynNode::Array(_) => {
                    let elem_ty = match ty {
                        Some(CelType::List(ls)) => Some(&ls.elem),
                        _ => None,
                    };
                    for elem in v.array_iter() {
                        cost.charge(1)?;
                        let mark = bytes_buf.len();
                        let projected = CelValue::from_doc_typed_scratch(elem, elem_ty, bytes_buf)?;
                        let eq = cel_eq_metered(needle, &projected, bytes_buf, cost);
                        bytes_buf.truncate(mark);
                        if eq? {
                            return Ok(CelValue::Bool(true));
                        }
                    }
                    Ok(CelValue::Bool(false))
                }
                DynNode::Object(_) => {
                    cost.charge(1)?;
                    let Some(k) = needle.as_str() else {
                        return Ok(CelValue::Bool(false));
                    };
                    let mark = bytes_buf.len();
                    let found = select_field_opt(haystack, k, None, false, bytes_buf, cost);
                    bytes_buf.truncate(mark);
                    Ok(CelValue::Bool(found?.is_some()))
                }
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "'in' right-hand side must be list, map, or object",
                )),
            },
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "'in' right-hand side must be list, map, or object",
            )),
        }
    }

    fn eval_add(
        &mut self,
        lv: &CelValue<'a>,
        rv: &CelValue<'a>,
        result_ty: Option<&'a CelType>,
    ) -> Result<CelValue<'a>, CelError> {
        match (lv, rv) {
            (CelValue::Int(a), CelValue::Int(b)) => a
                .checked_add(*b)
                .map(CelValue::Int)
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "int addition overflow")),
            (CelValue::Uint(a), CelValue::Uint(b)) => a
                .checked_add(*b)
                .map(CelValue::Uint)
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "uint addition overflow")),
            (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(*a + *b)),
            (
                CelValue::Str(_) | CelValue::OwnedStr(_),
                CelValue::Str(_) | CelValue::OwnedStr(_),
            ) => {
                let a = lv.as_str().unwrap_or("");
                let b = rv.as_str().unwrap_or("");
                self.cost.charge(((a.len() + b.len()) as u64 / 10).max(1))?;
                let mut s = String::with_capacity(a.len().saturating_add(b.len()));
                s.push_str(a);
                s.push_str(b);
                Ok(CelValue::OwnedStr(s))
            }
            (
                CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _),
                CelValue::Bytes(_) | CelValue::OwnedBytes(_) | CelValue::ScratchBytes(_, _),
            ) => {
                let a = lv.as_bytes(&self.scratch.bytes_buf).unwrap_or(&[]);
                let b = rv.as_bytes(&self.scratch.bytes_buf).unwrap_or(&[]);
                self.cost.charge(((a.len() + b.len()) as u64 / 10).max(1))?;
                let mut out = Vec::with_capacity(a.len().saturating_add(b.len()));
                out.extend_from_slice(a);
                out.extend_from_slice(b);
                Ok(CelValue::OwnedBytes(out))
            }
            (CelValue::Duration(a), CelValue::Duration(b)) => a
                .as_nanos()
                .checked_add(b.as_nanos())
                .map(|n| CelValue::Duration(Duration::from_nanos(n)))
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "duration overflow")),
            (CelValue::Timestamp(t), CelValue::Duration(d))
            | (CelValue::Duration(d), CelValue::Timestamp(t)) => {
                Ok(CelValue::Timestamp(add_time_duration(*t, *d)?))
            }
            (a, b) if is_list_val(a) && is_list_val(b) => self.eval_list_add(a, b, result_ty),
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "incompatible types for '+'",
            )),
        }
    }

    fn eval_list_add(
        &mut self,
        a: &CelValue<'a>,
        b: &CelValue<'a>,
        result_ty: Option<&'a CelType>,
    ) -> Result<CelValue<'a>, CelError> {
        let list_schema = match (a, b, result_ty) {
            (CelValue::DocRef(_, Some(CelType::List(ls))), _, _)
            | (_, CelValue::DocRef(_, Some(CelType::List(ls))), _)
            | (_, _, Some(CelType::List(ls)))
                if ls.list_type != CelListType::Atomic =>
            {
                Some(ls.as_ref())
            }
            _ => None,
        };

        let Self { scratch, cost, .. } = self;
        let bytes_buf = &mut scratch.bytes_buf;
        let mut left = Vec::new();
        append_list_items(a, &mut left, bytes_buf, cost)?;
        let mut right = Vec::new();
        append_list_items(b, &mut right, bytes_buf, cost)?;

        match list_schema.map(|ls| (ls.list_type, ls.map_keys())) {
            Some((CelListType::Set, _)) => {
                let mut out: Vec<CelValue<'a>> = Vec::with_capacity(left.len() + right.len());
                for item in left.into_iter().chain(right) {
                    let mut dup = false;
                    for existing in &out {
                        cost.charge(1)?;
                        if cel_eq_metered(existing, &item, bytes_buf, cost)? {
                            dup = true;
                            break;
                        }
                    }
                    if !dup {
                        out.push(item);
                    }
                }
                cost.charge((out.len() as u64).max(1))?;
                Ok(CelValue::List(out))
            }
            Some((CelListType::Map, keys)) if !keys.is_empty() => {
                // Upstream Kubernetes map-list `+`: preserve positions of keys in `lhs`,
                // overwrite matching keys with `rhs` values, and append new keys from `rhs`.
                let mut out = left;
                for item in right {
                    let mut overwritten = false;
                    for slot in &mut out {
                        cost.charge(1)?;
                        if map_list_keys_match_metered(slot, &item, keys, bytes_buf, cost)? {
                            *slot = item.clone();
                            overwritten = true;
                            break;
                        }
                    }
                    if !overwritten {
                        out.push(item);
                    }
                }
                cost.charge((out.len() as u64).max(1))?;
                Ok(CelValue::List(out))
            }
            _ => {
                left.extend(right);
                cost.charge((left.len() as u64).max(1))?;
                Ok(CelValue::List(left))
            }
        }
    }

    fn eval_select(
        &mut self,
        id: ExprId,
        operand: ExprId,
        field_idx: u32,
        flags: u8,
    ) -> Result<CelValue<'a>, CelError> {
        let test_only = (flags & SELECT_TEST_ONLY) != 0;
        let bytes_mark = self.scratch.bytes_buf.len();
        let res = self.eval_select_inner(id, operand, field_idx, flags);
        if test_only {
            self.scratch.bytes_buf.truncate(bytes_mark);
            return res;
        }
        match res {
            Ok(mut val) => {
                compact_scratch_bytes(&mut val, bytes_mark, &mut self.scratch.bytes_buf);
                Ok(val)
            }
            Err(e) => {
                self.scratch.bytes_buf.truncate(bytes_mark);
                Err(e)
            }
        }
    }

    fn eval_select_inner(
        &mut self,
        id: ExprId,
        operand: ExprId,
        field_idx: u32,
        flags: u8,
    ) -> Result<CelValue<'a>, CelError> {
        let target = self.eval(operand)?;
        self.cost.charge(1)?;
        let field = self.arena.str_at(field_idx);
        let test_only = (flags & SELECT_TEST_ONLY) != 0;
        let optional = (flags & SELECT_OPTIONAL) != 0;
        let result_ty = match self.node_type(id) {
            Some(CelType::Optional(inner)) => Some(inner.as_ref()),
            other if !test_only => other,
            _ => None,
        };

        if let CelValue::Optional(opt) = target {
            let Some(inner) = opt else {
                return if test_only {
                    Ok(CelValue::Bool(false))
                } else {
                    Ok(CelValue::Optional(None))
                };
            };
            let found = select_field_opt(
                &inner,
                field,
                result_ty,
                true,
                &mut self.scratch.bytes_buf,
                self.cost,
            )?;
            return if test_only {
                Ok(CelValue::Bool(found.is_some()))
            } else {
                Ok(CelValue::Optional(found.map(Box::new)))
            };
        }

        // The default-empty-map fallback applies to presence tests as well:
        // the Kubernetes DRA mapper's `Find` reports an absent domain as an
        // empty map with `found = true`, and cel-go's presence qualifier
        // (`has(m.key)`) is answered from that same `Find`. Only the `in`
        // operator (`Contains`) reports actual membership (see `eval_in`).
        let found = select_field_opt(
            &target,
            field,
            result_ty,
            true,
            &mut self.scratch.bytes_buf,
            self.cost,
        )?;
        if test_only {
            Ok(CelValue::Bool(found.is_some()))
        } else if optional {
            Ok(CelValue::Optional(found.map(Box::new)))
        } else {
            found.ok_or_else(|| err_msg1(CelErrorKind::UnknownField, "no such field", field))
        }
    }

    fn eval_index(
        &mut self,
        id: ExprId,
        operand: ExprId,
        index: ExprId,
        optional: bool,
    ) -> Result<CelValue<'a>, CelError> {
        let bytes_mark = self.scratch.bytes_buf.len();
        match self.eval_index_inner(id, operand, index, optional) {
            Ok(mut val) => {
                compact_scratch_bytes(&mut val, bytes_mark, &mut self.scratch.bytes_buf);
                Ok(val)
            }
            Err(e) => {
                self.scratch.bytes_buf.truncate(bytes_mark);
                Err(e)
            }
        }
    }

    fn eval_index_inner(
        &mut self,
        id: ExprId,
        operand: ExprId,
        index: ExprId,
        optional: bool,
    ) -> Result<CelValue<'a>, CelError> {
        let target = self.eval(operand)?;
        let idx = self.eval(index)?;
        self.cost.charge(1)?;
        let result_ty = match self.node_type(id) {
            Some(CelType::Optional(inner)) => Some(inner.as_ref()),
            other => other,
        };

        if let CelValue::Optional(opt) = target {
            let Some(inner) = opt else {
                return Ok(CelValue::Optional(None));
            };
            let found = index_value_opt(
                &inner,
                &idx,
                result_ty,
                &mut self.scratch.bytes_buf,
                self.cost,
            )?;
            return Ok(CelValue::Optional(found.map(Box::new)));
        }

        let found = index_value_opt(
            &target,
            &idx,
            result_ty,
            &mut self.scratch.bytes_buf,
            self.cost,
        )?;
        if optional {
            Ok(CelValue::Optional(found.map(Box::new)))
        } else {
            found.ok_or_else(|| err_cold(CelErrorKind::IndexOutOfBounds, "index/key not found"))
        }
    }

    fn eval_call(
        &mut self,
        call_id: ExprId,
        target: ExprId,
        func_idx: u32,
        args_start: u32,
        args_len: u32,
    ) -> Result<CelValue<'a>, CelError> {
        let bytes_mark = self.scratch.bytes_buf.len();
        match self.eval_call_inner(call_id, target, func_idx, args_start, args_len) {
            Ok(mut val) => {
                compact_scratch_bytes(&mut val, bytes_mark, &mut self.scratch.bytes_buf);
                Ok(val)
            }
            Err(e) => {
                self.scratch.bytes_buf.truncate(bytes_mark);
                Err(e)
            }
        }
    }

    fn eval_call_inner(
        &mut self,
        call_id: ExprId,
        target: ExprId,
        func_idx: u32,
        args_start: u32,
        args_len: u32,
    ) -> Result<CelValue<'a>, CelError> {
        let func = self.arena.str_at(func_idx);
        let arg_ids = self.arena.arg_slice(args_start, args_len);
        let precompiled_re = self.find_precompiled_regex(call_id);

        // Zero-allocation streaming count for `size(xs.map(...))` / `size(xs.filter(...))`
        // (and `.size()` method form): executes the exact same per-item evaluation, cost
        // charging, error propagation, and `compact_scratch_bytes` reclamation without
        // allocating a throwaway `Vec<CelValue>`.
        if func == "size" {
            let size_arg = if target.is_present() && arg_ids.is_empty() {
                Some(target)
            } else if !target.is_present() && arg_ids.len() == 1 {
                arg_ids.first().copied()
            } else {
                None
            };
            if let Some(comp_id) = size_arg {
                if let Some(Expr::Comprehension {
                    iter_range,
                    iter_var,
                    kind: kind @ (CompKind::Filter | CompKind::Map | CompKind::MapFilter),
                    filter,
                    body,
                }) = self.arena.node(comp_id)
                {
                    self.depth += 1;
                    if self.depth > MAX_EVAL_DEPTH {
                        self.depth -= 1;
                        return Err(err_depth_limit(MAX_EVAL_DEPTH));
                    }
                    let count_res =
                        self.eval_comprehension_count(iter_range, iter_var, kind, filter, body);
                    self.depth -= 1;
                    let count = count_res?;
                    self.cost.charge(1)?;
                    let count_i64 = i64::try_from(count).map_err(|_err| {
                        err_cold(CelErrorKind::IntegerOverflow, "size() exceeds i64::MAX")
                    })?;
                    return Ok(CelValue::Int(count_i64));
                }
            }
        }

        if target.is_present() {
            if let Some(Expr::Ident(ns_idx)) = self.arena.node(target) {
                let ns = self.arena.str_at(ns_idx);
                if is_builtin_namespace(ns) && !self.is_bound_var(ns_idx, ns) {
                    return self.with_eval_args(arg_ids, |args, cost, scratch| {
                        eval_namespaced(ns, func, args, precompiled_re, scratch, cost)
                    });
                }
            }
            let recv = self.eval(target)?;
            if let Some(stage) = authz_stage(&recv) {
                let authz = self.ctx.authorizer;
                return self.with_eval_args(arg_ids, |args, cost, _scratch| {
                    eval_authz_method(stage, &recv, func, args, authz, cost)
                });
            }
            // Short-circuit `opt.orValue(expr)` and `opt.or(expr)` when `opt` has a value!
            if let CelValue::Optional(Some(inner)) = &recv {
                if func == "orValue" {
                    self.cost.charge(1)?;
                    return Ok(inner.as_ref().clone());
                }
                if func == "or" {
                    self.cost.charge(1)?;
                    return Ok(recv);
                }
            }
            return self.with_eval_args(arg_ids, |args, cost, scratch| {
                eval_method(&recv, func, args, precompiled_re, scratch, cost)
            });
        }

        self.with_eval_args(arg_ids, |args, cost, scratch| {
            eval_global(func, args, precompiled_re, scratch, cost)
        })
    }

    fn is_bound_var(&self, idx: u32, name: &str) -> bool {
        if self.has_local(idx) {
            return true;
        }
        self.ctx.extra_vars.iter().any(|v| v.name == name)
    }

    fn with_eval_args<F>(&mut self, arg_ids: &[ExprId], f: F) -> Result<CelValue<'a>, CelError>
    where
        F: FnOnce(
            &[CelValue<'a>],
            &mut CostTracker,
            &mut EvalScratch,
        ) -> Result<CelValue<'a>, CelError>,
    {
        if arg_ids.len() <= 4 {
            let mut buf: [CelValue<'a>; 4] = [
                CelValue::Null,
                CelValue::Null,
                CelValue::Null,
                CelValue::Null,
            ];
            for (slot, &aid) in buf.iter_mut().zip(arg_ids.iter()) {
                *slot = self.eval(aid)?;
            }
            let slice = buf.get(..arg_ids.len()).unwrap_or(&[]);
            f(slice, self.cost, self.scratch)
        } else {
            let mut args = Vec::with_capacity(arg_ids.len());
            for &aid in arg_ids {
                args.push(self.eval(aid)?);
            }
            f(&args, self.cost, self.scratch)
        }
    }

    fn eval_comprehension_count(
        &mut self,
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<usize, CelError> {
        let comp_mark = self.scratch.bytes_buf.len();
        let res = self.eval_comprehension_count_inner(iter_range, iter_var, kind, filter, body);
        self.scratch.bytes_buf.truncate(comp_mark);
        res
    }

    fn eval_comprehension_count_inner(
        &mut self,
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<usize, CelError> {
        let range_val = self.eval(iter_range)?;
        match range_val {
            CelValue::DocRef(v, ty) => match v.raw() {
                DynNode::Array(_) => {
                    let elem_ty = match ty {
                        Some(CelType::List(ls)) => Some(&ls.elem),
                        _ => None,
                    };
                    let mut iter = v.array_iter();
                    self.run_comp_count_iter(
                        move |bytes_buf, _cost| {
                            iter.next().map(|elem| {
                                CelValue::from_doc_typed_scratch(elem, elem_ty, bytes_buf)
                            })
                        },
                        iter_var,
                        kind,
                        filter,
                        body,
                    )
                }
                DynNode::Object(_) => {
                    let obj_schema = match ty {
                        Some(CelType::Object(obj)) => Some(obj.as_ref()),
                        _ => None,
                    };
                    let mut iter = v.object_entries();
                    self.run_comp_count_iter(
                        move |_bytes_buf, cost| {
                            for (k, fv) in iter.by_ref() {
                                if obj_schema.is_none_or(|obj| is_visible_object_entry(obj, k, fv))
                                {
                                    return Some(Ok(CelValue::Str(k)));
                                }
                                if let Err(e) = cost.charge(1) {
                                    return Some(Err(e));
                                }
                            }
                            None
                        },
                        iter_var,
                        kind,
                        filter,
                        body,
                    )
                }
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "comprehension range must be list, map, or object",
                )),
            },
            CelValue::List(items) => {
                let mut iter = items.into_iter();
                self.run_comp_count_iter(
                    move |_, _| iter.next().map(Ok),
                    iter_var,
                    kind,
                    filter,
                    body,
                )
            }
            CelValue::Map(entries) => {
                let mut iter = entries.into_iter();
                self.run_comp_count_iter(
                    move |_, _| iter.next().map(|(k, _)| Ok(k)),
                    iter_var,
                    kind,
                    filter,
                    body,
                )
            }
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "comprehension range must be list, map, or object",
            )),
        }
    }

    fn run_comp_count_iter<F>(
        &mut self,
        mut next_item: F,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<usize, CelError>
    where
        F: FnMut(&mut Vec<u8>, &mut CostTracker) -> Option<Result<CelValue<'a>, CelError>>,
    {
        let mut count = 0usize;
        while let Some((item, item_mark)) = self.next_comp_item(&mut next_item)? {
            if self.eval_comp_count_step(item, item_mark, iter_var, kind, filter, body)? {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    fn eval_comp_count_step(
        &mut self,
        item: CelValue<'a>,
        item_mark: usize,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<bool, CelError> {
        match kind {
            CompKind::Filter => self.eval_comp_bool_step(
                iter_var,
                item,
                body,
                item_mark,
                "filter() predicate must return bool",
            ),
            CompKind::Map | CompKind::MapFilter => {
                let filter_opt = (kind == CompKind::MapFilter).then_some(filter);
                let kept = self
                    .comp_map_step(item, item_mark, iter_var, filter_opt, body, false)?
                    .is_some();
                self.scratch.bytes_buf.truncate(item_mark);
                Ok(kept)
            }
            _ => Ok(false),
        }
    }

    fn eval_comprehension(
        &mut self,
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<CelValue<'a>, CelError> {
        let comp_mark = self.scratch.bytes_buf.len();
        match self.eval_comprehension_inner(iter_range, iter_var, kind, filter, body) {
            Ok(mut val) => {
                compact_scratch_bytes(&mut val, comp_mark, &mut self.scratch.bytes_buf);
                Ok(val)
            }
            Err(e) => {
                self.scratch.bytes_buf.truncate(comp_mark);
                Err(e)
            }
        }
    }

    fn eval_comprehension_inner(
        &mut self,
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<CelValue<'a>, CelError> {
        let range_val = self.eval(iter_range)?;
        match range_val {
            CelValue::DocRef(v, ty) => match v.raw() {
                DynNode::Array(_) => {
                    let elem_ty = match ty {
                        Some(CelType::List(ls)) => Some(&ls.elem),
                        _ => None,
                    };
                    let mut iter = v.array_iter();
                    self.run_comp_iter(
                        move |bytes_buf, _cost| {
                            iter.next().map(|elem| {
                                CelValue::from_doc_typed_scratch(elem, elem_ty, bytes_buf)
                            })
                        },
                        iter_var,
                        kind,
                        filter,
                        body,
                    )
                }
                DynNode::Object(_) => {
                    let obj_schema = match ty {
                        Some(CelType::Object(obj)) => Some(obj.as_ref()),
                        _ => None,
                    };
                    let mut iter = v.object_entries();
                    self.run_comp_iter(
                        move |_bytes_buf, cost| {
                            for (k, fv) in iter.by_ref() {
                                if obj_schema.is_none_or(|obj| is_visible_object_entry(obj, k, fv))
                                {
                                    return Some(Ok(CelValue::Str(k)));
                                }
                                // Meter every raw entry scanned even when hidden/preserved/null!
                                if let Err(e) = cost.charge(1) {
                                    return Some(Err(e));
                                }
                            }
                            None
                        },
                        iter_var,
                        kind,
                        filter,
                        body,
                    )
                }
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "comprehension range must be list, map, or object",
                )),
            },
            CelValue::List(items) => {
                let mut iter = items.into_iter();
                self.run_comp_iter(
                    move |_, _| iter.next().map(Ok),
                    iter_var,
                    kind,
                    filter,
                    body,
                )
            }
            CelValue::Map(entries) => {
                let mut iter = entries.into_iter();
                self.run_comp_iter(
                    move |_, _| iter.next().map(|(k, _)| Ok(k)),
                    iter_var,
                    kind,
                    filter,
                    body,
                )
            }
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "comprehension range must be list, map, or object",
            )),
        }
    }

    fn run_comp_iter<F>(
        &mut self,
        next_item: F,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<CelValue<'a>, CelError>
    where
        F: FnMut(&mut Vec<u8>, &mut CostTracker) -> Option<Result<CelValue<'a>, CelError>>,
    {
        match kind {
            CompKind::All => self.comp_quantifier(
                next_item,
                iter_var,
                body,
                false,
                "all() predicate must return bool",
            ),
            CompKind::Exists => self.comp_quantifier(
                next_item,
                iter_var,
                body,
                true,
                "exists() predicate must return bool",
            ),
            CompKind::ExistsOne => self.comp_exists_one(next_item, iter_var, body),
            CompKind::Filter => self.comp_filter(next_item, iter_var, body),
            CompKind::Map => self.comp_map(next_item, iter_var, None, body),
            CompKind::MapFilter => self.comp_map(next_item, iter_var, Some(filter), body),
        }
    }

    fn eval_comprehension2(&mut self, comp: TwoVarComp) -> Result<CelValue<'a>, CelError> {
        let comp_mark = self.scratch.bytes_buf.len();
        match self.eval_comprehension2_inner(comp) {
            Ok(mut val) => {
                compact_scratch_bytes(&mut val, comp_mark, &mut self.scratch.bytes_buf);
                Ok(val)
            }
            Err(e) => {
                self.scratch.bytes_buf.truncate(comp_mark);
                Err(e)
            }
        }
    }

    fn eval_comprehension2_inner(&mut self, comp: TwoVarComp) -> Result<CelValue<'a>, CelError> {
        let range_val = self.eval(comp.iter_range)?;
        match range_val {
            CelValue::DocRef(v, ty) => match v.raw() {
                DynNode::Array(_) => {
                    let elem_ty = match ty {
                        Some(CelType::List(ls)) => Some(&ls.elem),
                        _ => None,
                    };
                    let mut iter = v.array_iter().enumerate();
                    self.run_comp2_iter(
                        move |bytes_buf, _cost| {
                            iter.next().map(|(i, elem)| {
                                let idx = i64::try_from(i).map_err(|_err| {
                                    err_cold(CelErrorKind::IntegerOverflow, "list index overflow")
                                })?;
                                let val =
                                    CelValue::from_doc_typed_scratch(elem, elem_ty, bytes_buf)?;
                                Ok((CelValue::Int(idx), val))
                            })
                        },
                        comp,
                    )
                }
                DynNode::Object(_) => {
                    let obj_schema = match ty {
                        Some(CelType::Object(obj)) => Some(obj.as_ref()),
                        _ => None,
                    };
                    let map_val_ty = match ty {
                        Some(CelType::Map(ms)) => Some(&ms.value),
                        _ => None,
                    };
                    let mut iter = v.object_entries();
                    self.run_comp2_iter(
                        move |bytes_buf, cost| {
                            for (k, fv) in iter.by_ref() {
                                if obj_schema.is_none_or(|obj| is_visible_object_entry(obj, k, fv))
                                {
                                    let val_ty = map_val_ty.or_else(|| {
                                        obj_schema.and_then(|obj| {
                                            obj.field(k).or_else(|| obj.additional_properties())
                                        })
                                    });
                                    let val = match CelValue::from_doc_typed_scratch(
                                        fv, val_ty, bytes_buf,
                                    ) {
                                        Ok(v) => v,
                                        Err(e) => return Some(Err(e)),
                                    };
                                    return Some(Ok((CelValue::Str(k), val)));
                                }
                                if let Err(e) = cost.charge(1) {
                                    return Some(Err(e));
                                }
                            }
                            None
                        },
                        comp,
                    )
                }
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "comprehension range must be list, map, or object",
                )),
            },
            CelValue::List(items) => {
                let mut iter = items.into_iter().enumerate();
                self.run_comp2_iter(
                    move |_, _| {
                        iter.next().map(|(i, item)| {
                            let idx = i64::try_from(i).map_err(|_err| {
                                err_cold(CelErrorKind::IntegerOverflow, "list index overflow")
                            })?;
                            Ok((CelValue::Int(idx), item))
                        })
                    },
                    comp,
                )
            }
            CelValue::Map(entries) => {
                let mut iter = entries.into_iter();
                self.run_comp2_iter(move |_, _| iter.next().map(Ok), comp)
            }
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "comprehension range must be list, map, or object",
            )),
        }
    }

    fn next_comp2_item<F>(
        &mut self,
        next_item: &mut F,
    ) -> Result<Option<(CelValue<'a>, CelValue<'a>, usize)>, CelError>
    where
        F: FnMut(
            &mut Vec<u8>,
            &mut CostTracker,
        ) -> Option<Result<(CelValue<'a>, CelValue<'a>), CelError>>,
    {
        let mark = self.scratch.bytes_buf.len();
        let Some(item_res) = next_item(&mut self.scratch.bytes_buf, self.cost) else {
            return Ok(None);
        };
        match item_res {
            Ok((k, v)) => Ok(Some((k, v, mark))),
            Err(e) => {
                self.scratch.bytes_buf.truncate(mark);
                Err(e)
            }
        }
    }

    fn eval_comp2_bool_step(
        &mut self,
        comp: TwoVarComp,
        k: CelValue<'a>,
        v: CelValue<'a>,
        bytes_mark: usize,
        type_err_msg: &'static str,
    ) -> Result<bool, CelError> {
        self.cost.charge(1)?;
        self.push_local(comp.iter_var1, k)?;
        if let Err(e) = self.push_local(comp.iter_var2, v) {
            self.pop_local();
            self.scratch.bytes_buf.truncate(bytes_mark);
            return Err(e);
        }
        let res = self.eval(comp.body);
        self.pop_local();
        self.pop_local();
        self.scratch.bytes_buf.truncate(bytes_mark);
        match res? {
            CelValue::Bool(b) => Ok(b),
            _ => Err(err_cold(CelErrorKind::TypeError, type_err_msg)),
        }
    }

    fn insert_map_unique(
        out: &mut Vec<(CelValue<'a>, CelValue<'a>)>,
        seen: &mut HashSet<NormalizedMapKey<'a>>,
        key: CelValue<'a>,
        val: CelValue<'a>,
        bytes_buf: &mut Vec<u8>,
        cost: &mut CostTracker,
    ) -> Result<(), CelError> {
        cost.charge(1)?;
        if let Some(norm) = NormalizedMapKey::from_cel(&key) {
            if !seen.insert(norm) {
                return Err(err_cold(
                    CelErrorKind::RuntimeError,
                    "insert failed: key already exists",
                ));
            }
        } else {
            for (existing_k, _) in out.iter() {
                cost.charge(1)?;
                if cel_eq_metered(existing_k, &key, bytes_buf, cost)? {
                    return Err(err_cold(
                        CelErrorKind::RuntimeError,
                        "insert failed: key already exists",
                    ));
                }
            }
        }
        out.push((key, val));
        Ok(())
    }

    fn insert_map_entry_value(
        &mut self,
        out: &mut Vec<(CelValue<'a>, CelValue<'a>)>,
        seen: &mut HashSet<NormalizedMapKey<'a>>,
        mapped: CelValue<'a>,
    ) -> Result<(), CelError> {
        match mapped {
            CelValue::Map(entries) => {
                for (mk, mv) in entries {
                    Self::insert_map_unique(
                        out,
                        seen,
                        mk,
                        mv,
                        &mut self.scratch.bytes_buf,
                        self.cost,
                    )?;
                }
                Ok(())
            }
            CelValue::DocRef(doc_val, doc_ty) if matches!(doc_val.raw(), DynNode::Object(_)) => {
                let obj_schema = match doc_ty {
                    Some(CelType::Object(obj)) => Some(obj.as_ref()),
                    _ => None,
                };
                let map_val_ty = match doc_ty {
                    Some(CelType::Map(ms)) => Some(&ms.value),
                    _ => None,
                };
                for (mk, mfv) in doc_val.object_entries() {
                    if obj_schema.is_none_or(|obj| is_visible_object_entry(obj, mk, mfv)) {
                        let val_ty = map_val_ty.or_else(|| {
                            obj_schema.and_then(|obj| {
                                obj.field(mk).or_else(|| obj.additional_properties())
                            })
                        });
                        let mv = CelValue::from_doc_typed_scratch(
                            mfv,
                            val_ty,
                            &mut self.scratch.bytes_buf,
                        )?;
                        Self::insert_map_unique(
                            out,
                            seen,
                            CelValue::Str(mk),
                            mv,
                            &mut self.scratch.bytes_buf,
                            self.cost,
                        )?;
                    }
                }
                Ok(())
            }
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "transformMapEntry() transform must return map",
            )),
        }
    }

    fn run_comp2_iter<F>(
        &mut self,
        mut next_item: F,
        comp: TwoVarComp,
    ) -> Result<CelValue<'a>, CelError>
    where
        F: FnMut(
            &mut Vec<u8>,
            &mut CostTracker,
        ) -> Option<Result<(CelValue<'a>, CelValue<'a>), CelError>>,
    {
        match comp.kind {
            CompKind2::All | CompKind2::Exists => {
                let short_circuit_on = comp.kind == CompKind2::Exists;
                let msg = if short_circuit_on {
                    "exists() predicate must return bool"
                } else {
                    "all() predicate must return bool"
                };
                let mut first_err: Option<CelError> = None;
                while let Some((k, v, mark)) = self.next_comp2_item(&mut next_item)? {
                    match self.eval_comp2_bool_step(comp, k, v, mark, msg) {
                        Ok(b) if b == short_circuit_on => {
                            return Ok(CelValue::Bool(short_circuit_on));
                        }
                        Err(e) if e.is_fatal() => return Err(e),
                        Err(e) if first_err.is_none() => first_err = Some(e),
                        Ok(_) | Err(_) => {}
                    }
                }
                match first_err {
                    Some(e) => Err(e),
                    None => Ok(CelValue::Bool(!short_circuit_on)),
                }
            }
            CompKind2::ExistsOne => {
                let mut count = 0u64;
                while let Some((k, v, mark)) = self.next_comp2_item(&mut next_item)? {
                    if self.eval_comp2_bool_step(
                        comp,
                        k,
                        v,
                        mark,
                        "exists_one() predicate must return bool",
                    )? {
                        count += 1;
                    }
                }
                Ok(CelValue::Bool(count == 1))
            }
            CompKind2::TransformList | CompKind2::TransformListFilter => {
                let mut out = Vec::new();
                while let Some((k, v, mark)) = self.next_comp2_item(&mut next_item)? {
                    if let Some(mapped) = self.comp2_transform_step(comp, k, v, mark)? {
                        out.push(mapped);
                    }
                }
                Ok(CelValue::List(out))
            }
            CompKind2::TransformMap | CompKind2::TransformMapFilter => {
                // Input list indices (`0..n`) and input map/object keys are
                // unique by construction: append directly in O(1) without
                // scanning prior keys (matching `cel-go` linear runtime cost).
                let mut out = Vec::new();
                while let Some((k, v, mark)) = self.next_comp2_item(&mut next_item)? {
                    let key_for_map = k.clone();
                    if let Some(mapped) = self.comp2_transform_step(comp, k, v, mark)? {
                        self.cost.charge(1)?;
                        out.push((key_for_map, mapped));
                    }
                }
                Ok(CelValue::Map(out))
            }
            CompKind2::TransformMapEntry | CompKind2::TransformMapEntryFilter => {
                let mut out = Vec::new();
                let mut seen = HashSet::new();
                while let Some((k, v, mark)) = self.next_comp2_item(&mut next_item)? {
                    if let Some(mapped) = self.comp2_transform_step(comp, k, v, mark)? {
                        self.insert_map_entry_value(&mut out, &mut seen, mapped)?;
                    }
                }
                Ok(CelValue::Map(out))
            }
        }
    }

    fn comp2_transform_step(
        &mut self,
        comp: TwoVarComp,
        k: CelValue<'a>,
        v: CelValue<'a>,
        item_mark: usize,
    ) -> Result<Option<CelValue<'a>>, CelError> {
        self.cost.charge(1)?;
        self.push_local(comp.iter_var1, k)?;
        if let Err(e) = self.push_local(comp.iter_var2, v) {
            self.pop_local();
            self.scratch.bytes_buf.truncate(item_mark);
            return Err(e);
        }
        let keep = if comp.filter.is_present() {
            let filter_mark = self.scratch.bytes_buf.len();
            let f_res = self.eval(comp.filter);
            self.scratch.bytes_buf.truncate(filter_mark);
            match f_res {
                Ok(CelValue::Bool(b)) => b,
                Ok(_) => {
                    self.pop_local();
                    self.pop_local();
                    self.scratch.bytes_buf.truncate(item_mark);
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "comprehension filter predicate must return bool",
                    ));
                }
                Err(e) => {
                    self.pop_local();
                    self.pop_local();
                    self.scratch.bytes_buf.truncate(item_mark);
                    return Err(e);
                }
            }
        } else {
            true
        };
        if !keep {
            self.pop_local();
            self.pop_local();
            self.scratch.bytes_buf.truncate(item_mark);
            return Ok(None);
        }
        let mapped = self.eval(comp.body);
        self.pop_local();
        self.pop_local();
        match mapped {
            Ok(mut val) => {
                compact_scratch_bytes(&mut val, item_mark, &mut self.scratch.bytes_buf);
                Ok(Some(val))
            }
            Err(e) => {
                self.scratch.bytes_buf.truncate(item_mark);
                Err(e)
            }
        }
    }

    fn next_comp_item<F>(
        &mut self,
        next_item: &mut F,
    ) -> Result<Option<(CelValue<'a>, usize)>, CelError>
    where
        F: FnMut(&mut Vec<u8>, &mut CostTracker) -> Option<Result<CelValue<'a>, CelError>>,
    {
        let mark = self.scratch.bytes_buf.len();
        let Some(item_res) = next_item(&mut self.scratch.bytes_buf, self.cost) else {
            return Ok(None);
        };
        match item_res {
            Ok(it) => Ok(Some((it, mark))),
            Err(e) => {
                self.scratch.bytes_buf.truncate(mark);
                Err(e)
            }
        }
    }

    fn eval_comp_bool_step(
        &mut self,
        iter_var: u32,
        item: CelValue<'a>,
        body: ExprId,
        bytes_mark: usize,
        type_err_msg: &'static str,
    ) -> Result<bool, CelError> {
        self.cost.charge(1)?;
        self.push_local(iter_var, item)?;
        let res = self.eval(body);
        self.pop_local();
        self.scratch.bytes_buf.truncate(bytes_mark);
        match res? {
            CelValue::Bool(b) => Ok(b),
            _ => Err(err_cold(CelErrorKind::TypeError, type_err_msg)),
        }
    }

    fn comp_quantifier<F>(
        &mut self,
        mut next_item: F,
        iter_var: u32,
        body: ExprId,
        short_circuit_on: bool,
        type_err_msg: &'static str,
    ) -> Result<CelValue<'a>, CelError>
    where
        F: FnMut(&mut Vec<u8>, &mut CostTracker) -> Option<Result<CelValue<'a>, CelError>>,
    {
        let mut first_err: Option<CelError> = None;
        while let Some((item, mark)) = self.next_comp_item(&mut next_item)? {
            match self.eval_comp_bool_step(iter_var, item, body, mark, type_err_msg) {
                Ok(b) if b == short_circuit_on => return Ok(CelValue::Bool(short_circuit_on)),
                Err(e) if e.is_fatal() => return Err(e),
                Err(e) if first_err.is_none() => first_err = Some(e),
                Ok(_) | Err(_) => {}
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(CelValue::Bool(!short_circuit_on)),
        }
    }

    fn comp_exists_one<F>(
        &mut self,
        mut next_item: F,
        iter_var: u32,
        body: ExprId,
    ) -> Result<CelValue<'a>, CelError>
    where
        F: FnMut(&mut Vec<u8>, &mut CostTracker) -> Option<Result<CelValue<'a>, CelError>>,
    {
        let mut count = 0u64;
        while let Some((item, mark)) = self.next_comp_item(&mut next_item)? {
            if self.eval_comp_bool_step(
                iter_var,
                item,
                body,
                mark,
                "exists_one() predicate must return bool",
            )? {
                count += 1;
            }
        }
        Ok(CelValue::Bool(count == 1))
    }

    fn comp_filter<F>(
        &mut self,
        mut next_item: F,
        iter_var: u32,
        body: ExprId,
    ) -> Result<CelValue<'a>, CelError>
    where
        F: FnMut(&mut Vec<u8>, &mut CostTracker) -> Option<Result<CelValue<'a>, CelError>>,
    {
        let mut out = Vec::new();
        while let Some((item, item_mark)) = self.next_comp_item(&mut next_item)? {
            self.cost.charge(1)?;
            let pred_mark = self.scratch.bytes_buf.len();
            self.push_local(iter_var, item.clone())?;
            let res = self.eval(body);
            self.pop_local();
            // Predicate returns bool (never borrows `ScratchBytes`), so always reclaim
            // any bytes decoded during predicate evaluation.
            self.scratch.bytes_buf.truncate(pred_mark);
            match res {
                Ok(CelValue::Bool(true)) => out.push(item),
                Ok(CelValue::Bool(false)) => {
                    // Item was discarded, so also reclaim any scratch bytes decoded for `item`.
                    self.scratch.bytes_buf.truncate(item_mark);
                }
                Ok(_) => {
                    self.scratch.bytes_buf.truncate(item_mark);
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "filter() predicate must return bool",
                    ));
                }
                Err(e) => {
                    self.scratch.bytes_buf.truncate(item_mark);
                    return Err(e);
                }
            }
        }
        Ok(CelValue::List(out))
    }

    fn comp_map<F>(
        &mut self,
        mut next_item: F,
        iter_var: u32,
        filter: Option<ExprId>,
        body: ExprId,
    ) -> Result<CelValue<'a>, CelError>
    where
        F: FnMut(&mut Vec<u8>, &mut CostTracker) -> Option<Result<CelValue<'a>, CelError>>,
    {
        let mut out = Vec::new();
        while let Some((item, item_mark)) = self.next_comp_item(&mut next_item)? {
            if let Some(mapped) =
                self.comp_map_step(item, item_mark, iter_var, filter, body, true)?
            {
                out.push(mapped);
            }
        }
        Ok(CelValue::List(out))
    }

    fn comp_map_step(
        &mut self,
        item: CelValue<'a>,
        item_mark: usize,
        iter_var: u32,
        filter: Option<ExprId>,
        body: ExprId,
        keep_value: bool,
    ) -> Result<Option<CelValue<'a>>, CelError> {
        self.cost.charge(1)?;
        self.push_local(iter_var, item)?;
        let keep = match filter {
            Some(f) => {
                let filter_mark = self.scratch.bytes_buf.len();
                let f_res = self.eval(f);
                self.scratch.bytes_buf.truncate(filter_mark);
                match f_res {
                    Ok(CelValue::Bool(b)) => b,
                    Ok(_) => {
                        self.pop_local();
                        self.scratch.bytes_buf.truncate(item_mark);
                        return Err(err_cold(
                            CelErrorKind::TypeError,
                            "map() filter predicate must return bool",
                        ));
                    }
                    Err(e) => {
                        self.pop_local();
                        self.scratch.bytes_buf.truncate(item_mark);
                        return Err(e);
                    }
                }
            }
            None => true,
        };
        if keep {
            let mapped = self.eval(body);
            self.pop_local();
            match mapped {
                Ok(mut val) => {
                    if keep_value {
                        compact_scratch_bytes(&mut val, item_mark, &mut self.scratch.bytes_buf);
                        Ok(Some(val))
                    } else {
                        self.scratch.bytes_buf.truncate(item_mark);
                        Ok(Some(CelValue::Null))
                    }
                }
                Err(e) => {
                    self.scratch.bytes_buf.truncate(item_mark);
                    Err(e)
                }
            }
        } else {
            self.pop_local();
            self.scratch.bytes_buf.truncate(item_mark);
            Ok(None)
        }
    }
}

// ---------- Pure Value Operations ----------

const SCAN_HAS_PAST_MARK: u8 = 1 << 0;
const SCAN_HAS_NONCANONICAL_EMPTY: u8 = 1 << 1;
const SCAN_IS_MONOTONIC: u8 = 1 << 2;

#[derive(Default)]
struct ScratchBytesScan {
    flags: u8,
    min_start: usize,
    max_end: usize,
    prev_end: usize,
    total_len: usize,
}

impl ScratchBytesScan {
    #[inline]
    const fn has_past_mark(&self) -> bool {
        (self.flags & SCAN_HAS_PAST_MARK) != 0
    }

    #[inline]
    const fn has_noncanonical_empty(&self) -> bool {
        (self.flags & SCAN_HAS_NONCANONICAL_EMPTY) != 0
    }

    #[inline]
    const fn is_monotonic(&self) -> bool {
        (self.flags & SCAN_IS_MONOTONIC) != 0
    }
}

fn scan_scratch_bytes(
    v: &CelValue<'_>,
    bytes_mark: usize,
    buf_len: usize,
    st: &mut ScratchBytesScan,
) {
    match v {
        CelValue::ScratchBytes(start, len) => {
            if *len == 0 {
                if *start != 0 {
                    st.flags |= SCAN_HAS_NONCANONICAL_EMPTY;
                }
            } else if *start >= bytes_mark {
                let end = start.saturating_add(*len).min(buf_len);
                let actual_len = end.saturating_sub(*start);
                if actual_len == 0 {
                    st.flags |= SCAN_HAS_NONCANONICAL_EMPTY;
                } else if !st.has_past_mark() {
                    st.flags |= SCAN_HAS_PAST_MARK | SCAN_IS_MONOTONIC;
                    st.min_start = *start;
                    st.max_end = end;
                    st.prev_end = end;
                    st.total_len = actual_len;
                } else {
                    if *start < st.prev_end {
                        st.flags &= !SCAN_IS_MONOTONIC;
                    }
                    if *start < st.min_start {
                        st.min_start = *start;
                    }
                    if end > st.max_end {
                        st.max_end = end;
                    }
                    st.prev_end = end;
                    st.total_len = st.total_len.saturating_add(actual_len);
                }
            }
        }
        CelValue::Optional(Some(inner)) => scan_scratch_bytes(inner, bytes_mark, buf_len, st),
        CelValue::List(items) => {
            for item in items {
                scan_scratch_bytes(item, bytes_mark, buf_len, st);
            }
        }
        CelValue::Map(entries) => {
            for (k, val) in entries {
                scan_scratch_bytes(k, bytes_mark, buf_len, st);
                scan_scratch_bytes(val, bytes_mark, buf_len, st);
            }
        }
        _ => {}
    }
}

fn normalize_empty_scratch_bytes(v: &mut CelValue<'_>, buf_len: usize) {
    match v {
        CelValue::ScratchBytes(start, len) => {
            if *len == 0 || *start >= buf_len {
                *start = 0;
                *len = 0;
            }
        }
        CelValue::Optional(Some(inner)) => normalize_empty_scratch_bytes(inner, buf_len),
        CelValue::List(items) => {
            for item in items {
                normalize_empty_scratch_bytes(item, buf_len);
            }
        }
        CelValue::Map(entries) => {
            for (k, val) in entries {
                normalize_empty_scratch_bytes(k, buf_len);
                normalize_empty_scratch_bytes(val, buf_len);
            }
        }
        _ => {}
    }
}

fn compact_monotonic_scratch_bytes(
    v: &mut CelValue<'_>,
    bytes_mark: usize,
    write_pos: &mut usize,
    bytes_buf: &mut [u8],
) {
    match v {
        CelValue::ScratchBytes(start, len) => {
            if *len == 0 {
                *start = 0;
            } else if *start >= bytes_mark {
                let end = start.saturating_add(*len).min(bytes_buf.len());
                let actual_len = end.saturating_sub(*start);
                if actual_len == 0 {
                    *start = 0;
                    *len = 0;
                } else {
                    if *start != *write_pos {
                        bytes_buf.copy_within(*start..end, *write_pos);
                    }
                    *start = *write_pos;
                    *len = actual_len;
                    *write_pos = write_pos.saturating_add(actual_len);
                }
            }
        }
        CelValue::Optional(Some(inner)) => {
            compact_monotonic_scratch_bytes(inner, bytes_mark, write_pos, bytes_buf);
        }
        CelValue::List(items) => {
            for item in items {
                compact_monotonic_scratch_bytes(item, bytes_mark, write_pos, bytes_buf);
            }
        }
        CelValue::Map(entries) => {
            for (k, val) in entries {
                compact_monotonic_scratch_bytes(k, bytes_mark, write_pos, bytes_buf);
                compact_monotonic_scratch_bytes(val, bytes_mark, write_pos, bytes_buf);
            }
        }
        _ => {}
    }
}

/// Copies all live spans at or past `bytes_mark` contiguously after `old_end` (preserving
/// non-monotonic, reversed, and aliased spans without overwriting source bytes) and normalizes
/// every empty `ScratchBytes(_, 0)` to `ScratchBytes(0, 0)`.
fn pack_nonmonotonic_scratch_bytes(
    v: &mut CelValue<'_>,
    bytes_mark: usize,
    old_end: usize,
    rel_pos: &mut usize,
    bytes_buf: &mut Vec<u8>,
) {
    match v {
        CelValue::ScratchBytes(start, len) => {
            if *len == 0 {
                *start = 0;
            } else if *start >= bytes_mark {
                let end = start.saturating_add(*len).min(old_end);
                let actual_len = end.saturating_sub(*start);
                if actual_len == 0 {
                    *start = 0;
                    *len = 0;
                } else {
                    bytes_buf.extend_from_within(*start..end);
                    *start = bytes_mark.saturating_add(*rel_pos);
                    *len = actual_len;
                    *rel_pos = rel_pos.saturating_add(actual_len);
                }
            }
        }
        CelValue::Optional(Some(inner)) => {
            pack_nonmonotonic_scratch_bytes(inner, bytes_mark, old_end, rel_pos, bytes_buf);
        }
        CelValue::List(items) => {
            for item in items {
                pack_nonmonotonic_scratch_bytes(item, bytes_mark, old_end, rel_pos, bytes_buf);
            }
        }
        CelValue::Map(entries) => {
            for (k, val) in entries {
                pack_nonmonotonic_scratch_bytes(k, bytes_mark, old_end, rel_pos, bytes_buf);
                pack_nonmonotonic_scratch_bytes(val, bytes_mark, old_end, rel_pos, bytes_buf);
            }
        }
        _ => {}
    }
}

/// Discards unused intermediate `ScratchBytes` decoded after `bytes_mark` while packing all
/// live `ScratchBytes` referenced by `v` contiguously down to `bytes_mark` with zero interior
/// holes, normalizing any empty `ScratchBytes(_, 0)` to `ScratchBytes(0, 0)`.
#[inline]
fn compact_scratch_bytes(v: &mut CelValue<'_>, bytes_mark: usize, bytes_buf: &mut Vec<u8>) {
    if bytes_buf.len() <= bytes_mark {
        return;
    }
    compact_scratch_bytes_slow(v, bytes_mark, bytes_buf);
}

fn compact_scratch_bytes_slow(v: &mut CelValue<'_>, bytes_mark: usize, bytes_buf: &mut Vec<u8>) {
    if let CelValue::ScratchBytes(start, len) = v {
        if *len == 0 {
            *start = 0;
            bytes_buf.truncate(bytes_mark);
        } else if *start < bytes_mark {
            bytes_buf.truncate(bytes_mark);
        } else {
            let end = start.saturating_add(*len).min(bytes_buf.len());
            let actual_len = end.saturating_sub(*start);
            if actual_len == 0 {
                *start = 0;
                *len = 0;
                bytes_buf.truncate(bytes_mark);
            } else {
                if *start > bytes_mark {
                    bytes_buf.copy_within(*start..end, bytes_mark);
                }
                *start = bytes_mark;
                *len = actual_len;
                bytes_buf.truncate(bytes_mark.saturating_add(actual_len));
            }
        }
        return;
    }

    let mut st = ScratchBytesScan::default();
    scan_scratch_bytes(v, bytes_mark, bytes_buf.len(), &mut st);
    if !st.has_past_mark() {
        if st.has_noncanonical_empty() {
            normalize_empty_scratch_bytes(v, bytes_buf.len());
        }
        bytes_buf.truncate(bytes_mark);
        return;
    }

    if st.is_monotonic() || bytes_mark.saturating_add(st.total_len) <= st.min_start {
        let mut write_pos = bytes_mark;
        compact_monotonic_scratch_bytes(v, bytes_mark, &mut write_pos, bytes_buf.as_mut_slice());
        bytes_buf.truncate(write_pos);
    } else {
        let old_end = bytes_buf.len();
        bytes_buf.reserve(st.total_len);
        let mut rel_pos = 0usize;
        pack_nonmonotonic_scratch_bytes(v, bytes_mark, old_end, &mut rel_pos, bytes_buf);
        let packed_end = bytes_buf.len();
        let packed_len = packed_end.saturating_sub(old_end);
        if packed_len > 0 {
            bytes_buf.copy_within(old_end..packed_end, bytes_mark);
        }
        bytes_buf.truncate(bytes_mark.saturating_add(packed_len));
    }
}

/// Canonical hashable representation of valid CEL map keys (`bool`, `int`,
/// `uint`, `string`) preserving CEL cross-type integer equality (`1 == 1u`).
#[derive(Eq, PartialEq, Hash)]
enum NormalizedMapKey<'a> {
    Bool(bool),
    NegInt(i64),
    NonNegInt(u64),
    Str(Cow<'a, str>),
}

impl<'a> NormalizedMapKey<'a> {
    fn from_cel(v: &CelValue<'a>) -> Option<Self> {
        match v {
            CelValue::Bool(b) => Some(Self::Bool(*b)),
            CelValue::Int(i) => Some(if *i < 0 {
                Self::NegInt(*i)
            } else {
                Self::NonNegInt(i.unsigned_abs())
            }),
            CelValue::Uint(u) => Some(Self::NonNegInt(*u)),
            CelValue::Str(s) => Some(Self::Str(Cow::Borrowed(s))),
            CelValue::OwnedStr(s) => Some(Self::Str(Cow::Owned(s.clone()))),
            CelValue::DocRef(d, _) => match d.raw() {
                DynNode::Bool(b) => Some(Self::Bool(b)),
                DynNode::Int(i) => Some(if i < 0 {
                    Self::NegInt(i)
                } else {
                    Self::NonNegInt(i.unsigned_abs())
                }),
                DynNode::Uint(u) => Some(Self::NonNegInt(u)),
                DynNode::String(_) => Some(Self::Str(Cow::Borrowed(d.as_str().unwrap_or("")))),
                _ => None,
            },
            _ => None,
        }
    }
}

fn is_valid_map_key(v: &CelValue<'_>) -> bool {
    match v {
        CelValue::Bool(_)
        | CelValue::Int(_)
        | CelValue::Uint(_)
        | CelValue::Str(_)
        | CelValue::OwnedStr(_) => true,
        CelValue::DocRef(d, _) => matches!(
            d.raw(),
            DynNode::Bool(_) | DynNode::Int(_) | DynNode::Uint(_) | DynNode::String(_)
        ),
        _ => false,
    }
}

fn is_list_val(v: &CelValue<'_>) -> bool {
    match v {
        CelValue::List(_) => true,
        CelValue::DocRef(d, _) => matches!(d.raw(), DynNode::Array(_)),
        _ => false,
    }
}

fn append_list_items<'a>(
    v: &CelValue<'a>,
    out: &mut Vec<CelValue<'a>>,
    bytes_buf: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<(), CelError> {
    match v {
        CelValue::List(items) => {
            cost.charge((items.len() as u64).max(1))?;
            out.extend(items.iter().cloned());
        }
        CelValue::DocRef(d, ty) if matches!(d.raw(), DynNode::Array(_)) => {
            let elem_ty = match ty {
                Some(CelType::List(ls)) => Some(&ls.elem),
                _ => None,
            };
            for elem in d.array_iter() {
                cost.charge(1)?;
                out.push(CelValue::from_doc_typed_scratch(elem, elem_ty, bytes_buf)?);
            }
        }
        _ => {}
    }
    Ok(())
}

fn select_doc_object_field<'a>(
    v: ValueRef<'a>,
    schema_ty: Option<&'a CelType>,
    field: &str,
    default_empty_map: bool,
    bytes_buf: &mut Vec<u8>,
) -> Result<Option<CelValue<'a>>, CelError> {
    match schema_ty {
        Some(CelType::Object(obj)) => {
            let empty_fallback = || {
                if default_empty_map && obj.is_default_empty_map() {
                    Ok(Some(CelValue::Map(Vec::new())))
                } else {
                    Ok(None)
                }
            };
            let (raw_key, child_ty, declared) = if let Some((rk, ft)) = obj.lookup_cel_field(field)
            {
                (rk, ft, true)
            } else if obj.is_embedded_resource() {
                if let Some(emb_ty) = ObjectSchema::embedded_resource_field_ref(field) {
                    (field, emb_ty, false)
                } else if let Some(ap) = obj.additional_properties() {
                    (field, ap, false)
                } else {
                    return empty_fallback();
                }
            } else if let Some(ap) = obj.additional_properties() {
                (field, ap, false)
            } else {
                return empty_fallback();
            };
            let Some(fv) = v.field(raw_key) else {
                return empty_fallback();
            };
            // Only an explicit JSON `null` can hide a declared nullable property: test that
            // first, then nullability against the already-resolved declared type.
            if declared
                && matches!(fv.raw(), DynNode::Null)
                && obj.is_declared_field_nullable(raw_key, child_ty)
            {
                return empty_fallback();
            }
            CelValue::from_doc_typed_scratch(fv, Some(child_ty), bytes_buf).map(Some)
        }
        Some(CelType::Map(ms)) => match v.field(field) {
            Some(fv) => CelValue::from_doc_typed_scratch(fv, Some(&ms.value), bytes_buf).map(Some),
            None => Ok(None),
        },
        _ => Ok(v.field(field).map(CelValue::from_doc)),
    }
}

fn select_field_opt<'a>(
    target: &CelValue<'a>,
    field: &str,
    _result_ty: Option<&'a CelType>,
    default_empty_map: bool,
    bytes_buf: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<Option<CelValue<'a>>, CelError> {
    match target {
        CelValue::DocRef(v, ty) if matches!(v.raw(), DynNode::Object(_)) => {
            select_doc_object_field(*v, *ty, field, default_empty_map, bytes_buf)
        }
        CelValue::Map(entries) => {
            let needle = CelValue::Str(field);
            for (k, v) in entries {
                if cel_eq_metered(k, &needle, bytes_buf, cost)? {
                    return Ok(Some(v.clone()));
                }
            }
            Ok(None)
        }
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "cannot select field on non-object",
            field,
        )),
    }
}

fn index_value_opt<'a>(
    target: &CelValue<'a>,
    idx: &CelValue<'a>,
    result_ty: Option<&'a CelType>,
    bytes_buf: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<Option<CelValue<'a>>, CelError> {
    match target {
        CelValue::DocRef(v, ty) => match v.raw() {
            DynNode::Array(_) => {
                let i = idx_to_usize(idx)?;
                let elem_ty = match ty {
                    Some(CelType::List(ls)) => Some(&ls.elem),
                    _ => result_ty,
                };
                match i.and_then(|pos| v.index(pos)) {
                    Some(elem) => {
                        CelValue::from_doc_typed_scratch(elem, elem_ty, bytes_buf).map(Some)
                    }
                    None => Ok(None),
                }
            }
            DynNode::Object(_) => {
                let Some(k) = idx.as_str() else {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "object index must be string",
                    ));
                };
                select_doc_object_field(*v, *ty, k, true, bytes_buf)
            }
            _ => Err(err_cold(
                CelErrorKind::TypeError,
                "cannot index scalar value",
            )),
        },
        CelValue::List(items) => {
            let i = idx_to_usize(idx)?;
            Ok(i.and_then(|pos| items.get(pos)).cloned())
        }
        CelValue::Map(entries) => {
            for (k, v) in entries {
                if cel_eq_metered(k, idx, bytes_buf, cost)? {
                    return Ok(Some(v.clone()));
                }
            }
            Ok(None)
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "indexing requires list, map, or object",
        )),
    }
}

fn idx_to_usize(idx: &CelValue<'_>) -> Result<Option<usize>, CelError> {
    match idx {
        CelValue::Int(i) => Ok(usize::try_from(*i).ok()),
        CelValue::Uint(u) => Ok(usize::try_from(*u).ok()),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "list index must be int or uint",
        )),
    }
}

fn eval_sub<'a>(lv: &CelValue<'a>, rv: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match (lv, rv) {
        (CelValue::Int(a), CelValue::Int(b)) => a
            .checked_sub(*b)
            .map(CelValue::Int)
            .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "int subtraction overflow")),
        (CelValue::Uint(a), CelValue::Uint(b)) => a
            .checked_sub(*b)
            .map(CelValue::Uint)
            .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "uint subtraction underflow")),
        (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(*a - *b)),
        (CelValue::Duration(a), CelValue::Duration(b)) => a
            .as_nanos()
            .checked_sub(b.as_nanos())
            .map(|n| CelValue::Duration(Duration::from_nanos(n)))
            .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "duration overflow")),
        (CelValue::Timestamp(t), CelValue::Duration(d)) => {
            let neg_ns = d
                .as_nanos()
                .checked_neg()
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "duration overflow"))?;
            Ok(CelValue::Timestamp(add_time_duration(
                *t,
                Duration::from_nanos(neg_ns),
            )?))
        }
        (CelValue::Timestamp(a), CelValue::Timestamp(b)) => {
            let ds = a
                .unix_seconds()
                .checked_sub(b.unix_seconds())
                .ok_or_else(|| {
                    err_cold(CelErrorKind::IntegerOverflow, "timestamp diff overflow")
                })?;
            let dn = i64::from(a.nanos()) - i64::from(b.nanos());
            let total = ds
                .checked_mul(1_000_000_000)
                .and_then(|s| s.checked_add(dn))
                .ok_or_else(|| {
                    err_cold(CelErrorKind::IntegerOverflow, "timestamp diff overflow")
                })?;
            Ok(CelValue::Duration(Duration::from_nanos(total)))
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "incompatible types for '-'",
        )),
    }
}

fn eval_mul<'a>(lv: &CelValue<'a>, rv: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match (lv, rv) {
        (CelValue::Int(a), CelValue::Int(b)) => a
            .checked_mul(*b)
            .map(CelValue::Int)
            .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "int multiply overflow")),
        (CelValue::Uint(a), CelValue::Uint(b)) => a
            .checked_mul(*b)
            .map(CelValue::Uint)
            .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "uint multiply overflow")),
        (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(*a * *b)),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "incompatible types for '*'",
        )),
    }
}

fn eval_div<'a>(lv: &CelValue<'a>, rv: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match (lv, rv) {
        (CelValue::Int(a), CelValue::Int(b)) => {
            if *b == 0 {
                return Err(err_cold(CelErrorKind::DivisionByZero, "division by zero"));
            }
            a.checked_div(*b)
                .map(CelValue::Int)
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "int division overflow"))
        }
        (CelValue::Uint(a), CelValue::Uint(b)) => {
            if *b == 0 {
                return Err(err_cold(CelErrorKind::DivisionByZero, "division by zero"));
            }
            Ok(CelValue::Uint(*a / *b))
        }
        (CelValue::Double(a), CelValue::Double(b)) => Ok(CelValue::Double(*a / *b)),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "incompatible types for '/'",
        )),
    }
}

fn eval_rem<'a>(lv: &CelValue<'a>, rv: &CelValue<'a>) -> Result<CelValue<'a>, CelError> {
    match (lv, rv) {
        (CelValue::Int(a), CelValue::Int(b)) => {
            if *b == 0 {
                return Err(err_cold(CelErrorKind::DivisionByZero, "modulo by zero"));
            }
            a.checked_rem(*b)
                .map(CelValue::Int)
                .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "int modulo overflow"))
        }
        (CelValue::Uint(a), CelValue::Uint(b)) => {
            if *b == 0 {
                return Err(err_cold(CelErrorKind::DivisionByZero, "modulo by zero"));
            }
            Ok(CelValue::Uint(*a % *b))
        }
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "incompatible types for '%'",
        )),
    }
}

fn add_time_duration(t: Time, d: Duration) -> Result<Time, CelError> {
    let ns = d.as_nanos();
    let add_secs = ns / 1_000_000_000;
    let add_nanos = ns % 1_000_000_000;
    let new_secs = t
        .unix_seconds()
        .checked_add(add_secs)
        .ok_or_else(|| err_cold(CelErrorKind::IntegerOverflow, "timestamp addition overflow"))?;
    let total_nanos = i64::from(t.nanos()) + add_nanos;
    Ok(Time::from_unix(new_secs, total_nanos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{CompileConfig, CompiledProgram, CompiledRuleSet, ValidationRuleSpec};
    use crate::schema::FIELD_LOOKUPS;
    use crate::typecheck::CompileEnv;
    use core::cell::Cell;
    use rk_dyndoc::DynDoc;

    const TEN_ITEMS_NEW: &str = r#"{"name":"a","items":["a","b","c","d","e","f","g","h","i","j"]}"#;
    const TEN_ITEMS_OLD: &str = r#"{"name":"b","items":["a","b","c","d","e","f","g","h","i","j"]}"#;

    /// Probe: canonical-JSON input-size walk nodes visited by ONE `CompiledRuleSet::validate`
    /// pass of 4 rules that rely on the 3 MiB input-byte bound (unbounded `string` / list in
    /// `self`), over a 13-node `self` and a 13-node `oldSelf`.
    #[test]
    #[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
    fn probe_input_walk_nodes_rule_set() {
        let self_ty = CelType::object(
            ObjectSchema::new()
                .with_field("name", CelType::string())
                .with_field("items", CelType::list(CelType::string())),
        );
        let specs: Vec<ValidationRuleSpec> = [
            "has(self.name)",
            "self.name != 'x'",
            "size(self.items) >= 0",
            "self.name.startsWith('a')",
        ]
        .iter()
        .map(|r| ValidationRuleSpec {
            rule: (*r).to_owned(),
            ..ValidationRuleSpec::default()
        })
        .collect();
        let set = CompiledRuleSet::compile_default(&specs, &self_ty).expect("compile rule set");
        assert!(
            set.rules()
                .iter()
                .all(|r| r.program.uses_input_byte_conservation())
        );
        let new = DynDoc::parse_str(TEN_ITEMS_NEW).expect("parse new");
        let old = DynDoc::parse_str(TEN_ITEMS_OLD).expect("parse old");
        let mut scratch = EvalScratch::new();
        INPUT_WALK_NODES.with(|c| c.set(0));
        let failures = set.validate(new.root_ref(), Some(old.root_ref()), &mut scratch);
        let n = INPUT_WALK_NODES.with(Cell::get);
        assert!(failures.is_empty(), "{failures:?}");
        const INPUT_WALK_RULE_SET_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(
            n <= INPUT_WALK_RULE_SET_BUDGET,
            "INPUT_WALK_RULE_SET measured {n}"
        );
    }

    /// Probe: canonical-JSON input-size walk nodes visited by ONE evaluation whose extra
    /// variable `object` is the very same `DynDoc` node as `self` (the shape
    /// ValidatingAdmissionPolicy evaluation binds), plus a 2-node `params`.
    #[test]
    #[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
    fn probe_input_walk_nodes_aliased_extra_var() {
        let env = CompileEnv::new(CelType::Dyn)
            .with_var("object", CelType::Dyn)
            .with_var("params", CelType::Dyn);
        // `Dyn` string equality has no static size bound (worst case saturates
        // at `u64::MAX`); this probe measures the runtime input walk, so the
        // KEP-2876 static budget is lifted (`cost > budget` never holds).
        let config = CompileConfig {
            static_cost_budget: u64::MAX,
            ..CompileConfig::default()
        };
        let prog = CompiledProgram::compile_with_config(
            "object.name == self.name && params.x == 1",
            &env,
            &config,
        )
        .expect("compile");
        assert!(prog.uses_input_byte_conservation());
        let obj = DynDoc::parse_str(TEN_ITEMS_NEW).expect("parse object");
        let params = DynDoc::parse_str(r#"{"x":1}"#).expect("parse params");
        let extra = [
            ExtraVar {
                name: "object",
                value: obj.root_ref(),
                schema: None,
            },
            ExtraVar {
                name: "params",
                value: params.root_ref(),
                schema: None,
            },
        ];
        let ctx = EvalContext::new(obj.root_ref(), None).with_extra_vars(&extra);
        let mut scratch = EvalScratch::new();
        INPUT_WALK_NODES.with(|c| c.set(0));
        let (res, _cost) = prog.eval_with_context_charged(&ctx, &mut scratch);
        let n = INPUT_WALK_NODES.with(Cell::get);
        assert_eq!(res.expect("eval").as_bool(), Some(true));
        const INPUT_WALK_ALIASED_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(
            n <= INPUT_WALK_ALIASED_BUDGET,
            "INPUT_WALK_ALIASED measured {n}"
        );
    }

    /// The pre-dedupe input check: every binding walked unconditionally, in binding order.
    fn check_eval_inputs_reference(ctx: &EvalContext<'_>) -> Result<(), CelError> {
        check_input_bytes_limit(ctx.self_val, MAX_K8S_OBJECT_BYTES)?;
        if let Some(old) = ctx.old_self {
            check_input_bytes_limit(old, MAX_K8S_OBJECT_BYTES)?;
        }
        for extra in ctx.extra_vars {
            check_input_bytes_limit(extra.value, MAX_K8S_OBJECT_BYTES)?;
        }
        Ok(())
    }

    #[test]
    fn check_eval_inputs_matches_unconditional_reference() {
        let small = DynDoc::parse_str(TEN_ITEMS_NEW).expect("parse small");
        let small2 = DynDoc::parse_str(TEN_ITEMS_OLD).expect("parse small2");
        let big = DynDoc::parse_str(&format!(r#"{{"s":"{}"}}"#, "x".repeat(3 * 1024 * 1024)))
            .expect("parse big");
        let big2 = DynDoc::parse_str(&format!(r#"["{}","y"]"#, "z".repeat(3 * 1024 * 1024)))
            .expect("parse big2");
        let s = small.root_ref();
        let s2 = small2.root_ref();
        let b = big.root_ref();
        let b2 = big2.root_ref();
        fn x<'v>(name: &'static str, value: ValueRef<'v>) -> ExtraVar<'v> {
            ExtraVar {
                name,
                value,
                schema: None,
            }
        }
        let cases: Vec<(ValueRef<'_>, Option<ValueRef<'_>>, Vec<ExtraVar<'_>>)> = vec![
            (s, None, vec![x("object", s), x("params", s2)]),
            (s, Some(s), vec![x("object", s), x("oldObject", s)]),
            (b, None, vec![x("object", b)]),
            (s, None, vec![x("object", s), x("params", b)]),
            (
                s,
                Some(b),
                vec![x("object", s), x("oldObject", b), x("params", b2)],
            ),
            (s, Some(s2), vec![x("a", b2), x("b", b2), x("c", b)]),
            (b2, Some(b), vec![x("object", b2), x("oldObject", b)]),
            (
                s,
                Some(s2),
                vec![x("object", s), x("oldObject", s2), x("p", s2)],
            ),
        ];
        let mut errs = 0usize;
        for (self_val, old_self, extra) in &cases {
            let ctx = EvalContext::new(*self_val, *old_self).with_extra_vars(extra);
            let want = check_eval_inputs_reference(&ctx);
            errs += usize::from(want.is_err());
            assert_eq!(check_eval_inputs(&ctx), want);
        }
        assert_eq!(errs, 5, "both Ok and Err outcomes must be exercised");
    }

    /// The allocation-free `embedded_resource_field_ref` recognizes exactly the implicit
    /// embedded-resource names `embedded_resource_field` does (visibility is unchanged).
    #[test]
    fn embedded_resource_field_ref_matches_owned_lookup() {
        for name in [
            "apiVersion",
            "kind",
            "metadata",
            "spec",
            "status",
            "",
            "Metadata",
            "apiversion",
            "metadata ",
        ] {
            assert_eq!(
                ObjectSchema::embedded_resource_field_ref(name).is_some(),
                ObjectSchema::embedded_resource_field(name).is_some(),
                "{name:?}"
            );
        }
    }

    /// The pre-change visibility predicate (double property search, owned embedded lookup).
    fn is_visible_object_entry_reference(obj: &ObjectSchema, k: &str, fv: ValueRef<'_>) -> bool {
        if obj.field(k).is_some() {
            !(obj.is_field_nullable(k) && matches!(fv.raw(), DynNode::Null))
        } else if obj.is_embedded_resource() && ObjectSchema::embedded_resource_field(k).is_some() {
            true
        } else {
            obj.additional_properties().is_some()
        }
    }

    #[test]
    fn single_search_nullable_visibility_matches_reference() {
        let nullable_obj = || {
            CelType::object(
                ObjectSchema::new()
                    .with_nullable(true)
                    .with_field("x", CelType::Int),
            )
        };
        let base = || {
            ObjectSchema::new()
                .with_field("plain", CelType::Int)
                .with_nullable_field("listed", CelType::string())
                .with_nullable_field("both", nullable_obj())
                .with_field("nobj", nullable_obj())
                .with_field("obj", CelType::object(ObjectSchema::new()))
        };
        let schemas = [
            base(),
            base().with_embedded_resource(true),
            base().with_additional_properties(CelType::Int),
            base()
                .with_embedded_resource(true)
                .with_additional_properties(CelType::Int),
        ];
        let keys = [
            "plain", "listed", "both", "nobj", "obj", "kind", "metadata", "extra",
        ];
        let nulls = DynDoc::parse_str(
            r#"{"plain":null,"listed":null,"both":null,"nobj":null,"obj":null,"kind":null,"metadata":null,"extra":null}"#,
        )
        .expect("parse nulls");
        let values = DynDoc::parse_str(
            r#"{"plain":1,"listed":"s","both":{"x":1},"nobj":{"x":1},"obj":{},"kind":"K","metadata":{},"extra":2}"#,
        )
        .expect("parse values");
        let mut hidden = 0usize;
        for obj in &schemas {
            for name in keys {
                if let Some(ft) = obj.field(name) {
                    assert_eq!(
                        obj.is_declared_field_nullable(name, ft),
                        obj.is_field_nullable(name),
                        "{name}"
                    );
                }
            }
            for doc in [&nulls, &values] {
                for (k, fv) in doc.root_ref().object_entries() {
                    let want = is_visible_object_entry_reference(obj, k, fv);
                    hidden += usize::from(!want);
                    assert_eq!(is_visible_object_entry(obj, k, fv), want, "{k}: {fv:?}");
                }
            }
        }
        assert!(hidden > 0, "hidden entries must be exercised");
    }

    /// Probe: `ObjectSchema` property-table searches made by ONE evaluation of the common
    /// immutability rule `self.spec == oldSelf.spec` over a 6-field typed object.
    #[test]
    #[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
    fn probe_schema_field_lookups_object_eq() {
        let mut spec = ObjectSchema::new();
        for f in ["a", "b", "c", "d", "e", "f"] {
            spec = spec.with_field(f, CelType::string_bounded(63));
        }
        let env = CompileEnv::new(CelType::object(
            ObjectSchema::new().with_field("spec", CelType::object(spec)),
        ));
        let prog = CompiledProgram::compile("self.spec == oldSelf.spec", &env).expect("compile");
        let doc =
            DynDoc::parse_str(r#"{"spec":{"a":"1","b":"2","c":"3","d":"4","e":"5","f":"6"}}"#)
                .expect("parse");
        let mut scratch = EvalScratch::new();
        FIELD_LOOKUPS.with(|c| c.set(0));
        let ok = prog
            .eval_bool_with_scratch(doc.root_ref(), Some(doc.root_ref()), &mut scratch)
            .expect("eval");
        let n = FIELD_LOOKUPS.with(Cell::get);
        assert!(ok);
        const OBJECT_EQ_FIELD_LOOKUPS_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(
            n <= OBJECT_EQ_FIELD_LOOKUPS_BUDGET,
            "OBJECT_EQ_FIELD_LOOKUPS measured {n}"
        );
    }

    #[test]
    fn compact_scratch_bytes_packs_nonmonotonic_without_holes_and_normalizes_empty() {
        // Layout: [0x01, <1024-byte dead hole>, 0x02], reversed list with stale empty offset 1026.
        let mut buf = Vec::with_capacity(2048);
        buf.push(0x01);
        buf.resize(1025, 0xAA);
        buf.push(0x02);
        let mut val = CelValue::List(vec![
            CelValue::ScratchBytes(1026, 0),
            CelValue::ScratchBytes(1025, 1),
            CelValue::ScratchBytes(0, 1),
        ]);

        compact_scratch_bytes(&mut val, 0, &mut buf);

        assert_eq!(buf.as_slice(), &[0x02, 0x01]);
        assert_eq!(buf.len(), 2, "must pack with zero interior holes");
        let CelValue::List(items) = val else {
            panic!("expected List");
        };
        assert_eq!(items.len(), 3);
        assert!(matches!(items.first(), Some(CelValue::ScratchBytes(0, 0))));
        assert!(matches!(items.get(1), Some(CelValue::ScratchBytes(0, 1))));
        assert!(matches!(items.get(2), Some(CelValue::ScratchBytes(1, 1))));

        // Reversed list with stale empty offset past `max_end` and non-zero `bytes_mark`.
        let mut buf2 = vec![0xFE, 0xFD, 0x11, 0x22, 0x99, 0x99, 0x99];
        let mut val2 = CelValue::List(vec![
            CelValue::ScratchBytes(99, 0),
            CelValue::ScratchBytes(3, 1),
            CelValue::ScratchBytes(2, 1),
            CelValue::ScratchBytes(0, 2), // before bytes_mark=2, must stay intact
        ]);
        compact_scratch_bytes(&mut val2, 2, &mut buf2);
        assert_eq!(buf2.as_slice(), &[0xFE, 0xFD, 0x22, 0x11]);
        let CelValue::List(items2) = val2 else {
            panic!("expected List");
        };
        assert!(matches!(items2.first(), Some(CelValue::ScratchBytes(0, 0))));
        assert!(matches!(items2.get(1), Some(CelValue::ScratchBytes(2, 1))));
        assert!(matches!(items2.get(2), Some(CelValue::ScratchBytes(3, 1))));
        assert!(matches!(items2.get(3), Some(CelValue::ScratchBytes(0, 2))));

        // Aliased overlapping spans pack contiguously without corruption.
        let mut buf3 = vec![0x0A, 0x0B, 0x0C, 0xFF, 0xFF];
        let mut val3 = CelValue::List(vec![
            CelValue::ScratchBytes(0, 3),
            CelValue::ScratchBytes(0, 3),
        ]);
        compact_scratch_bytes(&mut val3, 0, &mut buf3);
        assert_eq!(buf3.as_slice(), &[0x0A, 0x0B, 0x0C, 0x0A, 0x0B, 0x0C]);
    }
}
