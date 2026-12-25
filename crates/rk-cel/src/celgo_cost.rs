//! cel-go compatible worst-case static cost of a compiled expression.
//!
//! [`crate::cost`] is this engine's own sound worst-case model, in units of
//! the bytes a Kubernetes object can hold. Admission of a DRA device selector
//! needs a different number: the one upstream compares against
//! `resource.CELSelectorExpressionMaxCost`, i.e. the `Max` of cel-go's
//! `checker.Cost` (v0.29, `checker/cost.go`) run with
//!
//! * the Kubernetes library estimator
//!   (`k8s.io/apiserver/pkg/cel/library/cost.go`, `EstimateCallCost`),
//! * the estimators the `ext.Sets` and `ext.Lists` (version 3) libraries of
//!   the Kubernetes base environment register for their own overloads, and
//! * the DRA size estimator (`k8s.io/dynamic-resource-allocation/cel`,
//!   `sizeEstimator.EstimateSize`), which reads the size of everything
//!   reachable from a declared variable from that variable's declaration.
//!
//! This module ports that computation onto the engine's AST. cel-go costs the
//! macro-expanded tree; the comprehension macros are kept compact here, so
//! their expansion (`@result`, `@not_strictly_false`, the list appends of
//! `map` / `filter`) is costed by formula. Sizes come from the bounds of the
//! [`CelType`] a variable was declared with in the [`CompileEnv`]; a declared
//! [`CelType::Dyn`] leaf is upstream's `any` attribute value, whose size
//! bound the caller passes in.
//!
//! Admission of `x-kubernetes-validations` uses the same computation with the
//! size estimator of `apiextensions-apiserver` (`schema/cel/compilation.go`),
//! where a value without a declared bound is as large as one request allows
//! ([`request_max_size`]).
//!
//! Cold path: runs once per admitted expression, never during evaluation.

use crate::ast::{
    BinaryOp, CompKind, CompKind2, Expr, ExprArena, ExprId, SELECT_OPTIONAL, SELECT_TEST_ONLY,
    TwoVarComp, UnaryOp,
};
use crate::cost::MAX_K8S_OBJECT_BYTES;
use crate::error::{CelError, CelErrorKind, err_cold};
use crate::schema::{CelType, MapSchema, UNBOUNDED};
use crate::typecheck::{CompileEnv, is_builtin_namespace};

/// `common.ListCreateBaseCost`.
const LIST_CREATE_COST: u64 = 10;
/// `common.MapCreateBaseCost`.
const MAP_CREATE_COST: u64 = 30;
/// `common.StringTraversalCostFactor`.
const STRING_TRAVERSAL: f64 = 0.1;
/// `common.RegexStringLengthCostFactor`.
const REGEX_LENGTH: f64 = 0.25;
/// `cel.MaxFormatSize`.
const MAX_FORMAT_SIZE: u64 = 64;
/// `cel.MaxNameFormatRegexSize * common.RegexStringLengthCostFactor`.
const NAME_FORMAT_REGEX_COST: f64 = 32.0;

/// `multiplyByCostFactor`: `ceil(x * y)` in `float64`, saturating. The float
/// arithmetic is deliberate: `30 * 0.1` is `3.0000000000000004` there, so the
/// result is 4, and an integer formula would not reproduce upstream's number.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn mul_factor(x: u64, y: f64) -> u64 {
    /// `math.MaxUint64` as `float64`: 2^64, written as the shortest literal
    /// that reads back as exactly that value.
    const TWO_64: f64 = 18_446_744_073_709_552_000.0;
    let xf = x as f64;
    if xf > 0.0 && y > 0.0 && xf > TWO_64 / y {
        return u64::MAX;
    }
    let ceil = (xf * y).ceil();
    if ceil >= TWO_64 {
        return u64::MAX;
    }
    // In range and non-negative by the checks above.
    ceil as u64
}

/// `checker.SizeEstimate`: what CEL's `size()` can return for a value.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct Size {
    min: u64,
    max: u64,
}

impl Size {
    /// `unknownSizeEstimate`.
    const UNKNOWN: Self = Self {
        min: 0,
        max: u64::MAX,
    };

    const fn fixed(n: u64) -> Self {
        Self { min: n, max: n }
    }

    const fn add(self, o: Self) -> Self {
        Self {
            min: self.min.saturating_add(o.min),
            max: self.max.saturating_add(o.max),
        }
    }

    const fn mul(self, o: Self) -> Self {
        Self {
            min: self.min.saturating_mul(o.min),
            max: self.max.saturating_mul(o.max),
        }
    }

    fn union(self, o: Self) -> Self {
        Self {
            min: self.min.min(o.min),
            max: self.max.max(o.max),
        }
    }
}

/// `entrySizeEstimate`: the key / element sizes of a list or map built by the
/// expression itself.
#[derive(Copy, Clone, Debug)]
struct Entry {
    list: bool,
    key: Size,
    val: Size,
}

fn entry_union(a: Option<Entry>, b: Option<Entry>) -> Option<Entry> {
    let (a, b) = (a?, b?);
    Some(Entry {
        list: a.list,
        key: a.key.union(b.key),
        val: a.val.union(b.val),
    })
}

/// What cel-go tracks per expression id: the field path (here the declared
/// type the path leads to), the computed size and the computed entry sizes.
#[derive(Copy, Clone, Default)]
struct NodeInfo<'a> {
    decl: Option<&'a CelType>,
    size: Option<Size>,
    entry: Option<Entry>,
}

/// `localVar`: an iteration or `cel.bind` variable in scope.
#[derive(Copy, Clone)]
struct Local<'a> {
    name: u32,
    decl: Option<&'a CelType>,
    size: Option<Size>,
    entry: Option<Entry>,
}

/// Where the size of a declared value comes from.
#[derive(Copy, Clone)]
pub(crate) enum SizeModel {
    /// The declared bounds; a [`CelType::Dyn`] value has the given size.
    Declared { any_max: u64 },
    /// The declared bounds, or what fits in one request (a CRD schema).
    Request,
}

/// Upstream `DeclType.MinSerializedSize` of a schema: the fewest bytes a value
/// takes in a request.
fn request_min_size(ty: &CelType, depth: usize) -> u64 {
    if depth > 128 {
        return 1;
    }
    match ty {
        CelType::String { .. } | CelType::Bytes { .. } | CelType::List(_) | CelType::Map(_) => 2,
        CelType::Duration => 3,
        // The shorter of the two formats: `date` and `date-time` are one type here.
        CelType::Timestamp => 12,
        CelType::Bool => 4,
        CelType::Optional(inner) => request_min_size(inner, depth + 1),
        CelType::Object(obj) => obj
            .fields()
            .iter()
            .filter(|(name, _)| obj.is_field_required(name))
            .fold(2, |sum, (name, field)| {
                sum.saturating_add(name.len() as u64)
                    .saturating_add(request_min_size(field, depth + 1))
                    .saturating_add(4)
            }),
        _ => 1,
    }
}

/// Upstream `DeclType.MaxElements` of a schema (`apiserver/pkg/cel/common/schemas.go`).
/// It is 0 for objects and numbers, so comparing two objects is all but free.
fn request_max_size(ty: &CelType) -> u64 {
    // Without the two delimiters of a string, list or map.
    const REQUEST: u64 = MAX_K8S_OBJECT_BYTES - 2;
    match ty {
        // `maxLength` counts characters, of up to four bytes each.
        CelType::String { max_length } if *max_length != UNBOUNDED => max_length.saturating_mul(4),
        CelType::Bytes { max_length } if *max_length != UNBOUNDED => *max_length,
        CelType::List(list) if list.max_items != UNBOUNDED => list.max_items,
        CelType::Map(map) if map.max_properties != UNBOUNDED => map.max_properties,
        CelType::List(list) => REQUEST / request_min_size(&list.elem, 0).saturating_add(1),
        CelType::Map(map) => REQUEST / request_min_size(&map.value, 0).saturating_add(6),
        CelType::Duration | CelType::Timestamp => 32,
        CelType::Optional(inner) => request_max_size(inner),
        CelType::Object(_) | CelType::Bool | CelType::Int | CelType::Uint | CelType::Double => 0,
        _ => REQUEST,
    }
}

struct Coster<'a> {
    arena: &'a ExprArena,
    types: &'a [CelType],
    env: &'a CompileEnv,
    sizes: SizeModel,
    info: Vec<NodeInfo<'a>>,
    locals: Vec<Local<'a>>,
}

/// `isScalar`: a type whose size is 1 whatever the value (a type itself since
/// cel-go v0.33, so `type(a) == type(b)` has a bounded cost).
fn is_scalar(ty: &CelType) -> bool {
    match ty {
        CelType::Bool
        | CelType::Double
        | CelType::Duration
        | CelType::Int
        | CelType::Timestamp
        | CelType::Type
        | CelType::Uint => true,
        CelType::Optional(inner) => is_scalar(inner),
        _ => false,
    }
}

const fn is_stringish(ty: &CelType) -> bool {
    matches!(
        ty,
        CelType::String { .. } | CelType::Bytes { .. } | CelType::IntOrString
    )
}

const fn is_dyn(ty: &CelType) -> bool {
    matches!(ty, CelType::Dyn)
}

/// `uint64(i)` of Go: a negative literal wraps.
const fn go_uint64(i: i64) -> u64 {
    u64::from_ne_bytes(i.to_ne_bytes())
}

impl<'a> Coster<'a> {
    fn ty(&self, id: ExprId) -> &'a CelType {
        const DYN: &CelType = &CelType::Dyn;
        self.types.get(id.as_usize()).unwrap_or(DYN)
    }

    fn info(&self, id: ExprId) -> NodeInfo<'a> {
        self.info.get(id.as_usize()).copied().unwrap_or_default()
    }

    fn set_decl(&mut self, id: ExprId, decl: Option<&'a CelType>) {
        if let Some(slot) = self.info.get_mut(id.as_usize()) {
            slot.decl = decl;
        }
    }

    fn set_size(&mut self, id: ExprId, size: Option<Size>) {
        if let (Some(slot), Some(size)) = (self.info.get_mut(id.as_usize()), size) {
            slot.size = Some(size);
        }
    }

    fn set_entry(&mut self, id: ExprId, entry: Option<Entry>) {
        if let (Some(slot), Some(entry)) = (self.info.get_mut(id.as_usize()), entry) {
            slot.entry = Some(entry);
        }
    }

    fn local(&self, name: u32) -> Option<Local<'a>> {
        self.locals.iter().rev().find(|l| l.name == name).copied()
    }

    /// What the keys of a declared map are declared as. Upstream gives the keys
    /// of a CRD map a type without a size bound, which its estimator reads as 0.
    fn key_decl(&self, map: &'a MapSchema) -> &'a CelType {
        const REQUEST_KEY: &CelType = &CelType::String { max_length: 0 };
        match self.sizes {
            SizeModel::Declared { .. } => &map.key,
            SizeModel::Request => REQUEST_KEY,
        }
    }

    /// `sizeEstimator.EstimateSize` for a resolved path: the declared bound.
    fn decl_size(&self, decl: &CelType) -> Size {
        let any_max = match self.sizes {
            SizeModel::Declared { any_max } => any_max,
            SizeModel::Request => {
                return Size {
                    min: 0,
                    max: request_max_size(decl),
                };
            }
        };
        let max = match decl {
            CelType::String { max_length } | CelType::Bytes { max_length } => *max_length,
            CelType::List(list) => list.max_items,
            CelType::Map(map) => map.max_properties,
            CelType::Dyn => any_max,
            CelType::Bool => 1,
            _ => 0,
        };
        Size { min: 0, max }
    }

    /// `computeSize`: computed size, literal size, declared size, scalar
    /// size, then the size a local variable was bound with.
    fn compute_size(&self, id: ExprId) -> Option<Size> {
        let info = self.info(id);
        if info.size.is_some() {
            return info.size;
        }
        let expr = self.arena.node(id)?;
        match expr {
            Expr::StringLit(idx) => {
                return Some(Size::fixed(self.arena.str_at(idx).chars().count() as u64));
            }
            Expr::BytesLit(idx) => {
                return Some(Size::fixed(self.arena.bytes_at(idx).len() as u64));
            }
            Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Uint(_) | Expr::Double(_) => {
                return Some(Size::fixed(1));
            }
            Expr::List { len, .. } | Expr::Map { len, .. } => {
                return Some(Size::fixed(u64::from(len)));
            }
            _ if self.is_literal(id) => return Some(Size::fixed(1)),
            _ => {}
        }
        if let Some(decl) = info.decl {
            return Some(self.decl_size(decl));
        }
        if is_scalar(self.ty(id)) {
            return Some(Size::fixed(1));
        }
        if let Expr::Ident(name) = expr {
            return self.local(name).and_then(|l| l.size);
        }
        None
    }

    fn size_or_unknown(&self, id: ExprId) -> Size {
        self.compute_size(id).unwrap_or(Size::UNKNOWN)
    }

    /// `computeEntrySize`.
    fn entry_of(&self, id: ExprId) -> Option<Entry> {
        let info = self.info(id);
        if info.entry.is_some() {
            return info.entry;
        }
        match self.arena.node(id)? {
            Expr::Ident(name) => self.local(name).and_then(|l| l.entry),
            _ => None,
        }
    }

    /// A constant: cel-go's parser folds a negated numeric literal.
    fn is_literal(&self, id: ExprId) -> bool {
        match self.arena.node(id) {
            Some(
                Expr::Null
                | Expr::Bool(_)
                | Expr::Int(_)
                | Expr::Uint(_)
                | Expr::Double(_)
                | Expr::StringLit(_)
                | Expr::BytesLit(_),
            ) => true,
            Some(Expr::Unary {
                op: UnaryOp::Neg,
                operand,
            }) => matches!(
                self.arena.node(operand),
                Some(Expr::Int(_) | Expr::Double(_))
            ),
            _ => false,
        }
    }

    /// A non-negative integer literal (`nodeAsUintValue`).
    fn literal_uint(&self, id: ExprId, default: u64) -> u64 {
        match self.arena.node(id) {
            Some(Expr::Int(i)) => u64::try_from(i).unwrap_or(0),
            Some(Expr::Unary {
                op: UnaryOp::Neg,
                operand,
            }) if matches!(self.arena.node(operand), Some(Expr::Int(_))) => 0,
            _ => default,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn cost(&mut self, id: ExprId) -> Result<u64, CelError> {
        let arena = self.arena;
        let Some(expr) = arena.node(id) else {
            return Ok(0);
        };
        if self.is_literal(id) {
            return Ok(0);
        }
        match expr {
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Uint(_)
            | Expr::Double(_)
            | Expr::StringLit(_)
            | Expr::BytesLit(_) => Ok(0),
            Expr::Ident(name) => {
                let decl = match self.local(name) {
                    Some(local) => local.decl,
                    None => match (self.sizes, arena.str_at(name)) {
                        (SizeModel::Request, "self" | "oldSelf") => Some(&self.env.self_type),
                        (_, name) => self.env.vars.get(name),
                    },
                };
                self.set_decl(id, decl);
                Ok(1)
            }
            Expr::List { start, len } => {
                let mut sum = LIST_CREATE_COST;
                let mut item = Size {
                    min: if len == 0 { 0 } else { u64::MAX },
                    max: 0,
                };
                for &elem in arena.arg_slice(start, len) {
                    sum = sum.saturating_add(self.cost(elem)?);
                    item = item.union(self.size_or_unknown(elem));
                }
                self.set_entry(
                    id,
                    Some(Entry {
                        list: true,
                        key: Size::fixed(1),
                        val: item,
                    }),
                );
                Ok(sum)
            }
            Expr::Map { start, len } => {
                let mut sum = MAP_CREATE_COST;
                let floor = if len == 0 { 0 } else { u64::MAX };
                let mut key = Size { min: floor, max: 0 };
                let mut val = Size { min: floor, max: 0 };
                for entry in arena.map_slice(start, len) {
                    sum = sum.saturating_add(self.cost(entry.key)?);
                    sum = sum.saturating_add(self.cost(entry.value)?);
                    key = key.union(self.size_or_unknown(entry.key));
                    val = val.union(self.size_or_unknown(entry.value));
                }
                self.set_entry(
                    id,
                    Some(Entry {
                        list: false,
                        key,
                        val,
                    }),
                );
                Ok(sum)
            }
            Expr::Unary { operand, .. } => {
                let sum = self.cost(operand)?.saturating_add(1);
                let size = self.compute_size(id);
                self.set_size(id, size);
                Ok(sum)
            }
            Expr::Binary { op, lhs, rhs } => self.cost_binary(id, op, lhs, rhs),
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => {
                let c = self.cost(cond)?;
                let t = self.cost(then_br)?;
                let e = self.cost(else_br)?;
                let size = self
                    .size_or_unknown(then_br)
                    .union(self.size_or_unknown(else_br));
                let entry = entry_union(self.entry_of(then_br), self.entry_of(else_br));
                self.set_entry(id, entry);
                self.set_size(id, Some(size));
                Ok(c.saturating_add(t.max(e)))
            }
            Expr::Select {
                operand,
                field,
                flags,
            } => {
                let sum = self.cost(operand)?;
                if (flags & SELECT_TEST_ONLY) != 0 {
                    // `PresenceTestHasCost(false)` in the Kubernetes base
                    // environment: `has()` adds nothing to its operand.
                    return Ok(sum);
                }
                if (flags & SELECT_OPTIONAL) != 0 {
                    // The `_?._` call.
                    return Ok(sum.saturating_add(1));
                }
                let decl = match self.info(operand).decl {
                    Some(CelType::Object(obj)) => {
                        obj.lookup_cel_field(arena.str_at(field)).map(|(_, ty)| ty)
                    }
                    // The DRA estimator: a name selected from a map of `any`
                    // values has the size bound of the value type.
                    Some(CelType::Map(map)) if is_dyn(&map.value) => Some(&map.value),
                    _ => None,
                };
                self.set_decl(id, decl);
                let keyed = matches!(self.ty(operand), CelType::Map(_) | CelType::Object(_));
                Ok(sum.saturating_add(u64::from(keyed)))
            }
            Expr::Index {
                operand,
                index,
                optional,
            } => {
                let sum = self
                    .cost(operand)?
                    .saturating_add(self.cost(index)?)
                    .saturating_add(1);
                if !optional {
                    let decl = match self.info(operand).decl {
                        Some(CelType::List(list)) => Some(&list.elem),
                        Some(CelType::Map(map)) => Some(&map.value),
                        _ => None,
                    };
                    self.set_decl(id, decl);
                    let size = self
                        .entry_of(operand)
                        .map(|e| e.val)
                        .or_else(|| self.compute_size(id));
                    self.set_size(id, size);
                }
                Ok(sum)
            }
            Expr::Call {
                target,
                func,
                args_start,
                args_len,
            } => self.cost_call(id, target, func, arena.arg_slice(args_start, args_len)),
            Expr::Comprehension {
                iter_range,
                iter_var,
                kind,
                filter,
                body,
            } => self.cost_comprehension(id, iter_range, iter_var, kind, filter, body),
            Expr::Comprehension2(idx) => match arena.two_var_comp(idx) {
                Some(comp) => self.cost_comprehension2(id, comp),
                None => Ok(0),
            },
            Expr::Bind { var, init, body } => self.cost_bind(id, var, init, body),
        }
    }

    /// `costBind` for `cel.bind(v, init, body)` and `sortBy`: an empty
    /// iteration range (`LIST_CREATE_COST`), the initializer, and the body with
    /// the variable in scope.
    fn cost_bind(
        &mut self,
        id: ExprId,
        var: u32,
        init: ExprId,
        body: ExprId,
    ) -> Result<u64, CelError> {
        let init_cost = self.cost(init)?;
        self.locals.push(Local {
            name: var,
            decl: self.info(init).decl,
            size: self.compute_size(init),
            entry: self.entry_of(init),
        });
        let body_cost = self.cost(body);
        self.locals.pop();
        let body_cost = body_cost?;
        let decl = self.info(body).decl;
        let size = self.compute_size(body);
        let entry = self.entry_of(body);
        self.set_decl(id, decl);
        self.set_size(id, size);
        self.set_entry(id, entry);
        Ok(LIST_CREATE_COST
            .saturating_add(init_cost)
            .saturating_add(body_cost))
    }

    fn cost_binary(
        &mut self,
        id: ExprId,
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
    ) -> Result<u64, CelError> {
        let args = self.cost(lhs)?.saturating_add(self.cost(rhs)?);
        let (lt, rt) = (self.ty(lhs), self.ty(rhs));
        let (ls, rs) = (self.size_or_unknown(lhs), self.size_or_unknown(rhs));
        // `min(lhs, rhs) * StringTraversalCostFactor`: the cost of comparing
        // two strings, byte sequences or (for `==`) anything else.
        let compare = mul_factor(ls.max.min(rs.max), STRING_TRAVERSAL);
        let call = match op {
            BinaryOp::Or | BinaryOp::And => 0,
            BinaryOp::Eq | BinaryOp::Ne => {
                let known = if op == BinaryOp::Eq && lt == rt {
                    match lt {
                        CelType::Quantity | CelType::Semver | CelType::Ip | CelType::Cidr => {
                            Some(1)
                        }
                        CelType::Format => Some(mul_factor(MAX_FORMAT_SIZE, STRING_TRAVERSAL)),
                        // Upstream reads the right-hand size twice.
                        CelType::Url => Some(mul_factor(
                            self.compute_size(rhs).map_or(1, |s| s.max),
                            STRING_TRAVERSAL,
                        )),
                        _ => None,
                    }
                } else {
                    None
                };
                known.unwrap_or(compare)
            }
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                // Only the string and bytes overloads depend on the operand
                // sizes; an `any` operand keeps every overload it can take.
                match (
                    is_stringish(lt) || is_dyn(lt),
                    is_stringish(rt) || is_dyn(rt),
                ) {
                    (true, true) if is_dyn(lt) && is_dyn(rt) => compare.max(1),
                    (true, true) => compare,
                    _ => 1,
                }
            }
            BinaryOp::In => match rt {
                CelType::List(_) => rs.max,
                CelType::Dyn => rs.max.max(1),
                _ => 1,
            },
            BinaryOp::Add => {
                let sum = ls.add(rs);
                let concat = mul_factor(sum.max, STRING_TRAVERSAL);
                let is_list = |t: &CelType| matches!(t, CelType::List(_));
                if is_dyn(lt) && is_dyn(rt) {
                    self.set_size(id, Some(sum));
                    compare_free_max(concat)
                } else if (is_stringish(lt) && (is_stringish(rt) || is_dyn(rt)))
                    || (is_dyn(lt) && is_stringish(rt))
                {
                    self.set_size(id, Some(sum));
                    concat
                } else if (is_list(lt) && (is_list(rt) || is_dyn(rt)))
                    || (is_dyn(lt) && is_list(rt))
                {
                    let entry = entry_union(self.entry_of(lhs), self.entry_of(rhs));
                    self.set_entry(id, entry);
                    self.set_size(id, Some(sum));
                    1
                } else {
                    1
                }
            }
            BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => 1,
        };
        let size = self.compute_size(id);
        self.set_size(id, size);
        Ok(args.saturating_add(call))
    }

    fn cost_call(
        &mut self,
        id: ExprId,
        target: ExprId,
        func: u32,
        args: &'a [ExprId],
    ) -> Result<u64, CelError> {
        let arena = self.arena;
        let name = arena.str_at(func);
        // `dyn(x)` only disables type checking.
        if let (false, "dyn", [arg]) = (target.is_present(), name, args) {
            let sum = self.cost(*arg)?.saturating_add(1);
            let (size, entry) = (self.compute_size(*arg), self.entry_of(*arg));
            self.set_size(id, size);
            self.set_entry(id, entry);
            return Ok(sum);
        }
        // `lists.range(n)`, `sets.contains(a, b)`, ...: a namespaced global
        // function, not a method on a value.
        let namespace = match arena.node(target) {
            Some(Expr::Ident(idx)) => {
                let ns = arena.str_at(idx);
                (is_builtin_namespace(ns)
                    && self.local(idx).is_none()
                    && !self.env.vars.contains_key(ns))
                .then_some(ns)
            }
            _ => None,
        };
        let receiver = (target.is_present() && namespace.is_none()).then_some(target);
        let mut sum = 0u64;
        if let Some(receiver) = receiver {
            sum = sum.saturating_add(self.cost(receiver)?);
        }
        for &arg in args {
            sum = sum.saturating_add(self.cost(arg)?);
        }
        let (call, result) = match namespace {
            Some(ns) => self.namespaced_call(ns, name, args),
            None => self.plain_call(name, receiver, args),
        };
        let size = result.or_else(|| self.compute_size(id));
        self.set_size(id, size);
        Ok(sum.saturating_add(call))
    }

    /// `estimateAllocatingListCall`.
    fn allocating_list_call(factor: f64, size: Size) -> (u64, Option<Size>) {
        (
            mul_factor(size.max, factor)
                .saturating_add(1)
                .saturating_add(LIST_CREATE_COST),
            Some(size),
        )
    }

    fn namespaced_call(&self, ns: &str, name: &str, args: &[ExprId]) -> (u64, Option<Size>) {
        let size = |i: usize| {
            args.get(i)
                .map_or(Size::UNKNOWN, |&a| self.size_or_unknown(a))
        };
        match (ns, name, args.len()) {
            // `estimateSetsCost`.
            ("sets", "contains" | "intersects", 2) => (
                mul_factor(size(0).mul(size(1)).max, 1.0).saturating_add(1),
                None,
            ),
            ("sets", "equivalent", 2) => (
                mul_factor(size(0).mul(size(1)).max, 2.0).saturating_add(1),
                None,
            ),
            ("lists", "range", 1) => {
                let n = args
                    .first()
                    .map_or(u64::MAX, |&a| self.literal_uint(a, u64::MAX));
                Self::allocating_list_call(1.0, Size::fixed(n))
            }
            ("ip", "isCanonical", 1..) => (mul_factor(size(0).max, 2.0 * STRING_TRAVERSAL), None),
            _ => (1, None),
        }
    }

    /// The element of a list-typed node: its type and declared size.
    fn list_element(&self, list: ExprId) -> Option<(&'a CelType, Size)> {
        let CelType::List(schema) = self.ty(list) else {
            return None;
        };
        let size = match self.info(list).decl {
            Some(CelType::List(decl)) => self.decl_size(&decl.elem),
            _ => Size::UNKNOWN,
        };
        Some((&schema.elem, size))
    }

    /// `EstimateCallCost` of the Kubernetes library, the `ext.Lists`
    /// estimators, then cel-go's own `functionCost`. The arms stay grouped by
    /// the upstream estimator they port, also where two of them cost the
    /// same.
    #[allow(clippy::too_many_lines, clippy::match_same_arms)]
    fn plain_call(
        &self,
        name: &str,
        receiver: Option<ExprId>,
        args: &[ExprId],
    ) -> (u64, Option<Size>) {
        let size = |i: usize| {
            args.get(i)
                .map_or(Size::UNKNOWN, |&a| self.size_or_unknown(a))
        };
        let arg_ty = |i: usize| args.get(i).map(|&a| self.ty(a));
        let traverse = |s: Size| mul_factor(s.max, STRING_TRAVERSAL);
        let target = receiver.map(|r| self.size_or_unknown(r));
        match (name, target, args.len()) {
            (
                "isSorted" | "sum" | "max" | "min" | "indexOf" | "lastIndexOf" | "includes",
                Some(sz),
                _,
            ) => {
                let element = receiver.and_then(|r| self.list_element(r));
                let cost = match element {
                    Some((elem, elem_size)) => {
                        let mut per = 1u64;
                        if matches!(elem, CelType::String { .. } | CelType::Bytes { .. }) {
                            per = per.saturating_add(traverse(elem_size));
                        }
                        sz.max.saturating_mul(per)
                    }
                    None if name == "includes" => sz.max,
                    None => traverse(sz),
                };
                (cost, None)
            }
            ("url", None, 1) => (traverse(size(0)), Some(size(0))),
            // A component of the URL is no longer than the URL.
            ("getScheme" | "getHostname" | "getHost" | "getPort" | "getQuery", Some(sz), _) => {
                (1, Some(sz))
            }
            // Percent-encoding makes up to three characters of one.
            ("getEscapedPath", Some(sz), _) => (1, Some(sz.mul(Size { min: 1, max: 3 }))),
            ("lowerAscii" | "upperAscii" | "substring" | "trim", Some(sz), _) => {
                (traverse(sz), Some(sz))
            }
            ("replace", Some(sz), 2..) => {
                let (from, to) = (size(0), size(1));
                let mut count = Size::fixed(0);
                let mut retained = Size::fixed(0);
                if from.min == 0 {
                    count.max = sz.max.saturating_add(1);
                    retained.max = sz.max;
                } else if to.max <= from.min {
                    retained.max = sz.max;
                } else {
                    count.max = sz.max.div_ceil(from.min);
                }
                if from.max == 0 {
                    count.min = sz.min.saturating_add(1);
                    retained.min = sz.min;
                } else if from.max <= to.min {
                    retained.min = sz.min;
                } else {
                    count.min = sz.min.div_ceil(from.max);
                }
                (
                    mul_factor(sz.max, 2.0 * STRING_TRAVERSAL),
                    Some(count.mul(to).add(retained)),
                )
            }
            ("split", Some(sz), _) => {
                let max = match args.get(1).and_then(|&a| self.arena.node(a)) {
                    Some(Expr::Int(limit)) => go_uint64(limit),
                    Some(Expr::Unary {
                        op: UnaryOp::Neg,
                        operand,
                    }) => match self.arena.node(operand) {
                        Some(Expr::Int(limit)) => go_uint64(limit.wrapping_neg()),
                        _ => sz.max,
                    },
                    _ => sz.max,
                };
                (
                    mul_factor(sz.max, 2.0 * STRING_TRAVERSAL),
                    Some(Size { min: 0, max }),
                )
            }
            ("join", Some(list_size), _) => {
                let mut out = Size::fixed(0);
                if let Some((_, elem_size)) = receiver.and_then(|r| self.list_element(r)) {
                    out = list_size.mul(elem_size);
                }
                if !args.is_empty() {
                    let separators = Size {
                        min: list_size.min.saturating_sub(1),
                        max: list_size.max.saturating_sub(1),
                    };
                    out = out.add(size(0).mul(separators));
                }
                (traverse(out), Some(out))
            }
            ("find" | "findAll", Some(sz), 1..) => (
                traverse(sz.add(Size::fixed(1)))
                    .saturating_mul(mul_factor(size(0).max, REGEX_LENGTH)),
                Some(Size {
                    min: 0,
                    max: sz.max,
                }),
            ),
            (
                "cidr" | "isIP" | "isCIDR" | "quantity" | "isQuantity" | "semver" | "isSemver",
                _,
                1..,
            )
            | ("ip", None, 1..) => (traverse(size(0)), None),
            ("containsIP" | "containsCIDR", _, 1..) => {
                // Two addresses of 4 to 16 bytes; a CIDR adds its mask and
                // the prefix length comparison.
                let mut cost = mul_factor(32, STRING_TRAVERSAL);
                if name == "containsCIDR" {
                    cost = cost
                        .saturating_add(mul_factor(16, STRING_TRAVERSAL))
                        .saturating_add(1);
                }
                if matches!(arg_ty(0), Some(CelType::String { .. })) {
                    cost = cost.saturating_add(traverse(size(0)));
                }
                (cost, None)
            }
            ("validate", _, 1..) => (mul_factor(traverse(size(0)), NAME_FORMAT_REGEX_COST), None),
            // `ext.Lists` version 3.
            ("slice", Some(sz), 2) => {
                let start = args.first().map_or(0, |&a| self.literal_uint(a, 0));
                let end = args
                    .get(1)
                    .map_or(sz.max, |&a| self.literal_uint(a, sz.max));
                Self::allocating_list_call(1.0, Size::fixed(end.wrapping_sub(start)))
            }
            ("flatten", Some(sz), 0) => Self::allocating_list_call(1.0, sz),
            ("flatten", Some(sz), 1) => {
                let depth = args
                    .first()
                    .map_or(u64::MAX, |&a| self.literal_uint(a, u64::MAX));
                (
                    mul_factor(sz.max, 1.0)
                        .saturating_mul(depth)
                        .saturating_add(1)
                        .saturating_add(LIST_CREATE_COST),
                    Some(sz),
                )
            }
            ("reverse", Some(sz), 0) if receiver.is_some_and(|r| !is_stringish(self.ty(r))) => {
                Self::allocating_list_call(1.0, sz)
            }
            ("distinct", Some(sz), 0) => Self::allocating_list_call(2.0, sz.mul(sz)),
            ("sort", Some(sz), 0) => {
                let stringy = receiver
                    .and_then(|r| self.list_element(r))
                    .is_some_and(|(elem, _)| is_stringish(elem));
                let factor = if stringy { 2.0 + STRING_TRAVERSAL } else { 2.0 };
                Self::allocating_list_call(factor, sz.mul(sz))
            }
            ("@sortByAssociatedKeys", Some(_), 1) => {
                let key_sz = size(0);
                let stringy = args
                    .first()
                    .and_then(|&a| self.list_element(a))
                    .is_some_and(|(elem, _)| is_stringish(elem));
                let factor = if stringy { 2.0 + STRING_TRAVERSAL } else { 2.0 };
                Self::allocating_list_call(factor, key_sz.mul(key_sz))
            }
            // cel-go's own O(n) and O(nm) functions.
            ("startsWith" | "endsWith", _, 1) => (traverse(size(0)), None),
            ("matches", Some(sz), 1) => (
                traverse(sz.add(Size::fixed(1)))
                    .saturating_mul(mul_factor(size(0).max, REGEX_LENGTH)),
                None,
            ),
            ("matches", None, 2) => (
                traverse(size(0).add(Size::fixed(1)))
                    .saturating_mul(mul_factor(size(1).max, REGEX_LENGTH)),
                None,
            ),
            ("contains", Some(sz), 1) => (traverse(sz).saturating_mul(traverse(size(0))), None),
            ("format", Some(sz), _) => (traverse(sz), None),
            ("bytes", None, 1) => match arg_ty(0) {
                Some(CelType::String { .. }) => (
                    traverse(size(0)),
                    Some(Size {
                        min: size(0).min,
                        max: size(0).max.saturating_mul(4),
                    }),
                ),
                Some(CelType::Dyn) => (traverse(size(0)).max(1), None),
                _ => (1, None),
            },
            ("string", None, 1) => match arg_ty(0) {
                Some(CelType::Bytes { .. }) => (
                    traverse(size(0)),
                    Some(Size {
                        min: size(0).min / 4,
                        max: size(0).max,
                    }),
                ),
                Some(CelType::Dyn) => (traverse(size(0)).max(1), None),
                _ => (1, None),
            },
            // Everything else is O(1).
            _ => (1, None),
        }
    }

    fn cost_comprehension(
        &mut self,
        id: ExprId,
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<u64, CelError> {
        let range_cost = self.cost(iter_range)?;
        let range = self.info(iter_range);
        if matches!(range.decl, Some(CelType::Dyn)) {
            // cel-go's checker: the range of a comprehension must be a list,
            // a map or `dyn`; a declared `any` value (typed `dyn` here) is
            // none of them.
            return Err(err_cold(
                CelErrorKind::TypeError,
                "expression of type 'any' cannot be range of a comprehension (must be list, map, or dynamic)",
            ));
        }
        let count = self.size_or_unknown(iter_range);
        let entry = self.entry_of(iter_range);
        let range_ty = self.ty(iter_range);
        let is_list = entry.map_or(matches!(range_ty, CelType::List(_)), |e| e.list);
        let var_decl = match range.decl {
            Some(CelType::List(list)) if is_list => Some(&list.elem),
            Some(CelType::Map(map)) if !is_list => Some(self.key_decl(map)),
            _ => None,
        };
        let var_size = entry.map(|e| if is_list { e.val } else { e.key });
        self.locals.push(Local {
            name: iter_var,
            decl: var_decl,
            size: var_size,
            entry: None,
        });
        let parts = self.comprehension_parts(kind, filter, body);
        self.locals.pop();
        let (init, per_item, result, item) = parts?;

        // The size of what the macro produces.
        match kind {
            CompKind::All | CompKind::Exists | CompKind::ExistsOne => {
                self.set_size(id, Some(Size::fixed(1)));
            }
            CompKind::Filter | CompKind::Map | CompKind::MapFilter => {
                let item = match kind {
                    // `filter` appends the iteration variable itself.
                    CompKind::Filter => {
                        let var_ty = match range_ty {
                            CelType::List(list) => Some(&list.elem),
                            CelType::Map(map) => Some(&map.key),
                            _ => None,
                        };
                        var_decl
                            .map(|d| self.decl_size(d))
                            .or_else(|| var_ty.is_some_and(is_scalar).then_some(Size::fixed(1)))
                            .or(var_size)
                            .unwrap_or(Size::UNKNOWN)
                    }
                    _ => item,
                };
                self.set_size(id, Some(count));
                self.set_entry(
                    id,
                    Some(Entry {
                        list: true,
                        key: Size::fixed(1),
                        // Joined with the empty accumulator.
                        val: Size {
                            min: 0,
                            max: item.max,
                        },
                    }),
                );
            }
        }
        Ok(range_cost
            .saturating_add(init)
            .saturating_add(count.max.saturating_mul(per_item))
            .saturating_add(result))
    }

    /// `(accumulator init, loop condition + step, result, appended item
    /// size)` of a macro, from cel-go's expansion:
    ///
    /// | macro | init | condition | step | result |
    /// |---|---|---|---|---|
    /// | `all` | `true` | `@not_strictly_false(@result)` | `@result && p` | `@result` |
    /// | `exists` | `false` | `@not_strictly_false(!@result)` | `@result \|\| p` | `@result` |
    /// | `exists_one` | `0` | `true` | `p ? @result + 1 : @result` | `@result == 1` |
    /// | `map` | `[]` | `true` | `@result + [t]` | `@result` |
    /// | `map` (filtered) | `[]` | `true` | `p ? @result + [t] : @result` | `@result` |
    /// | `filter` | `[]` | `true` | `p ? @result + [x] : @result` | `@result` |
    fn comprehension_parts(
        &mut self,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<(u64, u64, u64, Size), CelError> {
        /// `@result + [e]` without `e`: the accumulator, the list and the
        /// concatenation.
        const APPEND: u64 = 1 + LIST_CREATE_COST + 1;
        let body_cost = self.cost(body)?;
        Ok(match kind {
            CompKind::All => (0, body_cost.saturating_add(3), 1, Size::fixed(1)),
            CompKind::Exists => (0, body_cost.saturating_add(4), 1, Size::fixed(1)),
            CompKind::ExistsOne => (0, body_cost.saturating_add(2), 2, Size::fixed(1)),
            CompKind::Map => (
                LIST_CREATE_COST,
                body_cost.saturating_add(APPEND),
                1,
                self.size_or_unknown(body),
            ),
            CompKind::MapFilter => {
                let filter_cost = self.cost(filter)?;
                (
                    LIST_CREATE_COST,
                    filter_cost.saturating_add(body_cost).saturating_add(APPEND),
                    1,
                    self.size_or_unknown(body),
                )
            }
            // The appended element is the iteration variable (an identifier).
            CompKind::Filter => (
                LIST_CREATE_COST,
                body_cost.saturating_add(APPEND + 1),
                1,
                Size::UNKNOWN,
            ),
        })
    }

    fn comprehension2_parts(
        &mut self,
        comp: TwoVarComp,
    ) -> Result<(u64, u64, u64, Size, Option<Entry>), CelError> {
        const APPEND: u64 = 1 + LIST_CREATE_COST + 1;
        let body_cost = self.cost(comp.body)?;
        let filter_cost = if comp.filter.is_present() {
            self.cost(comp.filter)?
        } else {
            0
        };
        Ok(match comp.kind {
            CompKind2::All => (0, body_cost.saturating_add(3), 1, Size::fixed(1), None),
            CompKind2::Exists => (0, body_cost.saturating_add(4), 1, Size::fixed(1), None),
            CompKind2::ExistsOne => (0, body_cost.saturating_add(2), 2, Size::fixed(1), None),
            CompKind2::TransformList => (
                LIST_CREATE_COST,
                body_cost.saturating_add(APPEND),
                1,
                self.size_or_unknown(comp.body),
                None,
            ),
            CompKind2::TransformListFilter => (
                LIST_CREATE_COST,
                filter_cost.saturating_add(body_cost).saturating_add(APPEND),
                1,
                self.size_or_unknown(comp.body),
                None,
            ),
            // `cel.@mapInsert(@result, k, transform)`: 1 (@result) + 1 (k) + body + 1 (call)
            CompKind2::TransformMap => (
                MAP_CREATE_COST,
                body_cost.saturating_add(3),
                1,
                self.size_or_unknown(comp.body),
                None,
            ),
            CompKind2::TransformMapFilter => (
                MAP_CREATE_COST,
                filter_cost.saturating_add(body_cost).saturating_add(3),
                1,
                self.size_or_unknown(comp.body),
                None,
            ),
            // `cel.@mapInsert(@result, transform)`: 1 (@result) + body + 1 (call)
            CompKind2::TransformMapEntry => (
                MAP_CREATE_COST,
                body_cost.saturating_add(2),
                1,
                self.size_or_unknown(comp.body),
                self.entry_of(comp.body),
            ),
            CompKind2::TransformMapEntryFilter => (
                MAP_CREATE_COST,
                filter_cost.saturating_add(body_cost).saturating_add(2),
                1,
                self.size_or_unknown(comp.body),
                self.entry_of(comp.body),
            ),
        })
    }

    /// `costComprehension` for two-variable comprehension macros
    /// (`ext.TwoVarComprehensions`: `all`, `exists`, `exists_one`,
    /// `transformList`, `transformMap`, `transformMapEntry`).
    fn cost_comprehension2(&mut self, id: ExprId, comp: TwoVarComp) -> Result<u64, CelError> {
        let range_cost = self.cost(comp.iter_range)?;
        let range = self.info(comp.iter_range);
        if matches!(range.decl, Some(CelType::Dyn)) {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "expression of type 'any' cannot be range of a comprehension (must be list, map, or dynamic)",
            ));
        }
        let count = self.size_or_unknown(comp.iter_range);
        let entry = self.entry_of(comp.iter_range);
        let range_ty = self.ty(comp.iter_range);
        let is_list = entry.map_or(matches!(range_ty, CelType::List(_)), |e| e.list);
        let var1_decl = match range.decl {
            Some(CelType::Map(map)) if !is_list => Some(self.key_decl(map)),
            _ => None,
        };
        let var2_decl = match range.decl {
            Some(CelType::List(list)) if is_list => Some(&list.elem),
            Some(CelType::Map(map)) if !is_list => Some(&map.value),
            _ => None,
        };
        let var1_size = if is_list {
            Some(Size::fixed(1))
        } else {
            entry.map(|e| e.key)
        };
        let var2_size = entry.map(|e| e.val);
        self.locals.push(Local {
            name: comp.iter_var1,
            decl: var1_decl,
            size: var1_size,
            entry: None,
        });
        self.locals.push(Local {
            name: comp.iter_var2,
            decl: var2_decl,
            size: var2_size,
            entry: None,
        });
        let inner = self.comprehension2_parts(comp);
        self.locals.pop();
        self.locals.pop();
        let (init, per_item, result, item_size, body_entry) = inner?;

        match comp.kind {
            CompKind2::All | CompKind2::Exists | CompKind2::ExistsOne => {
                self.set_size(id, Some(Size::fixed(1)));
            }
            CompKind2::TransformList | CompKind2::TransformListFilter => {
                self.set_size(id, Some(count));
                self.set_entry(
                    id,
                    Some(Entry {
                        list: true,
                        key: Size::fixed(1),
                        val: Size {
                            min: 0,
                            max: item_size.max,
                        },
                    }),
                );
            }
            CompKind2::TransformMap | CompKind2::TransformMapFilter => {
                let key_max = var1_decl
                    .map(|d| self.decl_size(d).max)
                    .or_else(|| var1_size.map(|s| s.max))
                    .unwrap_or(u64::MAX);
                self.set_size(id, Some(count));
                self.set_entry(
                    id,
                    Some(Entry {
                        list: false,
                        key: Size {
                            min: 0,
                            max: key_max,
                        },
                        val: Size {
                            min: 0,
                            max: item_size.max,
                        },
                    }),
                );
            }
            CompKind2::TransformMapEntry | CompKind2::TransformMapEntryFilter => {
                self.set_size(id, Some(count));
                if let Some(be) = body_entry {
                    self.set_entry(
                        id,
                        Some(Entry {
                            list: false,
                            key: Size {
                                min: 0,
                                max: be.key.max,
                            },
                            val: Size {
                                min: 0,
                                max: be.val.max,
                            },
                        }),
                    );
                }
            }
        }
        Ok(range_cost
            .saturating_add(init)
            .saturating_add(count.max.saturating_mul(per_item))
            .saturating_add(result))
    }
}

/// The union of an O(1) overload and a size-dependent one.
const fn compare_free_max(size_cost: u64) -> u64 {
    if size_cost > 1 { size_cost } else { 1 }
}

/// Worst-case cost of the expression in `arena`, as cel-go estimates it.
///
/// Fails for a comprehension over a declared [`CelType::Dyn`] value, which
/// cel-go's type checker rejects.
pub(crate) fn max_cost(
    arena: &ExprArena,
    types: &[CelType],
    env: &CompileEnv,
    sizes: SizeModel,
) -> Result<u64, CelError> {
    let mut coster = Coster {
        arena,
        types,
        env,
        sizes,
        info: vec![NodeInfo::default(); arena.nodes.len()],
        locals: Vec::new(),
    };
    coster.cost(arena.root)
}
