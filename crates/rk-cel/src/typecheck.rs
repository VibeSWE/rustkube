//! Schema-aware static CEL type checker, `oldSelf` transition-rule detector, and
//! compile-time regex pre-compilation pass.

use std::collections::BTreeMap;

use crate::ast::{
    BinaryOp, CompKind, CompKind2, Expr, ExprArena, ExprId, SELECT_OPTIONAL, SELECT_TEST_ONLY,
    TwoVarComp, UnaryOp,
};
use crate::diag::{
    celgo_assignable, celgo_equivalent, msg_expected_type, msg_no_overload, msg_not_a_range,
    msg_undeclared, msg_undeclared_qualified, msg_undefined_field, msg_unselectable,
};
use crate::error::{CelError, CelErrorKind, err_cold, err_depth_limit, err_msg1, err_msg2};
use crate::regex_nfa::NfaRegex;
use crate::schema::{CelListType, CelType, ObjectSchema};

/// Static compilation environment binding `self`, optional `oldSelf`, and extra variables.
#[derive(Clone, Debug)]
pub struct CompileEnv {
    /// Schema type of `self`.
    pub self_type: CelType,
    /// Extra named variables available in the expression (e.g., `object`, `request`, `params`).
    pub vars: BTreeMap<String, CelType>,
    /// Packed flags: bit 0 = `allow_old_self`, bit 1 = `optional_old_self`,
    /// bit 2 = `cel.bind` macro, bit 3 = no `self`.
    flags: u8,
}

const ENV_ALLOW_OLD_SELF: u8 = 1 << 0;
const ENV_OPTIONAL_OLD_SELF: u8 = 1 << 1;
const ENV_CEL_BIND: u8 = 1 << 2;
const ENV_NO_SELF: u8 = 1 << 3;

const _: () = assert!(core::mem::size_of::<CompileEnv>() <= 64);

impl Default for CompileEnv {
    fn default() -> Self {
        Self::new(CelType::Dyn)
    }
}

impl CompileEnv {
    /// Creates a compile environment with `self: self_type` and `oldSelf` enabled
    /// with the same schema type (matching Kubernetes CRD `x-kubernetes-validations`).
    #[must_use]
    pub fn new(self_type: CelType) -> Self {
        Self {
            self_type,
            vars: BTreeMap::new(),
            flags: ENV_ALLOW_OLD_SELF,
        }
    }

    /// Creates the shared Kubernetes DRA device selector compile environment
    /// (`device` variable only, no `self`/`oldSelf`, `cel.bind` enabled, and
    /// upstream `resource.k8s.io/v1` size bounds for static cost estimation).
    ///
    /// Used by both API admission validation (`rk-apiserver`) and scheduler
    /// device filtering (`rk-scheduler`) so admission and scheduling agree on
    /// every accepted CEL selector.
    #[must_use]
    pub fn dra_device_selector() -> Self {
        /// `resource.DriverNameMaxLength`.
        const DOMAIN_MAX_LEN: u64 = 63;
        /// `resource.DeviceMaxIDLength`.
        const ID_MAX_LEN: u64 = 32;
        /// `resource.ResourceSliceMaxAttributesAndCapacitiesPerDevice`.
        const MAX_ENTRIES: u64 = 32;
        let domain = || CelType::string_bounded(DOMAIN_MAX_LEN);
        let id = || CelType::string_bounded(ID_MAX_LEN);
        let by_domain = |value: CelType| {
            CelType::map_bounded(
                domain(),
                CelType::map_bounded(id(), value, MAX_ENTRIES),
                MAX_ENTRIES,
            )
        };
        let device = ObjectSchema::new()
            .with_field("driver", domain())
            .with_field("allowMultipleAllocations", CelType::Bool)
            .with_field("attributes", by_domain(CelType::Dyn))
            .with_field("capacity", by_domain(CelType::Quantity));
        Self::new(CelType::Dyn)
            .without_self()
            .with_cel_bind()
            .with_var("device", CelType::object(device))
    }

    /// Disables `oldSelf` binding (e.g., for non-transition validation contexts).
    #[must_use]
    pub const fn without_old_self(mut self) -> Self {
        self.flags &= !ENV_ALLOW_OLD_SELF;
        self
    }

    /// Enables Kubernetes `optionalOldSelf: true`, typing `oldSelf` as `optional_type(self_type)`.
    #[must_use]
    pub const fn with_optional_old_self(mut self, optional: bool) -> Self {
        if optional {
            self.flags |= ENV_ALLOW_OLD_SELF | ENV_OPTIONAL_OLD_SELF;
        } else {
            self.flags &= !ENV_OPTIONAL_OLD_SELF;
        }
        self
    }

    /// Enables the `cel.bind(<name>, <init>, <expr>)` macro of cel-go's
    /// `ext.Bindings`. The Kubernetes base environment (CRD validation rules,
    /// admission policies) does not have it; the DRA device selector
    /// environment does.
    #[must_use]
    pub const fn with_cel_bind(mut self) -> Self {
        self.flags |= ENV_CEL_BIND;
        self
    }

    /// Removes `self` from scope, for environments that only declare named
    /// variables (a DRA device selector sees `device` and nothing else).
    #[must_use]
    pub const fn without_self(mut self) -> Self {
        self.flags |= ENV_NO_SELF;
        self.flags &= !(ENV_ALLOW_OLD_SELF | ENV_OPTIONAL_OLD_SELF);
        self
    }

    /// Returns `true` if the `cel.bind` macro is enabled.
    #[must_use]
    pub const fn allows_cel_bind(&self) -> bool {
        (self.flags & ENV_CEL_BIND) != 0
    }

    /// Returns `true` if `self` is in scope.
    #[must_use]
    pub const fn has_self(&self) -> bool {
        (self.flags & ENV_NO_SELF) == 0
    }

    /// Binds an additional variable in scope.
    #[must_use]
    pub fn with_var(mut self, name: impl Into<String>, ty: CelType) -> Self {
        self.vars.insert(name.into(), ty);
        self
    }

    /// Returns `true` if `oldSelf` is in scope.
    #[must_use]
    pub const fn allows_old_self(&self) -> bool {
        (self.flags & ENV_ALLOW_OLD_SELF) != 0
    }

    /// Returns `true` if `oldSelf` is typed as `optional_type(self_type)`.
    #[must_use]
    pub const fn is_optional_old_self(&self) -> bool {
        (self.flags & ENV_OPTIONAL_OLD_SELF) != 0
    }

    /// Deterministic fingerprint of this compile environment.
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        let mut h = crate::schema::FnvHasher::new();
        h.byte(self.flags);
        h.u64(self.self_type.fingerprint());
        h.u64(self.vars.len() as u64);
        for (k, v) in &self.vars {
            h.str(k);
            h.u64(v.fingerprint());
        }
        h.finish()
    }
}

/// Output of the static type checking pass.
pub(crate) struct TypeCheckResult {
    /// Inferred [`CelType`] for every [`ExprId`] in `arena.nodes`.
    pub(crate) node_types: Vec<CelType>,
    /// Pre-compiled constant regexes indexed by `(call_expr_id, compiled_regex)`.
    pub(crate) compiled_regexes: Vec<(ExprId, NfaRegex)>,
    /// `true` if `oldSelf` is referenced anywhere in the expression.
    pub(crate) uses_old_self: bool,
    /// Inferred type of the root expression.
    pub(crate) root_type: CelType,
}

/// Runs static type checking, closed-schema field checking, `oldSelf` detection,
/// and constant regex pre-compilation over `arena`, enforcing `max_depth`.
pub(crate) fn typecheck(
    arena: &ExprArena,
    env: &CompileEnv,
    max_depth: usize,
) -> Result<TypeCheckResult, CelError> {
    let mut tc = TypeChecker {
        arena,
        env,
        node_types: vec![CelType::Dyn; arena.nodes.len()],
        compiled_regexes: Vec::new(),
        scopes: Vec::new(),
        uses_old_self: false,
        depth: 0,
        max_depth,
        diag: None,
    };
    let root_type = tc.check(arena.root)?;
    Ok(TypeCheckResult {
        node_types: tc.node_types,
        compiled_regexes: tc.compiled_regexes,
        uses_old_self: tc.uses_old_self,
        root_type,
    })
}

/// Collecting type check behind [`crate::diag::check_diagnostics`]: every
/// node-local type error is recorded, in cel-go's wording, at the source byte
/// offset cel-go reports it at (`offsets`, one per arena node), and the failing
/// node is typed `dyn` so that one mistake does not cascade, as cel-go types
/// it `error`. Where cel-go's checker is stricter than [`typecheck`] (equality
/// and ternary operand assignability, `in`, `size`, indexing and iterating
/// object types, logical operands, comprehension predicates and homogeneous
/// aggregate literals) this mode applies cel-go's rule; [`typecheck`] itself
/// is unchanged. Only resource limits (`DepthLimitExceeded`) stay hard errors.
pub(crate) fn typecheck_collect(
    arena: &ExprArena,
    env: &CompileEnv,
    max_depth: usize,
    offsets: Vec<usize>,
) -> Result<(Vec<(usize, String)>, CelType), CelError> {
    let mut tc = TypeChecker {
        arena,
        env,
        node_types: vec![CelType::Dyn; arena.nodes.len()],
        compiled_regexes: Vec::new(),
        scopes: Vec::new(),
        uses_old_self: false,
        depth: 0,
        max_depth,
        diag: Some(Box::new(DiagState {
            offsets,
            issues: Vec::new(),
            literals: Vec::new(),
        })),
    };
    let root_type = tc.check(arena.root)?;
    let Some(mut diag) = tc.diag.take() else {
        return Ok((Vec::new(), root_type));
    };
    if diag.issues.is_empty() {
        // cel-go's `ValidateHomogeneousAggregateLiterals` AST validator runs
        // only after a clean check, and compares exact element types.
        let literals = core::mem::take(&mut diag.literals);
        for lit in literals {
            tc.validate_homogeneous_literal(lit, &mut diag);
        }
    }
    Ok((diag.issues, root_type))
}

/// Collecting-mode state of [`typecheck_collect`].
struct DiagState {
    /// Source byte offset of every arena node.
    offsets: Vec<usize>,
    /// Recorded `(byte offset, cel-go message)` issues, in check order.
    issues: Vec<(usize, String)>,
    /// List and map literals, for the homogeneous-literal validation pass.
    literals: Vec<ExprId>,
}

impl DiagState {
    fn record(&mut self, at: ExprId, message: String) {
        let offset = self.offsets.get(at.as_usize()).copied().unwrap_or(0);
        self.issues.push((offset, message));
    }
}

/// Built-in type identifier names recognized in CEL (e.g., `type(x) == int`).
pub(crate) fn is_builtin_type_ident(name: &str) -> bool {
    matches!(
        name,
        "int"
            | "uint"
            | "double"
            | "bool"
            | "string"
            | "bytes"
            | "list"
            | "map"
            | "null_type"
            | "type"
    )
}

/// Built-in namespace prefixes (`lists`, `sets`, `format`, `optional`, `regex`, `ip`).
pub(crate) fn is_builtin_namespace(name: &str) -> bool {
    matches!(
        name,
        "lists" | "sets" | "format" | "optional" | "regex" | "ip"
    )
}

struct TypeChecker<'a> {
    arena: &'a ExprArena,
    env: &'a CompileEnv,
    node_types: Vec<CelType>,
    compiled_regexes: Vec<(ExprId, NfaRegex)>,
    scopes: Vec<(u32, CelType)>,
    uses_old_self: bool,
    depth: usize,
    max_depth: usize,
    /// `Some` only in the collecting diagnostic mode ([`typecheck_collect`]).
    diag: Option<Box<DiagState>>,
}

impl<'a> TypeChecker<'a> {
    fn check(&mut self, id: ExprId) -> Result<CelType, CelError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            self.depth -= 1;
            return Err(err_depth_limit(self.max_depth));
        }
        let res = self.check_inner(id);
        self.depth -= 1;
        match res {
            Err(err) if self.diag.is_some() && err.kind() != CelErrorKind::DepthLimitExceeded => {
                Ok(self.collect_failure(id, &err))
            }
            other => other,
        }
    }

    /// Type of an already checked node (`dyn` when unknown).
    fn ty(&self, id: ExprId) -> CelType {
        self.node_types
            .get(id.as_usize())
            .cloned()
            .unwrap_or(CelType::Dyn)
    }

    /// Records a collecting-mode issue at `at`.
    fn record(&mut self, at: ExprId, message: String) {
        if let Some(diag) = self.diag.as_mut() {
            diag.record(at, message);
        }
    }

    /// Records the cel-go diagnostic for a node whose check failed and types it `dyn`.
    #[cold]
    #[inline(never)]
    fn collect_failure(&mut self, id: ExprId, err: &CelError) -> CelType {
        let message = self.celgo_message(id, err);
        self.record(id, message);
        if let Some(slot) = self.node_types.get_mut(id.as_usize()) {
            *slot = CelType::Dyn;
        }
        CelType::Dyn
    }

    /// cel-go's wording of the error `err` raised while checking node `id`;
    /// children were checked first, so their types are recorded.
    fn celgo_message(&self, id: ExprId, err: &CelError) -> String {
        let Some(expr) = self.arena.node(id) else {
            return err.message().to_owned();
        };
        match expr {
            Expr::Ident(idx) => msg_undeclared(self.arena.str_at(idx), self.env),
            Expr::Select { operand, field, .. } => {
                let target = self.ty(operand);
                let base = match &target {
                    CelType::Optional(inner) => inner.as_ref(),
                    other => other,
                };
                if matches!(base, CelType::Object(_) | CelType::Map(_)) {
                    msg_undefined_field(self.arena.str_at(field))
                } else {
                    msg_unselectable(base)
                }
            }
            Expr::Unary { op, operand } => {
                let name = match op {
                    UnaryOp::Not => "!_",
                    UnaryOp::Neg => "-_",
                };
                msg_no_overload(name, None, &[self.ty(operand)])
            }
            Expr::Binary { op, lhs, rhs } => {
                msg_no_overload(binary_op_name(op), None, &[self.ty(lhs), self.ty(rhs)])
            }
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => msg_no_overload(
                "_?_:_",
                None,
                &[self.ty(cond), self.ty(then_br), self.ty(else_br)],
            ),
            Expr::Index {
                operand,
                index,
                optional,
            } => msg_no_overload(
                if optional { "_[?_]" } else { "_[_]" },
                None,
                &[self.ty(operand), self.ty(index)],
            ),
            Expr::Call {
                target,
                func,
                args_start,
                args_len,
            } => {
                let func = self.arena.str_at(func);
                if err.kind() == CelErrorKind::UnknownIdentifier {
                    return msg_undeclared(func, self.env);
                }
                let args: Vec<CelType> = self
                    .arena
                    .arg_slice(args_start, args_len)
                    .iter()
                    .map(|&a| self.ty(a))
                    .collect();
                if !target.is_present() {
                    return msg_no_overload(func, None, &args);
                }
                if let Some(Expr::Ident(ns_idx)) = self.arena.node(target) {
                    let ns = self.arena.str_at(ns_idx);
                    if is_builtin_namespace(ns) && !self.is_local_or_env_var(ns_idx, ns) {
                        let mut qualified = String::with_capacity(ns.len() + func.len() + 1);
                        qualified.push_str(ns);
                        qualified.push('.');
                        qualified.push_str(func);
                        return msg_no_overload(&qualified, None, &args);
                    }
                }
                msg_no_overload(func, Some(&self.ty(target)), &args)
            }
            _ => err.message().to_owned(),
        }
    }

    /// cel-go `checkUndeclaredIdent` / `checkUndeclaredFunction`, diagnostic
    /// mode only: the message for the dotted name of `id` (a plain select
    /// chain on an identifier, followed by the member `func`), when nothing it
    /// starts with is declared and the environment has that name or one alike.
    fn undeclared_qualified(&self, id: ExprId, func: Option<&str>) -> Option<String> {
        self.diag.as_ref()?;
        let mut parts: Vec<&str> = func.into_iter().collect();
        let mut at = id;
        loop {
            match self.arena.node(at)? {
                Expr::Select {
                    operand,
                    field,
                    flags: 0,
                } => {
                    parts.push(self.arena.str_at(field));
                    at = operand;
                }
                Expr::Ident(idx) => {
                    let name = self.arena.str_at(idx);
                    if self.is_local_or_env_var(idx, name) || is_builtin_type_ident(name) {
                        return None;
                    }
                    parts.push(name);
                    break;
                }
                _ => return None,
            }
        }
        parts.reverse();
        msg_undeclared_qualified(&parts.join("."), self.env)
    }

    /// cel-go `ValidateHomogeneousAggregateLiterals`: list elements (first
    /// mismatch only) and map keys and values (every mismatch) must have the
    /// exact type of the first entry.
    fn validate_homogeneous_literal(&self, lit: ExprId, diag: &mut DiagState) {
        match self.arena.node(lit) {
            Some(Expr::List { start, len }) => {
                let elems = self.arena.arg_slice(start, len);
                let Some((&first, rest)) = elems.split_first() else {
                    return;
                };
                let first_ty = self.ty(first);
                for &e in rest {
                    let t = self.ty(e);
                    if !celgo_equivalent(&first_ty, &t) {
                        diag.record(e, msg_expected_type(&first_ty, &t));
                        break;
                    }
                }
            }
            Some(Expr::Map { start, len }) => {
                let entries = self.arena.map_slice(start, len);
                let Some((first, rest)) = entries.split_first() else {
                    return;
                };
                let (kt0, vt0) = (self.ty(first.key), self.ty(first.value));
                for e in rest {
                    let (kt, vt) = (self.ty(e.key), self.ty(e.value));
                    if !celgo_equivalent(&kt0, &kt) {
                        diag.record(e.key, msg_expected_type(&kt0, &kt));
                    }
                    if !celgo_equivalent(&vt0, &vt) {
                        diag.record(e.value, msg_expected_type(&vt0, &vt));
                    }
                }
            }
            _ => {}
        }
    }

    /// cel-go `joinTypes` for aggregate literals under
    /// `HomogeneousAggregateLiterals`: a later entry must be assignable to the
    /// type joined so far, else a mismatch is reported at it and the join
    /// becomes `dyn` (cel-go's `error`, which absorbs later entries).
    fn join_literal_type(&mut self, prev: Option<CelType>, at: ExprId, t: CelType) -> CelType {
        match prev {
            None => t,
            Some(prev) if celgo_assignable(&prev, &t) => {
                if matches!(prev, CelType::Dyn) || matches!(t, CelType::Dyn) {
                    CelType::Dyn
                } else {
                    unify_types(&prev, &t)
                }
            }
            Some(prev) => {
                self.record(at, msg_expected_type(&prev, &t));
                CelType::Dyn
            }
        }
    }

    fn check_inner(&mut self, id: ExprId) -> Result<CelType, CelError> {
        let Some(expr) = self.arena.node(id) else {
            return Err(err_cold(CelErrorKind::RuntimeError, "invalid AST node id"));
        };
        let ty = match expr {
            Expr::Null => CelType::Null,
            Expr::Bool(_) => CelType::Bool,
            Expr::Int(_) => CelType::Int,
            Expr::Uint(_) => CelType::Uint,
            Expr::Double(_) => CelType::Double,
            Expr::StringLit(idx) => {
                let len = self.arena.str_at(idx).chars().count() as u64;
                CelType::string_bounded(len)
            }
            Expr::BytesLit(idx) => {
                let len = self.arena.bytes_at(idx).len() as u64;
                CelType::bytes_bounded(len)
            }
            Expr::Ident(idx) => self.check_ident(idx)?,
            Expr::List { start, len } => {
                if let Some(diag) = self.diag.as_mut() {
                    diag.literals.push(id);
                }
                self.check_list(start, len)?
            }
            Expr::Map { start, len } => {
                if let Some(diag) = self.diag.as_mut() {
                    diag.literals.push(id);
                }
                self.check_map(start, len)?
            }
            Expr::Unary { op, operand } => self.check_unary(op, operand)?,
            Expr::Binary { op, lhs, rhs } => self.check_binary(op, lhs, rhs)?,
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => self.check_ternary(cond, then_br, else_br)?,
            Expr::Select {
                operand,
                field,
                flags,
            } => {
                if let Some(message) = self.undeclared_qualified(id, None) {
                    self.record(id, message);
                    CelType::Dyn
                } else {
                    self.check_select(operand, field, flags)?
                }
            }
            Expr::Index {
                operand,
                index,
                optional,
            } => self.check_index(operand, index, optional)?,
            Expr::Call {
                target,
                func,
                args_start,
                args_len,
            } => self.check_call(id, target, func, args_start, args_len)?,
            Expr::Comprehension {
                iter_range,
                iter_var,
                kind,
                filter,
                body,
            } => self.check_comprehension(id, iter_range, iter_var, kind, filter, body)?,
            Expr::Comprehension2(idx) => {
                let comp = self.arena.two_var_comp(idx).ok_or_else(|| {
                    err_cold(
                        CelErrorKind::SyntaxError,
                        "invalid two-var comprehension id",
                    )
                })?;
                self.check_comprehension2(id, comp)?
            }
            Expr::Bind { var, init, body } => self.check_bind(var, init, body)?,
        };
        if let Some(slot) = self.node_types.get_mut(id.as_usize()) {
            *slot = ty.clone();
        }
        Ok(ty)
    }

    fn check_ident(&mut self, idx: u32) -> Result<CelType, CelError> {
        // Check innermost comprehension scope first.
        for (var_idx, ty) in self.scopes.iter().rev() {
            if *var_idx == idx {
                return Ok(ty.clone());
            }
        }
        let name = self.arena.str_at(idx);
        if name == "self" && self.env.has_self() {
            return Ok(self.env.self_type.clone());
        }
        if name == "oldSelf" {
            if !self.env.allows_old_self() {
                return Err(err_msg1(
                    CelErrorKind::UnknownIdentifier,
                    "oldSelf is not available in this validation environment",
                    name,
                ));
            }
            self.uses_old_self = true;
            if self.env.is_optional_old_self() {
                return Ok(CelType::optional(self.env.self_type.clone()));
            }
            return Ok(self.env.self_type.clone());
        }
        if let Some(ty) = self.env.vars.get(name) {
            return Ok(ty.clone());
        }
        if is_builtin_type_ident(name) {
            return Ok(CelType::Type);
        }
        // To cel-go a namespace is only the prefix of function names.
        if is_builtin_namespace(name) && self.diag.is_none() {
            return Ok(CelType::Dyn);
        }
        Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "undeclared identifier",
            name,
        ))
    }

    fn check_list(&mut self, start: u32, len: u32) -> Result<CelType, CelError> {
        let elems = self.arena.arg_slice(start, len);
        let mut elem_ty: Option<CelType> = None;
        if self.diag.is_some() {
            for &e in elems {
                let t = self.check(e)?;
                elem_ty = Some(self.join_literal_type(elem_ty, e, t));
            }
            return Ok(CelType::list_bounded(
                elem_ty.unwrap_or(CelType::Dyn),
                u64::from(len),
            ));
        }
        for &e in elems {
            let t = self.check(e)?;
            elem_ty = Some(match elem_ty {
                None => t,
                Some(prev) => unify_types(&prev, &t),
            });
        }
        Ok(CelType::list_bounded(
            elem_ty.unwrap_or(CelType::Dyn),
            u64::from(len),
        ))
    }

    fn check_map(&mut self, start: u32, len: u32) -> Result<CelType, CelError> {
        let entries = self.arena.map_slice(start, len);
        let mut key_ty: Option<CelType> = None;
        let mut val_ty: Option<CelType> = None;
        if self.diag.is_some() {
            for entry in entries {
                let kt = self.check(entry.key)?;
                key_ty = Some(self.join_literal_type(key_ty, entry.key, kt));
                let vt = self.check(entry.value)?;
                val_ty = Some(self.join_literal_type(val_ty, entry.value, vt));
            }
            return Ok(CelType::map_bounded(
                key_ty.unwrap_or(CelType::Dyn),
                val_ty.unwrap_or(CelType::Dyn),
                u64::from(len),
            ));
        }
        for entry in entries {
            let kt = self.check(entry.key)?;
            if !matches!(
                kt,
                CelType::String { .. }
                    | CelType::Int
                    | CelType::Uint
                    | CelType::Bool
                    | CelType::Dyn
            ) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "map keys must be string, int, uint, or bool",
                ));
            }
            let vt = self.check(entry.value)?;
            key_ty = Some(match key_ty {
                None => kt,
                Some(prev) => unify_types(&prev, &kt),
            });
            val_ty = Some(match val_ty {
                None => vt,
                Some(prev) => unify_types(&prev, &vt),
            });
        }
        Ok(CelType::map_bounded(
            key_ty.unwrap_or(CelType::Dyn),
            val_ty.unwrap_or(CelType::Dyn),
            u64::from(len),
        ))
    }

    fn check_unary(&mut self, op: UnaryOp, operand: ExprId) -> Result<CelType, CelError> {
        let t = self.check(operand)?;
        match op {
            UnaryOp::Not => {
                if !matches!(t, CelType::Bool | CelType::Dyn) {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "operator '!' requires bool operand",
                    ));
                }
                Ok(CelType::Bool)
            }
            UnaryOp::Neg => match t {
                CelType::Int | CelType::IntOrString => Ok(CelType::Int),
                CelType::Double => Ok(CelType::Double),
                CelType::Dyn => Ok(CelType::Dyn),
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "unary '-' requires int or double operand",
                )),
            },
        }
    }

    fn check_binary(
        &mut self,
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
    ) -> Result<CelType, CelError> {
        let lt = self.check(lhs)?;
        let rt = self.check(rhs)?;
        if self.diag.is_some() {
            if let Some(ty) = self.check_binary_celgo(op, lhs, &lt, rhs, &rt)? {
                return Ok(ty);
            }
        }
        match op {
            BinaryOp::Or | BinaryOp::And => {
                if !matches!(lt, CelType::Bool | CelType::Dyn)
                    || !matches!(rt, CelType::Bool | CelType::Dyn)
                {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "logical operators '&&' and '||' require bool operands",
                    ));
                }
                Ok(CelType::Bool)
            }
            BinaryOp::Eq | BinaryOp::Ne => Ok(CelType::Bool),
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                check_ordered_pair(&lt, &rt)?;
                Ok(CelType::Bool)
            }
            BinaryOp::In => match &rt {
                CelType::List(_) | CelType::Map(_) | CelType::Object(_) | CelType::Dyn => {
                    Ok(CelType::Bool)
                }
                _ => Err(err_cold(
                    CelErrorKind::TypeError,
                    "'in' operator requires list, map, or object on right-hand side",
                )),
            },
            BinaryOp::Add => check_add(&lt, &rt),
            BinaryOp::Sub => check_sub(&lt, &rt),
            BinaryOp::Mul | BinaryOp::Div => check_mul_div(&lt, &rt),
            BinaryOp::Rem => check_rem(&lt, &rt),
        }
    }

    /// Collecting-mode operator rules where cel-go is stricter than
    /// [`Self::check_binary`]: `Some(type)` settles the operator, `None` defers
    /// to the ordinary rule.
    fn check_binary_celgo(
        &mut self,
        op: BinaryOp,
        lhs: ExprId,
        lt: &CelType,
        rhs: ExprId,
        rt: &CelType,
    ) -> Result<Option<CelType>, CelError> {
        match op {
            BinaryOp::Or | BinaryOp::And => {
                // cel-go reports each non-bool operand at the operand itself.
                for (at, t) in [(lhs, lt), (rhs, rt)] {
                    if !matches!(t, CelType::Bool | CelType::Dyn) {
                        self.record(at, msg_expected_type(&CelType::Bool, t));
                    }
                }
                Ok(Some(CelType::Bool))
            }
            BinaryOp::Eq | BinaryOp::Ne if !celgo_assignable(lt, rt) => Err(err_type_mismatch()),
            BinaryOp::In => {
                let ok = match rt {
                    CelType::List(ls) => celgo_assignable(lt, &ls.elem),
                    CelType::Map(ms) => celgo_assignable(lt, &ms.key),
                    CelType::Dyn => true,
                    _ => false,
                };
                if ok {
                    Ok(Some(CelType::Bool))
                } else {
                    Err(err_type_mismatch())
                }
            }
            BinaryOp::Add => match (lt, rt) {
                (CelType::List(a), CelType::List(b)) if !celgo_assignable(&a.elem, &b.elem) => {
                    Err(err_type_mismatch())
                }
                _ => Ok(None),
            },
            _ => Ok(None),
        }
    }

    fn check_ternary(
        &mut self,
        cond: ExprId,
        then_br: ExprId,
        else_br: ExprId,
    ) -> Result<CelType, CelError> {
        if self.diag.is_some() {
            // cel-go's `_?_:_(bool, A, A)` overload: every operand is checked
            // before resolution, and both branches must share a type.
            let ct = self.check(cond)?;
            let tt = self.check(then_br)?;
            let et = self.check(else_br)?;
            if !matches!(ct, CelType::Bool | CelType::Dyn) || !celgo_assignable(&tt, &et) {
                return Err(err_type_mismatch());
            }
            return Ok(unify_types(&tt, &et));
        }
        let ct = self.check(cond)?;
        if !matches!(ct, CelType::Bool | CelType::Dyn) {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "ternary condition must be bool",
            ));
        }
        let tt = self.check(then_br)?;
        let et = self.check(else_br)?;
        Ok(unify_types(&tt, &et))
    }

    fn check_select(
        &mut self,
        operand: ExprId,
        field_idx: u32,
        flags: u8,
    ) -> Result<CelType, CelError> {
        let target_ty = self.check(operand)?;
        let field = self.arena.str_at(field_idx);
        let test_only = (flags & SELECT_TEST_ONLY) != 0;
        let optional = (flags & SELECT_OPTIONAL) != 0;

        // CEL optional chaining: once a receiver is `Optional<T>`, subsequent `.field`
        // (whether `.?field` or `.field`) unwraps `T` and yields `Optional<FieldType>`.
        let base_ty = match &target_ty {
            CelType::Optional(inner) => inner.as_ref(),
            other => other,
        };

        let resolved = match base_ty {
            CelType::Object(obj) => resolve_object_field_type(obj, field)?,
            CelType::Map(ms) => {
                if !matches!(ms.key, CelType::String { .. } | CelType::Dyn) {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "field selection on map requires string key type",
                    ));
                }
                ms.value.clone()
            }
            CelType::Dyn => CelType::Dyn,
            _ => {
                return Err(err_msg2(
                    CelErrorKind::TypeError,
                    "cannot select field '",
                    field,
                    "' on non-object value",
                ));
            }
        };

        if test_only {
            Ok(CelType::Bool)
        } else if optional || matches!(target_ty, CelType::Optional(_)) {
            Ok(CelType::optional(resolved))
        } else {
            Ok(resolved)
        }
    }

    fn check_index(
        &mut self,
        operand: ExprId,
        index: ExprId,
        optional: bool,
    ) -> Result<CelType, CelError> {
        let target_ty = self.check(operand)?;
        let idx_ty = self.check(index)?;
        // CEL optional chaining: propagate `Optional<T>` through subsequent `[index]`.
        let base_ty = match &target_ty {
            CelType::Optional(inner) => inner.as_ref(),
            other => other,
        };

        let elem = match base_ty {
            CelType::List(ls) => {
                if !matches!(idx_ty, CelType::Int | CelType::Uint | CelType::Dyn) {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "list index must be int or uint",
                    ));
                }
                ls.elem.clone()
            }
            CelType::Map(ms) => {
                if !ms.key.is_assignable_from(&idx_ty) {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "map index type does not match map key type",
                    ));
                }
                ms.value.clone()
            }
            // cel-go object (message) types have no index overload.
            CelType::Object(_) if self.diag.is_some() => return Err(err_type_mismatch()),
            CelType::Object(obj) => {
                if !matches!(idx_ty, CelType::String { .. } | CelType::Dyn) {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "object index must be string",
                    ));
                }
                if let Some(Expr::StringLit(s_idx)) = self.arena.node(index) {
                    let key = self.arena.str_at(s_idx);
                    resolve_object_field_type(obj, key)?
                } else if let Some(ap) = obj.additional_properties() {
                    if let Some(keys) = self
                        .arena
                        .collect_reachable_string_literals(index, self.max_depth)
                    {
                        let mut unified: Option<CelType> = None;
                        for key in keys {
                            let ft = resolve_object_field_type(obj, key)?;
                            unified = Some(match unified {
                                None => ft,
                                Some(prev) => unify_types(&prev, &ft),
                            });
                        }
                        unified.unwrap_or_else(|| ap.clone())
                    } else {
                        let mut unified = ap.clone();
                        for (_name, field_ty) in obj.fields() {
                            unified = unify_types(&unified, field_ty);
                        }
                        if obj.is_embedded_resource() {
                            for k in ["apiVersion", "kind", "metadata"] {
                                if obj.field(k).is_none() {
                                    if let Some(ft) = ObjectSchema::embedded_resource_field_ref(k) {
                                        unified = unify_types(&unified, ft);
                                    }
                                }
                            }
                        }
                        unified
                    }
                } else {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "cannot index closed object schema with computed key",
                    ));
                }
            }
            CelType::Dyn => CelType::Dyn,
            _ => {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "indexing is only supported on list, map, or object",
                ));
            }
        };

        if optional || matches!(target_ty, CelType::Optional(_)) {
            Ok(CelType::optional(elem))
        } else {
            Ok(elem)
        }
    }

    fn check_comprehension(
        &mut self,
        id: ExprId,
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    ) -> Result<CelType, CelError> {
        let range_ty = self.check(iter_range)?;
        let (var_ty, max_items) = match &range_ty {
            CelType::List(ls) => (ls.elem.clone(), ls.max_items),
            CelType::Map(ms) => (ms.key.clone(), ms.max_properties),
            // cel-go: only list, map and dyn ranges; the loop still type checks.
            _ if self.diag.is_some() && !matches!(range_ty, CelType::Dyn) => {
                self.record(iter_range, msg_not_a_range(&range_ty));
                (CelType::Dyn, crate::schema::UNBOUNDED)
            }
            CelType::Object(obj) => (
                CelType::string(),
                obj.max_properties().unwrap_or(crate::schema::UNBOUNDED),
            ),
            CelType::Dyn => (CelType::Dyn, crate::schema::UNBOUNDED),
            _ => {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "comprehension target must be a list, map, or object",
                ));
            }
        };

        self.scopes.push((iter_var, var_ty.clone()));
        if self.diag.is_some() {
            let res = self.check_comprehension_celgo(id, kind, filter, body, var_ty, max_items);
            self.scopes.pop();
            return res;
        }
        let res = (|| {
            if filter.is_present() {
                let ft = self.check(filter)?;
                if !matches!(ft, CelType::Bool | CelType::Dyn) {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "comprehension filter predicate must return bool",
                    ));
                }
            }
            let bt = self.check(body)?;
            match kind {
                CompKind::All | CompKind::Exists | CompKind::ExistsOne => {
                    if !matches!(bt, CelType::Bool | CelType::Dyn) {
                        return Err(err_cold(
                            CelErrorKind::TypeError,
                            "predicate comprehension must return bool",
                        ));
                    }
                    Ok(CelType::Bool)
                }
                CompKind::Filter => {
                    if !matches!(bt, CelType::Bool | CelType::Dyn) {
                        return Err(err_cold(
                            CelErrorKind::TypeError,
                            "filter() predicate must return bool",
                        ));
                    }
                    Ok(CelType::list_bounded(var_ty, max_items))
                }
                CompKind::Map | CompKind::MapFilter => Ok(CelType::list_bounded(bt, max_items)),
            }
        })();
        self.scopes.pop();
        res
    }

    /// Collecting-mode comprehension body rules, as cel-go checks the macro
    /// expansion: `all` / `exists` fold the predicate with `&&` / `||` (a
    /// non-bool predicate is reported at the predicate); `exists_one`,
    /// `filter` and the filtering `map` test it with `_?_:_` (reported at the
    /// macro call).
    fn check_comprehension_celgo(
        &mut self,
        id: ExprId,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
        var_ty: CelType,
        max_items: u64,
    ) -> Result<CelType, CelError> {
        let ft = if filter.is_present() {
            Some(self.check(filter)?)
        } else {
            None
        };
        let bt = self.check(body)?;
        let not_bool = |t: &CelType| !matches!(t, CelType::Bool | CelType::Dyn);
        match kind {
            CompKind::All | CompKind::Exists => {
                if not_bool(&bt) {
                    self.record(body, msg_expected_type(&CelType::Bool, &bt));
                }
                Ok(CelType::Bool)
            }
            CompKind::ExistsOne => {
                if not_bool(&bt) {
                    let msg = msg_no_overload("_?_:_", None, &[bt, CelType::Int, CelType::Int]);
                    self.record(id, msg);
                }
                Ok(CelType::Bool)
            }
            CompKind::Filter => {
                let list = CelType::list_bounded(var_ty, max_items);
                if not_bool(&bt) {
                    let msg = msg_no_overload("_?_:_", None, &[bt, list.clone(), list.clone()]);
                    self.record(id, msg);
                }
                Ok(list)
            }
            CompKind::Map => Ok(CelType::list_bounded(bt, max_items)),
            CompKind::MapFilter => {
                let list = CelType::list_bounded(bt, max_items);
                if let Some(ft) = ft.filter(not_bool) {
                    let msg = msg_no_overload("_?_:_", None, &[ft, list.clone(), list.clone()]);
                    self.record(id, msg);
                }
                Ok(list)
            }
        }
    }

    fn check_bind(&mut self, var: u32, init: ExprId, body: ExprId) -> Result<CelType, CelError> {
        let init_ty = self.check(init)?;
        self.scopes.push((var, init_ty));
        let res = self.check(body);
        self.scopes.pop();
        res
    }

    fn check_comprehension2(&mut self, id: ExprId, comp: TwoVarComp) -> Result<CelType, CelError> {
        let range_ty = self.check(comp.iter_range)?;
        let (var1_ty, var2_ty, max_items) = match &range_ty {
            CelType::List(ls) => (CelType::Int, ls.elem.clone(), ls.max_items),
            CelType::Map(ms) => (ms.key.clone(), ms.value.clone(), ms.max_properties),
            _ if self.diag.is_some() && !matches!(range_ty, CelType::Dyn) => {
                self.record(comp.iter_range, msg_not_a_range(&range_ty));
                (CelType::Dyn, CelType::Dyn, crate::schema::UNBOUNDED)
            }
            CelType::Object(obj) => (
                CelType::string(),
                if obj.fields().is_empty() {
                    obj.additional_properties().cloned().unwrap_or(CelType::Dyn)
                } else {
                    CelType::Dyn
                },
                obj.max_properties().unwrap_or(crate::schema::UNBOUNDED),
            ),
            CelType::Dyn => (CelType::Dyn, CelType::Dyn, crate::schema::UNBOUNDED),
            _ => {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "comprehension target must be a list, map, or object",
                ));
            }
        };

        self.scopes.push((comp.iter_var1, var1_ty.clone()));
        self.scopes.push((comp.iter_var2, var2_ty));
        let checked_body = if self.diag.is_some() {
            Some(self.check_comprehension2_predicates(id, comp)?)
        } else {
            None
        };
        let res = (|| {
            let bt = if let Some(bt) = checked_body {
                bt
            } else {
                if comp.filter.is_present() {
                    let ft = self.check(comp.filter)?;
                    if !matches!(ft, CelType::Bool | CelType::Dyn) {
                        return Err(err_cold(
                            CelErrorKind::TypeError,
                            "comprehension filter predicate must return bool",
                        ));
                    }
                }
                self.check(comp.body)?
            };
            match comp.kind {
                CompKind2::All | CompKind2::Exists | CompKind2::ExistsOne => {
                    if !matches!(bt, CelType::Bool | CelType::Dyn) {
                        return Err(err_cold(
                            CelErrorKind::TypeError,
                            "predicate comprehension must return bool",
                        ));
                    }
                    Ok(CelType::Bool)
                }
                CompKind2::TransformList | CompKind2::TransformListFilter => {
                    Ok(CelType::list_bounded(bt, max_items))
                }
                CompKind2::TransformMap | CompKind2::TransformMapFilter => {
                    Ok(CelType::map_bounded(var1_ty, bt, max_items))
                }
                CompKind2::TransformMapEntry | CompKind2::TransformMapEntryFilter => match bt {
                    CelType::Map(bm) => Ok(CelType::map_bounded(
                        bm.key.clone(),
                        bm.value.clone(),
                        max_items,
                    )),
                    CelType::Dyn => Ok(CelType::map_bounded(CelType::Dyn, CelType::Dyn, max_items)),
                    _ => Err(err_cold(
                        CelErrorKind::TypeError,
                        "transformMapEntry() transform must return map",
                    )),
                },
            }
        })();
        self.scopes.pop();
        self.scopes.pop();
        res
    }

    /// Collecting-mode two-variable predicate rules (see
    /// [`Self::check_comprehension_celgo`]): a non-bool `all` / `exists`
    /// predicate is reported at the predicate, a non-bool `existsOne`
    /// predicate as `_?_:_` at the macro call, a non-bool transform filter at
    /// the filter. Returns the body type, `dyn` once reported, so the ordinary
    /// result rules accept it.
    fn check_comprehension2_predicates(
        &mut self,
        id: ExprId,
        comp: TwoVarComp,
    ) -> Result<CelType, CelError> {
        let not_bool = |t: &CelType| !matches!(t, CelType::Bool | CelType::Dyn);
        if comp.filter.is_present() {
            let ft = self.check(comp.filter)?;
            if not_bool(&ft) {
                self.record(comp.filter, msg_expected_type(&CelType::Bool, &ft));
            }
        }
        let bt = self.check(comp.body)?;
        match comp.kind {
            CompKind2::All | CompKind2::Exists if not_bool(&bt) => {
                self.record(comp.body, msg_expected_type(&CelType::Bool, &bt));
                Ok(CelType::Dyn)
            }
            CompKind2::ExistsOne if not_bool(&bt) => {
                let msg = msg_no_overload("_?_:_", None, &[bt, CelType::Int, CelType::Int]);
                self.record(id, msg);
                Ok(CelType::Dyn)
            }
            _ => Ok(bt),
        }
    }

    fn check_call(
        &mut self,
        call_id: ExprId,
        target: ExprId,
        func_idx: u32,
        args_start: u32,
        args_len: u32,
    ) -> Result<CelType, CelError> {
        let func = self.arena.str_at(func_idx);
        let arg_ids = self.arena.arg_slice(args_start, args_len);

        // Namespace-qualified calls: `lists.*`, `sets.*`, `format.*`, `optional.*`, `regex.*`, `ip.*`
        if target.is_present() {
            if let Some(Expr::Ident(ns_idx)) = self.arena.node(target) {
                let ns = self.arena.str_at(ns_idx);
                if is_builtin_namespace(ns) && !self.is_local_or_env_var(ns_idx, ns) {
                    let arg_types = self.check_arg_types(arg_ids)?;
                    let r = self.check_namespaced_call(call_id, ns, func, arg_ids, &arg_types);
                    if self.diag.is_some()
                        && matches!(&r, Err(e) if e.kind() == CelErrorKind::UnknownIdentifier)
                    {
                        // cel-go: no `ns.func` overload, so either that name
                        // is reported as a whole, or `ns` is resolved as an
                        // identifier (undeclared) and `func` as a member
                        // function (reported at the call).
                        if let Some(message) = self.undeclared_qualified(target, Some(func)) {
                            self.record(call_id, message);
                            return Ok(CelType::Dyn);
                        }
                        self.record(target, msg_undeclared(ns, self.env));
                    }
                    return r;
                }
            }
            if let Some(message) = self.undeclared_qualified(target, Some(func)) {
                self.check_arg_types(arg_ids)?;
                self.record(call_id, message);
                return Ok(CelType::Dyn);
            }
            let recv_ty = self.check(target)?;
            let arg_types = self.check_arg_types(arg_ids)?;
            return self.check_method_call(call_id, &recv_ty, func, arg_ids, &arg_types);
        }

        let arg_types = self.check_arg_types(arg_ids)?;
        // Diagnostic mode only: cel-go's conversion overloads.
        if self.diag.is_some()
            && matches!(arg_types.as_slice(), [arg] if !celgo_converts(func, arg))
        {
            return Err(err_type_mismatch());
        }
        self.check_global_call(call_id, func, arg_ids, &arg_types)
    }

    fn is_local_or_env_var(&self, idx: u32, name: &str) -> bool {
        if self.scopes.iter().any(|(v, _)| *v == idx) {
            return true;
        }
        self.env.vars.contains_key(name)
    }

    fn check_arg_types(&mut self, arg_ids: &[ExprId]) -> Result<Vec<CelType>, CelError> {
        let mut out = Vec::with_capacity(arg_ids.len());
        for &id in arg_ids {
            out.push(self.check(id)?);
        }
        Ok(out)
    }

    fn precompile_regex_if_literal(
        &mut self,
        call_id: ExprId,
        pat_expr: ExprId,
    ) -> Result<(), CelError> {
        if let Some(Expr::StringLit(s_idx)) = self.arena.node(pat_expr) {
            let pattern = self.arena.str_at(s_idx);
            let compiled = NfaRegex::compile(pattern)?;
            self.compiled_regexes.push((call_id, compiled));
        }
        Ok(())
    }

    fn check_namespaced_call(
        &mut self,
        call_id: ExprId,
        ns: &str,
        func: &str,
        arg_ids: &[ExprId],
        args: &[CelType],
    ) -> Result<CelType, CelError> {
        match (ns, func) {
            ("lists", "range") => {
                require_arity(func, args.len(), 1)?;
                require_int(args.first(), "lists.range")?;
                Ok(CelType::list(CelType::Int))
            }
            ("sets", "contains" | "equivalent" | "intersects") => {
                require_arity(func, args.len(), 2)?;
                require_list_or_dyn(args.first(), func)?;
                require_list_or_dyn(args.get(1), func)?;
                Ok(CelType::Bool)
            }
            (
                "format",
                "dns1123Label" | "dns1123Subdomain" | "dns1035Label" | "qualifiedName"
                | "labelValue" | "uuid" | "uri" | "date" | "datetime",
            ) => {
                if args.is_empty() {
                    Ok(CelType::Format)
                } else if args.len() == 1 {
                    require_string(args.first(), func)?;
                    Ok(CelType::Bool)
                } else {
                    Err(err_msg1(
                        CelErrorKind::TypeError,
                        "invalid arity for format validator",
                        func,
                    ))
                }
            }
            ("format", "named") => {
                require_arity(func, args.len(), 1)?;
                require_string(args.first(), "format.named")?;
                Ok(CelType::optional(CelType::Format))
            }
            ("optional", "of" | "ofNonZeroValue") => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::optional(
                    args.first().cloned().unwrap_or(CelType::Dyn),
                ))
            }
            ("optional", "none") => {
                require_arity(func, args.len(), 0)?;
                Ok(CelType::optional(CelType::Dyn))
            }
            ("regex", "extract") => {
                require_arity(func, args.len(), 2)?;
                require_string(args.first(), "regex.extract")?;
                require_string(args.get(1), "regex.extract")?;
                if let Some(&pat_id) = arg_ids.get(1) {
                    self.precompile_regex_if_literal(call_id, pat_id)?;
                }
                Ok(CelType::optional(CelType::string()))
            }
            ("regex", "extractAll") => {
                require_arity(func, args.len(), 2)?;
                require_string(args.first(), "regex.extractAll")?;
                require_string(args.get(1), "regex.extractAll")?;
                if let Some(&pat_id) = arg_ids.get(1) {
                    self.precompile_regex_if_literal(call_id, pat_id)?;
                }
                Ok(CelType::list(CelType::string()))
            }
            ("regex", "replace") => {
                if args.len() != 3 && args.len() != 4 {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "regex.replace expects 3 or 4 arguments",
                    ));
                }
                require_string(args.first(), "regex.replace")?;
                require_string(args.get(1), "regex.replace")?;
                require_string(args.get(2), "regex.replace")?;
                if args.len() == 4 {
                    require_int(args.get(3), "regex.replace")?;
                }
                if let Some(&pat_id) = arg_ids.get(1) {
                    self.precompile_regex_if_literal(call_id, pat_id)?;
                }
                Ok(CelType::string())
            }
            ("ip", "isCanonical") => {
                require_arity(func, args.len(), 1)?;
                require_string(args.first(), "ip.isCanonical")?;
                Ok(CelType::Bool)
            }
            _ => Err(err_msg2(
                CelErrorKind::UnknownIdentifier,
                "unknown function ",
                ns,
                func,
            )),
        }
    }

    fn check_global_call(
        &mut self,
        call_id: ExprId,
        func: &str,
        arg_ids: &[ExprId],
        args: &[CelType],
    ) -> Result<CelType, CelError> {
        match func {
            "size" => {
                require_arity(func, args.len(), 1)?;
                if self.diag.is_some() && !args.first().is_some_and(celgo_sized) {
                    return Err(err_type_mismatch());
                }
                match args.first() {
                    Some(
                        CelType::String { .. }
                        | CelType::Bytes { .. }
                        | CelType::List(_)
                        | CelType::Map(_)
                        | CelType::Object(_)
                        | CelType::IntOrString
                        | CelType::Dyn,
                    ) => Ok(CelType::Int),
                    _ => Err(err_cold(
                        CelErrorKind::TypeError,
                        "size() requires string, bytes, list, map, or object",
                    )),
                }
            }
            "matches" => {
                require_arity(func, args.len(), 2)?;
                require_string(args.first(), "matches")?;
                require_string(args.get(1), "matches")?;
                if let Some(&pat_id) = arg_ids.get(1) {
                    self.precompile_regex_if_literal(call_id, pat_id)?;
                }
                Ok(CelType::Bool)
            }
            "int" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::Int)
            }
            "uint" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::Uint)
            }
            "double" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::Double)
            }
            "string" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::string())
            }
            "bytes" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::bytes())
            }
            "bool" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::Bool)
            }
            "duration" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::Duration)
            }
            "timestamp" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::Timestamp)
            }
            "type" => {
                require_arity(func, args.len(), 1)?;
                Ok(CelType::Type)
            }
            "quantity" => {
                require_arity(func, args.len(), 1)?;
                require_string(args.first(), "quantity")?;
                Ok(CelType::Quantity)
            }
            "semver" | "isSemver" => {
                if !(1..=2).contains(&args.len()) {
                    return Err(err_msg1(
                        CelErrorKind::TypeError,
                        "wrong number of arguments for",
                        func,
                    ));
                }
                require_string(args.first(), func)?;
                if args.len() == 2 && !matches!(args.get(1), Some(CelType::Bool | CelType::Dyn)) {
                    return Err(err_msg1(
                        CelErrorKind::TypeError,
                        "expected bool normalize argument for",
                        func,
                    ));
                }
                Ok(if func == "semver" {
                    CelType::Semver
                } else {
                    CelType::Bool
                })
            }
            "isQuantity" | "isURL" | "isIP" | "isCIDR" => {
                require_arity(func, args.len(), 1)?;
                require_string(args.first(), func)?;
                Ok(CelType::Bool)
            }
            "url" => {
                require_arity(func, args.len(), 1)?;
                require_string(args.first(), "url")?;
                Ok(CelType::Url)
            }
            "ip" => {
                require_arity(func, args.len(), 1)?;
                require_string(args.first(), "ip")?;
                Ok(CelType::Ip)
            }
            "cidr" => {
                require_arity(func, args.len(), 1)?;
                require_string(args.first(), "cidr")?;
                Ok(CelType::Cidr)
            }
            _ => Err(err_msg1(
                CelErrorKind::UnknownIdentifier,
                "unknown function",
                func,
            )),
        }
    }

    fn check_method_call(
        &mut self,
        call_id: ExprId,
        recv: &CelType,
        func: &str,
        arg_ids: &[ExprId],
        args: &[CelType],
    ) -> Result<CelType, CelError> {
        if func == "size" {
            require_arity(func, args.len(), 0)?;
            if self.diag.is_some() && !celgo_sized(recv) {
                return Err(err_type_mismatch());
            }
            return Ok(CelType::Int);
        }
        if let Some(res) = self.try_check_string_method(call_id, recv, func, arg_ids, args)? {
            return Ok(res);
        }
        if let Some(res) = try_check_k8s_ext_method(recv, func, args)? {
            return Ok(res);
        }
        if let Some(res) = try_check_list_optional_time_method(recv, func, args)? {
            return Ok(res);
        }
        if let Some(res) = try_check_authz_method(func, args)? {
            return Ok(res);
        }
        Err(err_msg1(
            CelErrorKind::UnknownIdentifier,
            "unknown method",
            func,
        ))
    }

    fn try_check_string_method(
        &mut self,
        call_id: ExprId,
        recv: &CelType,
        func: &str,
        arg_ids: &[ExprId],
        args: &[CelType],
    ) -> Result<Option<CelType>, CelError> {
        let ty = match func {
            "startsWith" | "endsWith" | "contains" => {
                require_arity(func, args.len(), 1)?;
                require_string(Some(recv), func)?;
                require_string(args.first(), func)?;
                CelType::Bool
            }
            "matches" | "find" => {
                require_arity(func, args.len(), 1)?;
                require_string(Some(recv), func)?;
                require_string(args.first(), func)?;
                if let Some(&pat_id) = arg_ids.first() {
                    self.precompile_regex_if_literal(call_id, pat_id)?;
                }
                if func == "matches" {
                    CelType::Bool
                } else {
                    CelType::string()
                }
            }
            "lowerAscii" | "upperAscii" | "trim" => {
                require_arity(func, args.len(), 0)?;
                require_string(Some(recv), func)?;
                recv.clone()
            }
            "split" | "findAll" => {
                require_arity_range(func, args.len(), 1, 2)?;
                require_string(Some(recv), func)?;
                require_string(args.first(), func)?;
                if args.len() == 2 {
                    require_int(args.get(1), func)?;
                }
                if func == "findAll" {
                    if let Some(&pat_id) = arg_ids.first() {
                        self.precompile_regex_if_literal(call_id, pat_id)?;
                    }
                }
                CelType::list(CelType::string())
            }
            "replace" => {
                require_arity_range(func, args.len(), 2, 3)?;
                require_string(Some(recv), "replace")?;
                require_string(args.first(), "replace")?;
                require_string(args.get(1), "replace")?;
                if args.len() == 3 {
                    require_int(args.get(2), "replace")?;
                }
                CelType::string()
            }
            "indexOf" | "lastIndexOf" => {
                if matches!(recv, CelType::List(_)) {
                    require_arity(func, args.len(), 1)?;
                } else {
                    require_arity_range(func, args.len(), 1, 2)?;
                    require_string(Some(recv), func)?;
                }
                CelType::Int
            }
            "substring" => {
                require_arity_range(func, args.len(), 1, 2)?;
                require_string(Some(recv), "substring")?;
                require_int(args.first(), "substring")?;
                if args.len() == 2 {
                    require_int(args.get(1), "substring")?;
                }
                CelType::string()
            }
            "charAt" => {
                require_arity(func, args.len(), 1)?;
                require_string(Some(recv), "charAt")?;
                require_int(args.first(), "charAt")?;
                CelType::string_bounded(1)
            }
            "format" => {
                require_arity(func, args.len(), 1)?;
                require_string(Some(recv), "format")?;
                require_list_or_dyn(args.first(), "format")?;
                CelType::string()
            }
            _ => return Ok(None),
        };
        Ok(Some(ty))
    }
}

fn try_check_k8s_ext_method(
    recv: &CelType,
    func: &str,
    args: &[CelType],
) -> Result<Option<CelType>, CelError> {
    if let Some(ty) = try_check_quantity_url_method(recv, func, args)? {
        return Ok(Some(ty));
    }
    try_check_ip_cidr_format_method(recv, func, args)
}

fn try_check_quantity_url_method(
    recv: &CelType,
    func: &str,
    args: &[CelType],
) -> Result<Option<CelType>, CelError> {
    let ty = match func {
        "isGreaterThan" | "isLessThan" => {
            require_arity(func, args.len(), 1)?;
            require_comparable_k8s(recv, args.first(), func)?;
            CelType::Bool
        }
        "compareTo" => {
            require_arity(func, args.len(), 1)?;
            require_comparable_k8s(recv, args.first(), func)?;
            CelType::Int
        }
        "major" | "minor" | "patch" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Semver | CelType::Dyn) {
                return Err(err_msg1(
                    CelErrorKind::TypeError,
                    "method requires semver receiver",
                    func,
                ));
            }
            CelType::Int
        }
        "add" | "sub" => {
            require_arity(func, args.len(), 1)?;
            require_quantity(Some(recv), func)?;
            if !matches!(
                args.first(),
                Some(CelType::Quantity | CelType::Int | CelType::Dyn)
            ) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "quantity add/sub requires quantity or int argument",
                ));
            }
            CelType::Quantity
        }
        "asInteger" | "sign" => {
            require_arity(func, args.len(), 0)?;
            require_quantity(Some(recv), func)?;
            CelType::Int
        }
        "asApproximateFloat" => {
            require_arity(func, args.len(), 0)?;
            require_quantity(Some(recv), func)?;
            CelType::Double
        }
        "isInteger" => {
            require_arity(func, args.len(), 0)?;
            require_quantity(Some(recv), func)?;
            CelType::Bool
        }
        "getScheme" | "getHost" | "getHostname" | "getPort" | "getEscapedPath" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Url | CelType::Dyn) {
                return Err(err_msg1(
                    CelErrorKind::TypeError,
                    "method requires URL receiver",
                    func,
                ));
            }
            CelType::string()
        }
        "getQuery" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Url | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "getQuery requires URL receiver",
                ));
            }
            CelType::map(CelType::string(), CelType::list(CelType::string()))
        }
        _ => return Ok(None),
    };
    Ok(Some(ty))
}

fn try_check_ip_cidr_format_method(
    recv: &CelType,
    func: &str,
    args: &[CelType],
) -> Result<Option<CelType>, CelError> {
    let ty = match func {
        "family" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Ip | CelType::Cidr | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "family() requires IP or CIDR receiver",
                ));
            }
            CelType::Int
        }
        "isUnspecified"
        | "isLoopback"
        | "isLinkLocalMulticast"
        | "isLinkLocalUnicast"
        | "isGlobalUnicast" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Ip | CelType::Dyn) {
                return Err(err_msg1(
                    CelErrorKind::TypeError,
                    "method requires IP receiver",
                    func,
                ));
            }
            CelType::Bool
        }
        "isCanonical" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Ip | CelType::Cidr | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "isCanonical() requires IP or CIDR receiver",
                ));
            }
            CelType::Bool
        }
        "containsIP" => {
            require_arity(func, args.len(), 1)?;
            if !matches!(recv, CelType::Cidr | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "containsIP requires CIDR receiver",
                ));
            }
            if !matches!(
                args.first(),
                Some(CelType::Ip | CelType::String { .. } | CelType::Dyn)
            ) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "containsIP requires IP or string argument",
                ));
            }
            CelType::Bool
        }
        "containsCIDR" => {
            require_arity(func, args.len(), 1)?;
            if !matches!(recv, CelType::Cidr | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "containsCIDR requires CIDR receiver",
                ));
            }
            if !matches!(
                args.first(),
                Some(CelType::Cidr | CelType::String { .. } | CelType::Dyn)
            ) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "containsCIDR requires CIDR or string argument",
                ));
            }
            CelType::Bool
        }
        "prefixLength" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Cidr | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "prefixLength requires CIDR receiver",
                ));
            }
            CelType::Int
        }
        "ip" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Cidr | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "cidr.ip() requires CIDR receiver",
                ));
            }
            CelType::Ip
        }
        "masked" => {
            require_arity(func, args.len(), 0)?;
            if !matches!(recv, CelType::Cidr | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "cidr.masked() requires CIDR receiver",
                ));
            }
            CelType::Cidr
        }
        "validate" => {
            require_arity(func, args.len(), 1)?;
            if !matches!(recv, CelType::Format | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "validate() requires Format receiver",
                ));
            }
            require_string(args.first(), "validate")?;
            CelType::optional(CelType::list(CelType::string()))
        }
        _ => return Ok(None),
    };
    Ok(Some(ty))
}

fn try_check_optional_method(
    recv: &CelType,
    func: &str,
    args: &[CelType],
) -> Result<Option<CelType>, CelError> {
    let ty = match func {
        "hasValue" => {
            require_arity(func, args.len(), 0)?;
            CelType::Bool
        }
        "value" => {
            require_arity(func, args.len(), 0)?;
            match recv {
                CelType::Optional(inner) => inner.as_ref().clone(),
                CelType::Dyn => CelType::Dyn,
                _ => {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "value() requires optional",
                    ));
                }
            }
        }
        "orValue" => {
            require_arity(func, args.len(), 1)?;
            let default_ty = args.first().cloned().unwrap_or(CelType::Dyn);
            match recv {
                CelType::Optional(inner) => unify_types(inner, &default_ty),
                CelType::Dyn => CelType::Dyn,
                _ => {
                    return Err(err_cold(
                        CelErrorKind::TypeError,
                        "orValue() requires optional",
                    ));
                }
            }
        }
        "or" => {
            require_arity(func, args.len(), 1)?;
            let other_ty = args.first().cloned().unwrap_or(CelType::Dyn);
            match recv {
                CelType::Optional(_) => match &other_ty {
                    CelType::Optional(_) | CelType::Dyn => unify_types(recv, &other_ty),
                    _ => {
                        return Err(err_cold(
                            CelErrorKind::TypeError,
                            "or() argument must be optional",
                        ));
                    }
                },
                CelType::Dyn => CelType::Dyn,
                _ => {
                    return Err(err_cold(CelErrorKind::TypeError, "or() requires optional"));
                }
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(ty))
}

fn try_check_list_optional_time_method(
    recv: &CelType,
    func: &str,
    args: &[CelType],
) -> Result<Option<CelType>, CelError> {
    if let Some(ty) = try_check_optional_method(recv, func, args)? {
        return Ok(Some(ty));
    }
    let ty = match func {
        "join" => {
            require_arity_range(func, args.len(), 0, 1)?;
            require_list_or_dyn(Some(recv), "join")?;
            if args.len() == 1 {
                require_string(args.first(), "join")?;
            }
            CelType::string()
        }
        "isSorted" => {
            require_arity(func, args.len(), 0)?;
            require_list_or_dyn(Some(recv), "isSorted")?;
            CelType::Bool
        }
        "includes" => {
            // Overload `list_includes_dyn_dyn`: any receiver, any argument.
            require_arity(func, args.len(), 1)?;
            CelType::Bool
        }
        "min" | "max" | "sum" => {
            require_arity(func, args.len(), 0)?;
            require_list_or_dyn(Some(recv), func)?;
            match recv {
                CelType::List(ls) => ls.elem.clone(),
                _ => CelType::Dyn,
            }
        }
        "distinct" | "reverse" => {
            require_arity(func, args.len(), 0)?;
            require_list_or_dyn(Some(recv), func)?;
            recv.clone()
        }
        "sort" => {
            require_arity(func, args.len(), 0)?;
            require_list_or_dyn(Some(recv), "sort")?;
            if let CelType::List(ls) = recv {
                require_sortable_key(&ls.elem, "sort")?;
            }
            recv.clone()
        }
        "@sortByAssociatedKeys" => {
            require_arity(func, args.len(), 1)?;
            require_list_or_dyn(Some(recv), "@sortByAssociatedKeys")?;
            require_list_or_dyn(args.first(), "@sortByAssociatedKeys")?;
            if let Some(CelType::List(ks)) = args.first() {
                require_sortable_key(&ks.elem, "sortBy")?;
            }
            recv.clone()
        }
        "flatten" => {
            require_arity_range(func, args.len(), 0, 1)?;
            require_list_or_dyn(Some(recv), "flatten")?;
            if args.len() == 1 {
                require_int(args.first(), "flatten")?;
            }
            CelType::list(CelType::Dyn)
        }
        "slice" => {
            require_arity(func, args.len(), 2)?;
            require_list_or_dyn(Some(recv), "slice")?;
            require_int(args.first(), "slice")?;
            require_int(args.get(1), "slice")?;
            recv.clone()
        }
        "getHours" | "getMinutes" | "getSeconds" | "getMilliseconds" => {
            if matches!(recv, CelType::Duration) {
                require_arity(func, args.len(), 0)?;
            } else {
                require_arity_range(func, args.len(), 0, 1)?;
                if !matches!(recv, CelType::Timestamp | CelType::Dyn) {
                    return Err(err_msg1(
                        CelErrorKind::TypeError,
                        "requires duration or timestamp",
                        func,
                    ));
                }
                if args.len() == 1 {
                    require_string(args.first(), func)?;
                }
            }
            CelType::Int
        }
        "getFullYear" | "getMonth" | "getDayOfMonth" | "getDayOfWeek" | "getDayOfYear"
        | "getDate" => {
            require_arity_range(func, args.len(), 0, 1)?;
            if !matches!(recv, CelType::Timestamp | CelType::Dyn) {
                return Err(err_msg1(
                    CelErrorKind::TypeError,
                    "requires timestamp",
                    func,
                ));
            }
            if args.len() == 1 {
                require_string(args.first(), func)?;
            }
            CelType::Int
        }
        _ => return Ok(None),
    };
    Ok(Some(ty))
}

/// Kubernetes CEL `authorizer` library methods (receiver-agnostic: the admission
/// environment declares `authorizer` as `dyn`). Builders and `check()` return `dyn`;
/// decision accessors return `bool` / `string`.
fn try_check_authz_method(func: &str, args: &[CelType]) -> Result<Option<CelType>, CelError> {
    let ty = match func {
        "path" | "group" | "resource" | "subresource" | "namespace" | "name" | "check" => {
            require_arity(func, args.len(), 1)?;
            require_string(args.first(), func)?;
            CelType::Dyn
        }
        "serviceAccount" => {
            require_arity(func, args.len(), 2)?;
            require_string(args.first(), func)?;
            require_string(args.get(1), func)?;
            CelType::Dyn
        }
        "allowed" | "errored" => {
            require_arity(func, args.len(), 0)?;
            CelType::Bool
        }
        "reason" | "error" => {
            require_arity(func, args.len(), 0)?;
            CelType::string()
        }
        _ => return Ok(None),
    };
    Ok(Some(ty))
}

fn unify_types(a: &CelType, b: &CelType) -> CelType {
    if a == b {
        return a.clone();
    }
    match (a, b) {
        (CelType::String { max_length: la }, CelType::String { max_length: lb }) => {
            CelType::String {
                max_length: (*la).max(*lb),
            }
        }
        (CelType::Bytes { max_length: la }, CelType::Bytes { max_length: lb }) => CelType::Bytes {
            max_length: (*la).max(*lb),
        },
        (CelType::Null, other) | (other, CelType::Null) => other.clone(),
        (CelType::Optional(ia), CelType::Optional(ib)) => CelType::optional(unify_types(ia, ib)),
        (CelType::Map(ma), CelType::Map(mb)) => CelType::map_bounded(
            unify_types(&ma.key, &mb.key),
            unify_types(&ma.value, &mb.value),
            ma.max_properties.max(mb.max_properties),
        ),
        _ => CelType::Dyn,
    }
}

fn check_ordered_pair(a: &CelType, b: &CelType) -> Result<(), CelError> {
    if matches!(a, CelType::Dyn) || matches!(b, CelType::Dyn) {
        return Ok(());
    }
    if a.is_numeric_or_dyn() && b.is_numeric_or_dyn() {
        return Ok(());
    }
    let ok = matches!(
        (a, b),
        (CelType::String { .. }, CelType::String { .. })
            | (CelType::String { .. }, CelType::IntOrString)
            | (CelType::IntOrString, CelType::String { .. })
            | (CelType::Bytes { .. }, CelType::Bytes { .. })
            | (CelType::Bool, CelType::Bool)
            | (CelType::Duration, CelType::Duration)
            | (CelType::Timestamp, CelType::Timestamp)
    );
    if ok {
        Ok(())
    } else {
        Err(err_cold(
            CelErrorKind::TypeError,
            "operands are not comparable with ordering operator",
        ))
    }
}

fn check_add(a: &CelType, b: &CelType) -> Result<CelType, CelError> {
    if matches!(a, CelType::Dyn) || matches!(b, CelType::Dyn) {
        return Ok(CelType::Dyn);
    }
    match (a, b) {
        (CelType::Int, CelType::Int) => Ok(CelType::Int),
        (CelType::Uint, CelType::Uint) => Ok(CelType::Uint),
        (CelType::Double, CelType::Double) => Ok(CelType::Double),
        (CelType::String { max_length: la }, CelType::String { max_length: lb }) => {
            Ok(CelType::String {
                max_length: la.saturating_add(*lb),
            })
        }
        (CelType::Bytes { max_length: la }, CelType::Bytes { max_length: lb }) => {
            Ok(CelType::Bytes {
                max_length: la.saturating_add(*lb),
            })
        }
        (CelType::List(la), CelType::List(lb)) => {
            let elem = if la.max_items == 0 {
                lb.elem.clone()
            } else if lb.max_items == 0 {
                la.elem.clone()
            } else {
                unify_types(&la.elem, &lb.elem)
            };
            let max_items = la.max_items.saturating_add(lb.max_items);
            if la.list_type == CelListType::Map && !la.map_keys().is_empty() {
                Ok(CelType::list_map(elem, la.map_keys().to_vec(), max_items))
            } else if lb.list_type == CelListType::Map && !lb.map_keys().is_empty() {
                Ok(CelType::list_map(elem, lb.map_keys().to_vec(), max_items))
            } else if la.list_type != CelListType::Atomic {
                Ok(CelType::list_with_type(elem, la.list_type, max_items))
            } else if lb.list_type != CelListType::Atomic {
                Ok(CelType::list_with_type(elem, lb.list_type, max_items))
            } else {
                Ok(CelType::list_bounded(elem, max_items))
            }
        }
        (CelType::Duration, CelType::Duration) => Ok(CelType::Duration),
        (CelType::Timestamp, CelType::Duration) | (CelType::Duration, CelType::Timestamp) => {
            Ok(CelType::Timestamp)
        }
        (CelType::IntOrString, CelType::Int) | (CelType::Int, CelType::IntOrString) => {
            Ok(CelType::Int)
        }
        (CelType::IntOrString, CelType::String { .. })
        | (CelType::String { .. }, CelType::IntOrString) => Ok(CelType::string()),
        (CelType::IntOrString, CelType::IntOrString) => Ok(CelType::Dyn),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "incompatible operand types for '+'",
        )),
    }
}

fn check_sub(a: &CelType, b: &CelType) -> Result<CelType, CelError> {
    if matches!(a, CelType::Dyn) || matches!(b, CelType::Dyn) {
        return Ok(CelType::Dyn);
    }
    match (a, b) {
        (CelType::Int | CelType::IntOrString, CelType::Int | CelType::IntOrString) => {
            Ok(CelType::Int)
        }
        (CelType::Uint, CelType::Uint) => Ok(CelType::Uint),
        (CelType::Double, CelType::Double) => Ok(CelType::Double),
        (CelType::Duration, CelType::Duration) | (CelType::Timestamp, CelType::Timestamp) => {
            Ok(CelType::Duration)
        }
        (CelType::Timestamp, CelType::Duration) => Ok(CelType::Timestamp),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "incompatible operand types for '-'",
        )),
    }
}

fn check_mul_div(a: &CelType, b: &CelType) -> Result<CelType, CelError> {
    if matches!(a, CelType::Dyn) || matches!(b, CelType::Dyn) {
        return Ok(CelType::Dyn);
    }
    match (a, b) {
        (CelType::Int | CelType::IntOrString, CelType::Int | CelType::IntOrString) => {
            Ok(CelType::Int)
        }
        (CelType::Uint, CelType::Uint) => Ok(CelType::Uint),
        (CelType::Double, CelType::Double) => Ok(CelType::Double),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "incompatible operand types for '*' or '/'",
        )),
    }
}

fn check_rem(a: &CelType, b: &CelType) -> Result<CelType, CelError> {
    if matches!(a, CelType::Dyn) || matches!(b, CelType::Dyn) {
        return Ok(CelType::Dyn);
    }
    match (a, b) {
        (CelType::Int | CelType::IntOrString, CelType::Int | CelType::IntOrString) => {
            Ok(CelType::Int)
        }
        (CelType::Uint, CelType::Uint) => Ok(CelType::Uint),
        _ => Err(err_cold(
            CelErrorKind::TypeError,
            "operator '%' requires int or uint operands",
        )),
    }
}

/// Resolves a field on an [`ObjectSchema`] per Kubernetes CRD CEL visibility rules:
/// 1. Explicitly declared properties (with CEL escaping support such as `x__dash__prop`).
/// 2. Standard embedded-resource fields (`apiVersion`, `kind`, `metadata.{name,generateName}`)
///    when `x-kubernetes-embedded-resource: true`.
/// 3. `additionalProperties` if declared.
///
/// Unknown fields on `x-kubernetes-preserve-unknown-fields: true` or embedded resources
/// are NOT exposed.
fn resolve_object_field_type(obj: &ObjectSchema, field: &str) -> Result<CelType, CelError> {
    if let Some((_, ft)) = obj.lookup_cel_field(field) {
        return Ok(ft.clone());
    }
    if obj.is_embedded_resource() {
        if let Some((_, ft)) = ObjectSchema::embedded_resource_field(field) {
            return Ok(ft);
        }
    }
    if let Some(ap) = obj.additional_properties() {
        return Ok(ap.clone());
    }
    Err(err_cold(
        CelErrorKind::UnknownField,
        &msg_undefined_field(field),
    ))
}

/// cel-go operator function name of a binary operator.
const fn binary_op_name(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Or => "_||_",
        BinaryOp::And => "_&&_",
        BinaryOp::Eq => "_==_",
        BinaryOp::Ne => "_!=_",
        BinaryOp::Lt => "_<_",
        BinaryOp::Le => "_<=_",
        BinaryOp::Gt => "_>_",
        BinaryOp::Ge => "_>=_",
        BinaryOp::In => "@in",
        BinaryOp::Add => "_+_",
        BinaryOp::Sub => "_-_",
        BinaryOp::Mul => "_*_",
        BinaryOp::Div => "_/_",
        BinaryOp::Rem => "_%_",
    }
}

/// Types cel-go's `size` overloads accept (an object type has none).
fn celgo_sized(t: &CelType) -> bool {
    matches!(
        t,
        CelType::String { .. }
            | CelType::Bytes { .. }
            | CelType::List(_)
            | CelType::Map(_)
            | CelType::IntOrString
            | CelType::Dyn
    )
}

/// cel-go's type conversion overloads (`common/stdlib/standard.go`, plus
/// the Kubernetes `string(ip)` / `string(cidr)` overloads): whether
/// `func(arg)` has one. Not a conversion: `true`. `int(null)` and
/// `string(null)` type check in cel-go (null is assignable to their
/// wrapper-typed overloads); `timestamp(null)` / `duration(null)` are left
/// to cel-go's literal validators, which this checker does not run.
fn celgo_converts(func: &str, arg: &CelType) -> bool {
    use CelType as T;
    if matches!(arg, T::Dyn | T::IntOrString) {
        return true;
    }
    match func {
        "bool" => matches!(arg, T::Bool | T::String { .. }),
        "bytes" => matches!(arg, T::Bytes { .. } | T::String { .. }),
        "double" => matches!(arg, T::Double | T::Int | T::Uint | T::String { .. }),
        "int" => matches!(
            arg,
            T::Int | T::Uint | T::Double | T::String { .. } | T::Timestamp | T::Duration | T::Null
        ),
        "uint" => matches!(arg, T::Uint | T::Int | T::Double | T::String { .. }),
        "string" => matches!(
            arg,
            T::String { .. }
                | T::Bool
                | T::Bytes { .. }
                | T::Double
                | T::Int
                | T::Uint
                | T::Timestamp
                | T::Duration
                | T::Ip
                | T::Cidr
                | T::Null
        ),
        "timestamp" => matches!(arg, T::Timestamp | T::String { .. } | T::Int | T::Null),
        "duration" => matches!(arg, T::Duration | T::String { .. } | T::Null),
        _ => true,
    }
}

/// Collecting-mode "no overload matches" marker; the cel-go message is built
/// from the node kind and its operand types by `celgo_message`.
#[cold]
#[inline(never)]
fn err_type_mismatch() -> CelError {
    err_cold(CelErrorKind::TypeError, "no matching overload")
}

fn require_arity(func: &str, got: usize, expected: usize) -> Result<(), CelError> {
    if got != expected {
        return Err(err_msg1(
            CelErrorKind::TypeError,
            "wrong argument count for",
            func,
        ));
    }
    Ok(())
}

fn require_arity_range(func: &str, got: usize, min: usize, max: usize) -> Result<(), CelError> {
    if got < min || got > max {
        return Err(err_msg1(
            CelErrorKind::TypeError,
            "wrong argument count for",
            func,
        ));
    }
    Ok(())
}

fn require_string(ty: Option<&CelType>, func: &str) -> Result<(), CelError> {
    match ty {
        Some(CelType::String { .. } | CelType::Dyn | CelType::IntOrString) => Ok(()),
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "expected string argument for",
            func,
        )),
    }
}

fn require_int(ty: Option<&CelType>, func: &str) -> Result<(), CelError> {
    match ty {
        Some(CelType::Int | CelType::Dyn | CelType::IntOrString) => Ok(()),
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "expected int argument for",
            func,
        )),
    }
}

fn require_list_or_dyn(ty: Option<&CelType>, func: &str) -> Result<(), CelError> {
    match ty {
        Some(CelType::List(_) | CelType::Dyn) => Ok(()),
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "expected list argument for",
            func,
        )),
    }
}

/// `isGreaterThan` / `isLessThan` / `compareTo`: both operands `Quantity` or
/// both `Semver` (`Dyn` matches either).
fn require_comparable_k8s(
    recv: &CelType,
    arg: Option<&CelType>,
    func: &str,
) -> Result<(), CelError> {
    let ok = matches!(
        (recv, arg),
        (CelType::Quantity, Some(CelType::Quantity | CelType::Dyn))
            | (CelType::Semver, Some(CelType::Semver | CelType::Dyn))
            | (
                CelType::Dyn,
                Some(CelType::Quantity | CelType::Semver | CelType::Dyn)
            )
    );
    if ok {
        Ok(())
    } else {
        Err(err_msg1(
            CelErrorKind::TypeError,
            "expected quantity or semver operands for",
            func,
        ))
    }
}

fn require_quantity(ty: Option<&CelType>, func: &str) -> Result<(), CelError> {
    match ty {
        Some(CelType::Quantity | CelType::Dyn) => Ok(()),
        _ => Err(err_msg1(
            CelErrorKind::TypeError,
            "expected quantity argument for",
            func,
        )),
    }
}

/// Checks that `ty` is one of cel-go `ext.Lists` comparable element types (or `Dyn`).
fn require_sortable_key(ty: &CelType, func: &str) -> Result<(), CelError> {
    let ok = matches!(
        ty,
        CelType::Bool
            | CelType::Int
            | CelType::Uint
            | CelType::Double
            | CelType::String { .. }
            | CelType::Bytes { .. }
            | CelType::IntOrString
            | CelType::Duration
            | CelType::Timestamp
            | CelType::Dyn
    );
    if ok {
        Ok(())
    } else {
        Err(err_msg1(
            CelErrorKind::TypeError,
            "list elements must be comparable for",
            func,
        ))
    }
}
