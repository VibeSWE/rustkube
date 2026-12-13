//! The admission CEL environment shared by `ValidatingAdmissionPolicy`,
//! `MutatingAdmissionPolicy` and webhook `matchConditions`.
//!
//! Every expression compiles over `rk-cel` with the upstream variables, all
//! typed `dyn`:
//!
//! * `object` / `oldObject` — the new / old object (`null` when absent),
//! * `request` — the `AdmissionRequest` attributes,
//! * `params` — the bound parameter resource (`null` without `paramKind`),
//! * `namespaceObject` — the request namespace (`null` when cluster-scoped),
//! * `variables` — a closed object exposing the policy `variables`
//!   **declared before** the expression (later or unknown names are compile
//!   errors, so the composition order is enforced statically),
//! * `authorizer` — the Kubernetes CEL authorizer library
//!   (`authorizer.group(g).resource(r).namespace(n).check(verb).allowed()`)
//!   answered by the API server's authorizer for the requesting user.
//!
//! Variables are evaluated lazily and at most once per [`Evaluator`]: an
//! expression evaluates only the variables its AST references (found by
//! `rk-cel`'s [`CompiledProgram::selected_fields`], so `variables . x` is a
//! reference and `'variables.x'` is not), in declaration order, and a
//! failing variable only fails an expression whose evaluation actually
//! reads it (`false && variables.broken` is `false`).
//!
//! KEP-2876 budgets: each call is capped at [`PER_CALL_COST_LIMIT`] by the
//! `rk-cel` runtime cost tracker, and every policy evaluation (all
//! mutations of a `MutatingAdmissionPolicy` included) shares one
//! [`RUNTIME_COST_BUDGET`], charged also for failing evaluations.

use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use rk_cel::{
    CelAuthorizer, CelType, CompileConfig, CompileEnv, CompiledProgram, EvalContext, EvalScratch,
    EvalValue, ExtraVar, ObjectSchema,
};
use rk_dyndoc::DynDoc;
use serde_json::{Map, Value};

/// Per-expression runtime cost limit (upstream `PerCallLimit`).
pub const PER_CALL_COST_LIMIT: u64 = 1_000_000;
/// Runtime cost budget shared by every expression of one policy
/// evaluation (upstream `RuntimeCELCostBudget`).
pub const RUNTIME_COST_BUDGET: u64 = 10_000_000;

/// The upstream message for an exhausted runtime budget.
pub const COST_BUDGET_EXCEEDED: &str =
    "validation failed due to running out of cost budget, no further validation rules will be run";

/// A compiled admission expression plus the policy variables it references.
#[derive(Clone, Debug)]
pub struct CompiledExpr {
    program: Arc<CompiledProgram>,
    /// Indices of the declared variables this expression mentions.
    var_refs: Vec<usize>,
}

impl CompiledExpr {
    /// The CEL source.
    #[must_use]
    pub fn source(&self) -> &str {
        self.program.source()
    }
}

/// A compiled policy variable (`spec.variables[i]`).
#[derive(Clone, Debug)]
pub struct CompiledVariable {
    /// Variable name.
    pub name: String,
    /// Its expression (may reference earlier variables only).
    pub expr: CompiledExpr,
}

fn compile_env(visible_vars: &[String]) -> CompileEnv {
    let mut vars = ObjectSchema::new();
    for v in visible_vars {
        vars = vars.with_field(v.clone(), CelType::Dyn);
    }
    CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_var("object", CelType::Dyn)
        .with_var("oldObject", CelType::Dyn)
        .with_var("request", CelType::Dyn)
        .with_var("params", CelType::Dyn)
        .with_var("namespaceObject", CelType::Dyn)
        .with_var("authorizer", CelType::Dyn)
        .with_var("variables", CelType::object(vars))
}

fn compile_config() -> CompileConfig {
    CompileConfig {
        // Admission expressions are typed `dyn`: the static estimate is
        // advisory upstream; the runtime per-call and per-policy budgets
        // below are enforced instead.
        static_cost_budget: u64::MAX,
        runtime_cost_budget: PER_CALL_COST_LIMIT,
        ..CompileConfig::default()
    }
}

/// Indices into `visible` of every variable the program's AST selects on
/// `variables` (declaration order).
fn variable_refs(program: &CompiledProgram, visible: &[String]) -> Vec<usize> {
    let mut out: Vec<usize> = program
        .selected_fields("variables")
        .iter()
        .filter_map(|name| visible.iter().position(|v| v == name))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Compiles `src` with the variables `visible` (declared before it).
///
/// # Errors
/// The `rk-cel` syntax / type error.
pub fn compile(src: &str, visible: &[String]) -> Result<CompiledExpr, String> {
    let program =
        CompiledProgram::compile_with_config(src, &compile_env(visible), &compile_config())
            .map_err(|e| format!("compilation failed: {e}"))?;
    let var_refs = variable_refs(&program, visible);
    Ok(CompiledExpr {
        program: Arc::new(program),
        var_refs,
    })
}

/// Human-readable CEL type name for validation diagnostics.
fn type_name(ty: &CelType) -> &'static str {
    match ty {
        CelType::Dyn => "dyn",
        CelType::Null => "null",
        CelType::Bool => "bool",
        CelType::Int => "int",
        CelType::Uint => "uint",
        CelType::Double => "double",
        CelType::String { .. } => "string",
        CelType::Bytes { .. } => "bytes",
        CelType::Duration => "google.protobuf.Duration",
        CelType::Timestamp => "google.protobuf.Timestamp",
        CelType::Quantity => "kubernetes.Quantity",
        CelType::Semver => "kubernetes.Semver",
        CelType::Url => "kubernetes.URL",
        CelType::Ip => "kubernetes.IP",
        CelType::Cidr => "kubernetes.CIDR",
        CelType::Format => "kubernetes.Format",
        CelType::Type => "type",
        CelType::IntOrString => "int_or_string",
        CelType::Optional(_) => "optional_type",
        CelType::List(_) => "list",
        CelType::Map(_) => "map",
        CelType::Object(_) => "object",
    }
}

/// Compiles `src` and verifies its static result type is `bool` (or `dyn`).
///
/// # Errors
/// A syntax/type error or a statically non-boolean result type.
pub fn compile_bool(src: &str, visible: &[String]) -> Result<CompiledExpr, String> {
    let expr = compile(src, visible)?;
    let ty = expr.program.result_type();
    if !matches!(ty, CelType::Bool | CelType::Dyn) {
        return Err(format!(
            "compilation failed: must evaluate to bool, got {}",
            type_name(ty)
        ));
    }
    Ok(expr)
}

/// Compiles `src` and verifies its static result type is `string` (or `dyn`).
///
/// # Errors
/// A syntax/type error or a statically non-string result type.
pub fn compile_string(src: &str, visible: &[String]) -> Result<CompiledExpr, String> {
    let expr = compile(src, visible)?;
    let ty = expr.program.result_type();
    if !matches!(ty, CelType::String { .. } | CelType::Dyn) {
        return Err(format!(
            "compilation failed: must evaluate to string, got {}",
            type_name(ty)
        ));
    }
    Ok(expr)
}

/// Compiles `src` and verifies its static result type is `string` or `null`
/// (or `dyn`), as required for `auditAnnotations[*].valueExpression`.
///
/// # Errors
/// A syntax/type error or a statically incompatible result type.
pub fn compile_string_or_null(src: &str, visible: &[String]) -> Result<CompiledExpr, String> {
    let expr = compile(src, visible)?;
    let ty = expr.program.result_type();
    if !matches!(ty, CelType::String { .. } | CelType::Null | CelType::Dyn) {
        return Err(format!(
            "compilation failed: must evaluate to string or null, got {}",
            type_name(ty)
        ));
    }
    Ok(expr)
}

/// Compiles an `ApplyConfiguration` mutation expression, verifying its static
/// result type can yield an object (`Object{…}` / map / object / dyn).
///
/// # Errors
/// A syntax/type error or a statically non-object result type.
pub fn compile_apply_configuration(src: &str, visible: &[String]) -> Result<CompiledExpr, String> {
    let expr = compile(src, visible)?;
    let ty = expr.program.result_type();
    let ok = match ty {
        CelType::Map(_) | CelType::Object(_) | CelType::Dyn => true,
        CelType::Optional(inner) => {
            matches!(
                inner.as_ref(),
                CelType::Map(_) | CelType::Object(_) | CelType::Dyn
            )
        }
        _ => false,
    };
    if !ok {
        return Err(format!(
            "compilation failed: must evaluate to Object, got {}",
            type_name(ty)
        ));
    }
    Ok(expr)
}

/// Compiles a `JSONPatch` mutation expression, verifying its static result
/// type can yield a list of patch operations (`list` / `dyn`).
///
/// # Errors
/// A syntax/type error or a statically non-list result type.
pub fn compile_json_patch(src: &str, visible: &[String]) -> Result<CompiledExpr, String> {
    let expr = compile(src, visible)?;
    let ty = expr.program.result_type();
    if !matches!(ty, CelType::List(_) | CelType::Dyn) {
        return Err(format!(
            "compilation failed: must evaluate to list, got {}",
            type_name(ty)
        ));
    }
    Ok(expr)
}

/// Compiles `spec.variables` in order (each sees only its predecessors).
///
/// # Errors
/// The first failing variable (`variables[i].expression: …`).
pub fn compile_variables(
    vars: &[rk_api_admissionregistration::Variable],
) -> Result<Vec<CompiledVariable>, String> {
    let mut names: Vec<String> = Vec::with_capacity(vars.len());
    let mut out = Vec::with_capacity(vars.len());
    for (i, v) in vars.iter().enumerate() {
        if v.name.is_empty() || names.contains(&v.name) {
            return Err(format!(
                "spec.variables[{i}].name: Invalid value: {:?}: must be a unique, non-empty name",
                v.name
            ));
        }
        let expr = compile(&v.expression, &names)
            .map_err(|e| format!("spec.variables[{i}].expression: {e}"))?;
        names.push(v.name.clone());
        out.push(CompiledVariable {
            name: v.name.clone(),
            expr,
        });
    }
    Ok(out)
}

fn doc_of(v: Option<&Value>) -> Result<DynDoc, String> {
    doc_of_buf(v, &mut Vec::new())
}

/// [`doc_of`] encoding through the caller's reusable `buf`: the inputs of
/// one [`Activation`] (object, old object, request, …) share one buffer
/// instead of each growing a fresh `Vec` from 128 bytes, and an absent
/// input parses the static `null` without any buffer. Same bytes as
/// `serde_json::to_vec` (which is `to_writer` into a new `Vec`).
fn doc_of_buf(v: Option<&Value>, buf: &mut Vec<u8>) -> Result<DynDoc, String> {
    let bytes: &[u8] = match v {
        Some(v) => {
            buf.clear();
            serde_json::to_writer(&mut *buf, v).map_err(|e| format!("encode CEL input: {e}"))?;
            buf.as_slice()
        }
        None => b"null",
    };
    DynDoc::parse(bytes).map_err(|e| format!("decode CEL input: {e}"))
}

fn null_doc() -> Arc<DynDoc> {
    static NULL: OnceLock<Arc<DynDoc>> = OnceLock::new();
    Arc::clone(NULL.get_or_init(|| {
        Arc::new(DynDoc::parse(b"null").unwrap_or_else(|_| DynDoc::empty_object()))
    }))
}

fn doc_arc_buf(v: Option<&Value>, buf: &mut Vec<u8>) -> Result<Arc<DynDoc>, String> {
    match v {
        Some(v) => doc_of_buf(Some(v), buf).map(Arc::new),
        None => Ok(null_doc()),
    }
}

/// Immutable CEL inputs of one evaluation (`object`, `oldObject`,
/// `request`, `params`, `namespaceObject`), shared behind `Arc` so multiple
/// policies, bindings, parameters, or mutation steps reuse converted documents
/// in `O(1)`.
#[derive(Clone, Debug)]
pub struct Activation {
    object: Arc<DynDoc>,
    old_object: Arc<DynDoc>,
    request: Arc<DynDoc>,
    params: Arc<DynDoc>,
    namespace_object: Arc<DynDoc>,
}

impl Activation {
    /// Builds the activation.
    ///
    /// # Errors
    /// An input that cannot be converted to a `DynDoc`.
    pub fn new(
        object: Option<&Value>,
        old_object: Option<&Value>,
        request: &Value,
        params: Option<&Value>,
        namespace_object: Option<&Value>,
    ) -> Result<Self, String> {
        let mut buf = Vec::new();
        Ok(Self {
            object: doc_arc_buf(object, &mut buf)?,
            old_object: doc_arc_buf(old_object, &mut buf)?,
            request: doc_arc_buf(Some(request), &mut buf)?,
            params: doc_arc_buf(params, &mut buf)?,
            namespace_object: doc_arc_buf(namespace_object, &mut buf)?,
        })
    }

    /// The same activation with another `object` (mutation chains); shares the
    /// other four inputs in `O(1)` via `Arc::clone`.
    ///
    /// # Errors
    /// An object that cannot be converted.
    pub fn with_object(&self, object: &Value) -> Result<Self, String> {
        Ok(Self {
            object: Arc::new(doc_of(Some(object))?),
            old_object: Arc::clone(&self.old_object),
            request: Arc::clone(&self.request),
            params: Arc::clone(&self.params),
            namespace_object: Arc::clone(&self.namespace_object),
        })
    }

    /// The same activation with another `params` object; shares the other four
    /// inputs in `O(1)` via `Arc::clone`.
    ///
    /// # Errors
    /// A parameter object that cannot be converted.
    pub fn with_params(&self, params: Option<&Value>) -> Result<Self, String> {
        let params = match params {
            Some(v) => Arc::new(doc_of(Some(v))?),
            None => null_doc(),
        };
        Ok(Self {
            object: Arc::clone(&self.object),
            old_object: Arc::clone(&self.old_object),
            request: Arc::clone(&self.request),
            params,
            namespace_object: Arc::clone(&self.namespace_object),
        })
    }
}

/// Converts a CEL result to JSON (`Bytes` as base64, quantities /
/// durations / timestamps / URLs / CIDRs / IPs / semvers as their canonical strings,
/// `optional.none()` as `null`).
///
/// # Errors
/// A value with no JSON form (NaN, types, format validators, non-scalar
/// map keys).
pub fn eval_to_json(v: EvalValue) -> Result<Value, String> {
    Ok(match v {
        EvalValue::Null | EvalValue::Optional(None) => Value::Null,
        EvalValue::Bool(b) => Value::Bool(b),
        EvalValue::Int(i) => Value::from(i),
        EvalValue::Uint(u) => Value::from(u),
        EvalValue::Double(d) => serde_json::Number::from_f64(d)
            .map(Value::Number)
            .ok_or_else(|| "non-finite double has no JSON form".to_owned())?,
        EvalValue::String(s) => Value::String(s),
        EvalValue::Bytes(b) => Value::String(base64::engine::general_purpose::STANDARD.encode(b)),
        EvalValue::List(items) => Value::Array(
            items
                .into_iter()
                .map(eval_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        EvalValue::Map(entries) => {
            let mut m = Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key = match k {
                    EvalValue::String(s) => s,
                    EvalValue::Int(i) => i.to_string(),
                    EvalValue::Uint(u) => u.to_string(),
                    EvalValue::Bool(b) => b.to_string(),
                    _ => return Err("unsupported CEL map key type".to_owned()),
                };
                if !matches!(v, EvalValue::Optional(None)) {
                    m.insert(key, eval_to_json(v)?);
                }
            }
            Value::Object(m)
        }
        EvalValue::Duration(d) => Value::String(d.to_string()),
        EvalValue::Timestamp(t) => Value::String(t.to_string()),
        EvalValue::Quantity(q) => Value::String(q.to_string()),
        EvalValue::Url(u) => Value::String(u.raw),
        EvalValue::Ip(ip) => Value::String(ip.to_string()),
        EvalValue::Cidr(c) => Value::String(c.to_string()),
        EvalValue::Semver(v) => Value::String(v.to_string()),
        EvalValue::Optional(Some(inner)) => eval_to_json(*inner)?,
        EvalValue::Type(_) | EvalValue::Format(_) => {
            return Err("CEL type values have no JSON form".to_owned());
        }
    })
}

/// Evaluates expressions of one policy evaluation against an
/// [`Activation`], memoizing lazily evaluated variables and charging the
/// shared [`RUNTIME_COST_BUDGET`].
pub struct Evaluator<'a> {
    act: &'a Activation,
    vars: &'a [CompiledVariable],
    values: Vec<Option<Result<Value, String>>>,
    vars_doc: DynDoc,
    /// `true` when at least one variable succeeded since the last `vars_doc` rebuild.
    vars_dirty: bool,
    /// JSON encode buffer reused by every `variables` rebuild (lives only
    /// as long as this one policy evaluation).
    vars_json: Vec<u8>,
    scratch: EvalScratch,
    cost_used: u64,
    authorizer: Option<&'a dyn CelAuthorizer>,
}

impl core::fmt::Debug for Evaluator<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Evaluator")
            .field("cost_used", &self.cost_used)
            .finish_non_exhaustive()
    }
}

impl<'a> Evaluator<'a> {
    /// A fresh evaluator (no variable evaluated yet, no cost charged).
    #[must_use]
    pub fn new(act: &'a Activation, vars: &'a [CompiledVariable]) -> Self {
        Self {
            act,
            vars,
            values: vec![None; vars.len()],
            vars_doc: DynDoc::empty_object(),
            vars_dirty: false,
            vars_json: Vec::new(),
            scratch: EvalScratch::new(),
            cost_used: 0,
            authorizer: None,
        }
    }

    /// The same evaluator with `used` cost already charged (one budget
    /// shared across several evaluators of one policy evaluation).
    #[must_use]
    pub const fn with_cost_used(mut self, used: u64) -> Self {
        self.cost_used = used;
        self
    }

    /// Binds the `authorizer` library to `authz`.
    #[must_use]
    pub fn with_authorizer(mut self, authz: Option<&'a dyn CelAuthorizer>) -> Self {
        self.authorizer = authz;
        self
    }

    /// Runtime cost charged so far.
    #[must_use]
    pub const fn cost_used(&self) -> u64 {
        self.cost_used
    }

    fn rebuild_vars_doc(&mut self) -> Result<(), String> {
        self.vars_json.clear();
        self.vars_json.push(b'{');
        let mut first = true;
        for (v, val) in self.vars.iter().zip(&self.values) {
            if let Some(Ok(val)) = val {
                if !core::mem::replace(&mut first, false) {
                    self.vars_json.push(b',');
                }
                serde_json::to_writer(&mut self.vars_json, &v.name)
                    .map_err(|e| format!("encode CEL input: {e}"))?;
                self.vars_json.push(b':');
                serde_json::to_writer(&mut self.vars_json, val)
                    .map_err(|e| format!("encode CEL input: {e}"))?;
            }
        }
        self.vars_json.push(b'}');
        self.vars_doc =
            DynDoc::parse(&self.vars_json).map_err(|e| format!("decode CEL input: {e}"))?;
        self.vars_dirty = false;
        Ok(())
    }

    /// Evaluates every variable `refs` (transitively) needs, in order, batching
    /// `vars_doc` rebuilds so independent variables never trigger `O(V^2)` JSON
    /// roundtrips. A failing variable is recorded and left out of `variables`;
    /// it only fails an expression that actually reads it ([`Self::eval`]).
    fn ensure_vars(&mut self, refs: &[usize]) -> Result<(), String> {
        self.ensure_vars_inner(refs)?;
        if self.vars_dirty {
            self.rebuild_vars_doc()?;
        }
        Ok(())
    }

    fn ensure_vars_inner(&mut self, refs: &[usize]) -> Result<(), String> {
        // `vars` outlives `self` (`'a`): its dependency lists are borrowed,
        // never cloned, across the recursive `&mut self` calls.
        let vars: &'a [CompiledVariable] = self.vars;
        for &i in refs {
            let Some(var) = vars.get(i) else {
                continue;
            };
            if self.values.get(i).is_some_and(Option::is_some) {
                continue;
            }
            let deps = var.expr.var_refs.as_slice();
            if !deps.is_empty() {
                self.ensure_vars_inner(deps)?;
                if self.vars_dirty {
                    self.rebuild_vars_doc()?;
                }
            }
            let res = self.run_referencing(&var.expr, deps).and_then(eval_to_json);
            let succeeded = res.is_ok();
            if let Some(slot) = self.values.get_mut(i) {
                *slot = Some(res);
            }
            if succeeded {
                self.vars_dirty = true;
            }
        }
        Ok(())
    }

    /// Runs `e`; when it fails while one of the variables `refs` it
    /// references has failed, the variable's failure is reported (the
    /// expression could not have succeeded without it).
    fn run_referencing(&mut self, e: &CompiledExpr, refs: &[usize]) -> Result<EvalValue, String> {
        let out = self.run(e);
        if out.is_err() {
            for &i in refs {
                if let Some(Some(Err(err))) = self.values.get(i) {
                    if err == COST_BUDGET_EXCEEDED {
                        return Err(COST_BUDGET_EXCEEDED.to_owned());
                    }
                    let name = self.vars.get(i).map_or("", |v| v.name.as_str());
                    return Err(format!("variable {name:?} evaluation failed: {err}"));
                }
            }
        }
        out
    }

    fn run(&mut self, e: &CompiledExpr) -> Result<EvalValue, String> {
        if self.cost_used >= RUNTIME_COST_BUDGET {
            return Err(COST_BUDGET_EXCEEDED.to_owned());
        }
        let extra = [
            ExtraVar {
                name: "object",
                value: self.act.object.root_ref(),
                schema: None,
            },
            ExtraVar {
                name: "oldObject",
                value: self.act.old_object.root_ref(),
                schema: None,
            },
            ExtraVar {
                name: "request",
                value: self.act.request.root_ref(),
                schema: None,
            },
            ExtraVar {
                name: "params",
                value: self.act.params.root_ref(),
                schema: None,
            },
            ExtraVar {
                name: "namespaceObject",
                value: self.act.namespace_object.root_ref(),
                schema: None,
            },
            ExtraVar {
                name: "variables",
                value: self.vars_doc.root_ref(),
                schema: None,
            },
        ];
        // Never zero here (checked above): a zero budget would mean "use
        // the program default" to `rk-cel`.
        let remaining = RUNTIME_COST_BUDGET - self.cost_used;
        let mut ctx = EvalContext::new(self.act.object.root_ref(), None)
            .with_extra_vars(&extra)
            .with_cost_budget(remaining.min(PER_CALL_COST_LIMIT));
        if let Some(a) = self.authorizer {
            ctx = ctx.with_authorizer(a);
        }
        let (out, cost) = e.program.eval_with_context_charged(&ctx, &mut self.scratch);
        // Charged whether the evaluation succeeded or failed.
        self.cost_used = self.cost_used.saturating_add(cost);
        out.map_err(|err| {
            if err.kind() == rk_cel::CelErrorKind::CostBudgetExceeded
                && remaining <= PER_CALL_COST_LIMIT
            {
                COST_BUDGET_EXCEEDED.to_owned()
            } else {
                err.to_string()
            }
        })
    }

    /// Evaluates `e` (after its variables).
    ///
    /// # Errors
    /// A variable or evaluation error, or an exhausted budget.
    pub fn eval(&mut self, e: &CompiledExpr) -> Result<EvalValue, String> {
        self.ensure_vars(&e.var_refs)?;
        self.run_referencing(e, &e.var_refs)
    }

    /// Evaluates `e`, requiring a `bool`.
    ///
    /// # Errors
    /// As [`Self::eval`], or a non-`bool` result.
    pub fn eval_bool(&mut self, e: &CompiledExpr) -> Result<bool, String> {
        match self.eval(e)? {
            EvalValue::Bool(b) => Ok(b),
            other => Err(format!(
                "expression {:?} must evaluate to bool, got {}",
                e.source(),
                kind_name(&other)
            )),
        }
    }
}

fn kind_name(v: &EvalValue) -> &'static str {
    match v {
        EvalValue::Null => "null",
        EvalValue::String(_) => "string",
        EvalValue::Int(_) => "int",
        EvalValue::Uint(_) => "uint",
        EvalValue::Double(_) => "double",
        EvalValue::List(_) => "list",
        EvalValue::Map(_) => "map",
        EvalValue::Optional(_) => "optional",
        _ => "value",
    }
}

#[cfg(test)]
mod tests {
    use rk_api_admissionregistration::Variable;
    use serde_json::json;

    use super::*;

    fn var(name: &str, expr: &str) -> Variable {
        Variable {
            name: name.to_owned(),
            expression: expr.to_owned(),
        }
    }

    #[test]
    fn variables_are_ordered_lazy_and_memoized() {
        let vars = compile_variables(&[
            var("replicas", "object.spec.replicas"),
            var("broken", "object.spec.missing.deeper"),
            var("double", "variables.replicas * 2"),
        ])
        .unwrap();
        // Forward references are compile errors.
        assert!(compile_variables(&[var("a", "variables.b"), var("b", "1")]).is_err());
        assert!(compile_variables(&[var("a", "1"), var("a", "2")]).is_err());

        let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
        let e = compile("variables . double > 5", &names).unwrap();
        let obj = json!({"spec": {"replicas": 3}});
        let act = Activation::new(Some(&obj), None, &json!({}), None, None).unwrap();
        let mut ev = Evaluator::new(&act, &vars);
        // `broken` is never needed, so its error never surfaces.
        assert!(ev.eval_bool(&e).unwrap());
        assert!(ev.values[1].is_none());
        let b = compile("variables.broken == 1", &names).unwrap();
        assert!(ev.eval_bool(&b).unwrap_err().contains("broken"));
        assert!(ev.cost_used() > 0);
        // Short-circuited: the failing variable is never read.
        let lazy = compile("false && variables.broken == 1", &names).unwrap();
        assert!(!ev.eval_bool(&lazy).unwrap());
        let lazy = compile("variables.replicas == 3 || variables.broken == 1", &names).unwrap();
        assert!(ev.eval_bool(&lazy).unwrap());
    }

    #[test]
    fn cost_is_charged_on_failure_and_zero_budget_is_exhausted() {
        let e = compile(
            "[1, 2, 3].map(x, x * 2).size() > 0 && object.missing == 1",
            &[],
        )
        .unwrap();
        let obj = json!({});
        let act = Activation::new(Some(&obj), None, &json!({}), None, None).unwrap();
        let mut ev = Evaluator::new(&act, &[]);
        assert!(ev.eval_bool(&e).is_err());
        assert!(ev.cost_used() > 0, "a failed evaluation is still charged");
        let mut spent = Evaluator::new(&act, &[]).with_cost_used(RUNTIME_COST_BUDGET);
        let t = compile("true", &[]).unwrap();
        assert_eq!(spent.eval_bool(&t).unwrap_err(), COST_BUDGET_EXCEEDED);
    }

    /// The shared encode buffer leaves no stale bytes behind (a shorter
    /// input after a longer one) and every input decodes exactly like a
    /// fresh `serde_json::to_vec` (absent inputs as `null`).
    #[test]
    fn activation_inputs_match_fresh_encodings() {
        let fresh = |v: Option<&Value>| {
            let bytes = v.map_or_else(|| b"null".to_vec(), |v| serde_json::to_vec(v).unwrap());
            DynDoc::parse(&bytes).unwrap()
        };
        let obj =
            json!({"metadata": {"name": "a"}, "spec": {"replicas": 3, "pad": "x".repeat(300)}});
        let old = json!({"spec": {"replicas": 1}});
        let request = json!({"operation": "UPDATE", "uid": "u-1"});
        let ns = json!({"metadata": {"name": "default"}});
        let act = Activation::new(Some(&obj), Some(&old), &request, None, Some(&ns)).unwrap();
        assert_eq!(*act.object, fresh(Some(&obj)));
        assert_eq!(*act.old_object, fresh(Some(&old)));
        assert_eq!(*act.request, fresh(Some(&request)));
        assert_eq!(*act.params, fresh(None));
        assert_eq!(*act.namespace_object, fresh(Some(&ns)));
        let act = Activation::new(None, None, &request, Some(&old), None).unwrap();
        assert_eq!(*act.object, fresh(None));
        assert_eq!(*act.old_object, fresh(None));
        assert_eq!(*act.params, fresh(Some(&old)));
    }

    #[test]
    fn json_conversion_and_type_errors() {
        let e = compile("{'a': [1, 2u, 'x', null, b'hi'], 'b': 1.5}", &[]).unwrap();
        let act = Activation::new(None, None, &json!({}), None, None).unwrap();
        let mut ev = Evaluator::new(&act, &[]);
        let out = eval_to_json(ev.eval(&e).unwrap()).unwrap();
        assert_eq!(out, json!({"a": [1, 2, "x", null, "aGk="], "b": 1.5}));
        let s = compile("'x'", &[]).unwrap();
        assert!(ev.eval_bool(&s).is_err());
        assert!(compile("Objekt{a: 1}", &[]).is_err());
        assert!(compile("variables.nope", &[]).is_err());
    }

    #[test]
    fn variable_refs_come_from_the_ast() {
        let names = vec!["a".to_owned(), "ab".to_owned()];
        let refs = |src: &str| compile(src, &names).unwrap().var_refs;
        assert_eq!(refs("variables.ab + variables.a"), vec![0, 1]);
        assert_eq!(refs("variables . ab > 1"), vec![1]);
        assert_eq!(refs("'variables.a' == string(variables.ab)"), vec![1]);
        assert_eq!(refs("has(variables.a)"), vec![0]);
    }

    #[test]
    fn activation_shares_unchanged_docs_and_batches_variable_rebuilds() {
        let obj = json!({"a": 1, "b": 2, "c": 3});
        let old = json!({"a": 0});
        let req = json!({"operation": "UPDATE"});
        let ns = json!({"metadata": {"name": "prod"}});
        let act = Activation::new(Some(&obj), Some(&old), &req, None, Some(&ns)).expect("act");
        let act2 = act.with_object(&json!({"a": 10})).expect("with_object");
        assert!(!Arc::ptr_eq(&act.object, &act2.object));
        assert!(Arc::ptr_eq(&act.old_object, &act2.old_object));
        assert!(Arc::ptr_eq(&act.request, &act2.request));
        assert!(Arc::ptr_eq(&act.params, &act2.params));
        assert!(Arc::ptr_eq(&act.namespace_object, &act2.namespace_object));

        let act3 = act
            .with_params(Some(&json!({"max": 10})))
            .expect("with_params");
        assert!(Arc::ptr_eq(&act.object, &act3.object));
        assert!(!Arc::ptr_eq(&act.params, &act3.params));

        let vars = compile_variables(&[
            var("x", "object.a"),
            var("y", "object.b"),
            var("z", "object.c"),
            var("sum", "variables.x + variables.y + variables.z"),
        ])
        .expect("compile vars");
        let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
        let expr = compile(
            "variables.x == 1 && variables.y == 2 && variables.z == 3 && variables.sum == 6",
            &names,
        )
        .expect("compile expr");
        let mut ev = Evaluator::new(&act, &vars);
        assert!(ev.eval_bool(&expr).expect("eval"));
    }
}
