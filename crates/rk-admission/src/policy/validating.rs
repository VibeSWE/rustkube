//! `ValidatingAdmissionPolicy` + `ValidatingAdmissionPolicyBinding`.
//!
//! For every binding (sorted by name) whose policy exists, whose policy
//! `matchConstraints` and binding `matchResources` match the request and
//! whose `matchConditions` all hold, each `validations` expression is
//! evaluated once per bound parameter object. A `false` validation is a
//! violation reported through the binding's `validationActions`:
//!
//! * `Deny` — the request is rejected with the validation `reason`
//!   (`Invalid` / 422 by default) and
//!   `ValidatingAdmissionPolicy '<p>' with binding '<b>' denied request: <msg>`,
//! * `Warn` — a `Warning` header
//!   `Validation failed for ValidatingAdmissionPolicy '<p>' with binding '<b>': <msg>`,
//! * `Audit` — a `validation.policy.admission.k8s.io/validation_failure`
//!   audit annotation.
//!
//! Evaluation and configuration errors follow the policy `failurePolicy`
//! (`Fail`: a `Deny`-style rejection; `Ignore`: skipped). `auditAnnotations`
//! become `<policy>/<key>` audit annotations; they are evaluated after — and
//! independently of — the validations: an audit-annotation error is handled
//! by `failurePolicy` on its own and never discards a validation failure
//! already collected (a denied request stays denied).
//!
//! Under `matchPolicy: Equivalent` a policy matched at another served
//! version evaluates against the request converted to that version
//! ([`VersionView`]).

use std::sync::Arc;

use rk_api_admissionregistration::{
    MatchResources, ParamKind, ParamRef, ValidatingAdmissionPolicy,
    ValidatingAdmissionPolicyBinding,
};
use rk_api_meta::Status;
use rk_cel::{CelAuthorizer, EvalValue};
use serde_json::{Value, json};

use super::FailurePolicy;
use super::cel::{self, Activation, CompiledExpr, CompiledVariable, Evaluator};
use super::matching::{MatchInputs, RequestAttrs, match_resources, match_resources_version};
use super::params::{self, ParamQuery, ParamSource, Params};
use crate::error::AdmissionError;

/// Plugin name reported on rejections.
pub const PLUGIN_NAME: &str = "ValidatingAdmissionPolicy";
/// Audit annotation key of `Audit` validation failures.
pub const VALIDATION_FAILURE_ANNOTATION: &str =
    "validation.policy.admission.k8s.io/validation_failure";

/// A compiled `validations[i]`.
#[derive(Clone, Debug)]
pub struct CompiledValidation {
    expr: CompiledExpr,
    message: String,
    message_expr: Option<CompiledExpr>,
    reason: String,
}

/// A compiled `ValidatingAdmissionPolicy` (or its compile error).
#[derive(Clone, Debug)]
pub struct CompiledValidatingPolicy {
    /// `metadata.name`.
    pub name: String,
    /// `spec.failurePolicy`.
    pub failure_policy: FailurePolicy,
    /// `spec.paramKind`.
    pub param_kind: Option<ParamKind>,
    /// `spec.matchConstraints`.
    pub match_constraints: Option<MatchResources>,
    match_conditions: Vec<(String, CompiledExpr)>,
    variables: Vec<CompiledVariable>,
    validations: Vec<CompiledValidation>,
    /// `auditAnnotations` by key: each value expression compiles on its own
    /// — a compile error is reported (per `failurePolicy`) only when that
    /// annotation is evaluated, never disabling the policy's validations.
    audit_annotations: Vec<(String, Result<CompiledExpr, String>)>,
    /// The compile error, if the policy is unusable (every evaluation then
    /// fails under `failurePolicy`).
    pub error: Option<String>,
}

impl CompiledValidatingPolicy {
    /// Compile errors on `spec.auditAnnotations[*].valueExpression` (kept
    /// separate from [`Self::error`] so a pre-existing stored policy's
    /// validations still run, while REST validation surfaces and rejects them).
    pub fn audit_annotation_errors(&self) -> impl Iterator<Item = &str> {
        self.audit_annotations
            .iter()
            .filter_map(|(_, r)| r.as_ref().err().map(String::as_str))
    }
}

fn reason_code(reason: &str) -> Result<i32, String> {
    match reason {
        "" | "Invalid" => Ok(422),
        "Unauthorized" => Ok(401),
        "Forbidden" => Ok(403),
        "RequestEntityTooLarge" => Ok(413),
        other => Err(super::unsupported(
            "reason",
            other,
            &[
                "Unauthorized",
                "Forbidden",
                "Invalid",
                "RequestEntityTooLarge",
            ],
        )),
    }
}

/// Compiles `spec.matchConditions` (no variables in scope).
///
/// # Errors
/// A duplicate / empty name, more than 64 conditions, or a compile error.
pub fn compile_match_conditions(
    conds: &[rk_api_admissionregistration::MatchCondition],
    visible_vars: &[String],
) -> Result<Vec<(String, CompiledExpr)>, String> {
    if conds.len() > 64 {
        return Err(format!(
            "matchConditions: Too many: {}: must have at most 64 items",
            conds.len()
        ));
    }
    let mut out: Vec<(String, CompiledExpr)> = Vec::with_capacity(conds.len());
    for (i, c) in conds.iter().enumerate() {
        if c.name.is_empty() || out.iter().any(|(n, _)| *n == c.name) {
            return Err(format!(
                "matchConditions[{i}].name: Invalid value: {:?}: must be a unique, non-empty name",
                c.name
            ));
        }
        let e = cel::compile_bool(&c.expression, visible_vars)
            .map_err(|e| format!("matchConditions[{i}].expression: {e}"))?;
        out.push((c.name.clone(), e));
    }
    Ok(out)
}

fn variable_names(vars: &[CompiledVariable]) -> Vec<String> {
    vars.iter().map(|v| v.name.clone()).collect()
}

fn compile_spec(
    p: &ValidatingAdmissionPolicy,
    out: &mut CompiledValidatingPolicy,
) -> Result<(), String> {
    let s = &p.spec;
    out.variables = cel::compile_variables(&s.variables)?;
    let names = variable_names(&out.variables);
    out.match_conditions =
        compile_match_conditions(&s.match_conditions, &[]).map_err(|e| format!("spec.{e}"))?;
    if s.validations.is_empty() && s.audit_annotations.is_empty() {
        return Err(
            "spec: Required value: validations or auditAnnotations must contain at least one item"
                .to_owned(),
        );
    }
    for (i, v) in s.validations.iter().enumerate() {
        let expr = cel::compile_bool(&v.expression, &names)
            .map_err(|e| format!("spec.validations[{i}].expression: {e}"))?;
        let message_expr = if v.message_expression.is_empty() {
            None
        } else {
            Some(
                cel::compile_string(&v.message_expression, &names)
                    .map_err(|e| format!("spec.validations[{i}].messageExpression: {e}"))?,
            )
        };
        let reason = v.reason.clone().unwrap_or_default();
        reason_code(&reason).map_err(|e| format!("spec.validations[{i}].{e}"))?;
        out.validations.push(CompiledValidation {
            expr,
            message: v.message.clone(),
            message_expr,
            reason,
        });
    }
    for (i, a) in s.audit_annotations.iter().enumerate() {
        if a.key.is_empty() || out.audit_annotations.iter().any(|(k, _)| *k == a.key) {
            return Err(format!(
                "spec.auditAnnotations[{i}].key: Invalid value: {:?}: must be a unique, non-empty key",
                a.key
            ));
        }
        let e = cel::compile_string_or_null(&a.value_expression, &names)
            .map_err(|e| format!("spec.auditAnnotations[{i}].valueExpression: {e}"));
        out.audit_annotations.push((a.key.clone(), e));
    }
    Ok(())
}

/// Compiles a `ValidatingAdmissionPolicy`; a compile error is recorded in
/// [`CompiledValidatingPolicy::error`] (never a panic or a silent skip).
#[must_use]
pub fn compile_policy(p: &ValidatingAdmissionPolicy) -> CompiledValidatingPolicy {
    let fp = FailurePolicy::parse(p.spec.failure_policy.as_deref());
    let mut out = CompiledValidatingPolicy {
        name: p.metadata.name.clone(),
        failure_policy: fp.clone().unwrap_or_default(),
        param_kind: p.spec.param_kind.as_deref().cloned(),
        match_constraints: p.spec.match_constraints.as_deref().cloned(),
        match_conditions: Vec::new(),
        variables: Vec::new(),
        validations: Vec::new(),
        audit_annotations: Vec::new(),
        error: None,
    };
    if let Err(e) = fp.and_then(|_| compile_spec(p, &mut out)) {
        out.error = Some(e);
    }
    out
}

/// `validationActions`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ValidationActions {
    /// `Deny`.
    pub deny: bool,
    /// `Warn`.
    pub warn: bool,
    /// `Audit`.
    pub audit: bool,
}

impl ValidationActions {
    /// Parses `validationActions` (required, unique, `Deny` and `Warn` are
    /// mutually exclusive).
    ///
    /// # Errors
    /// An empty list, a duplicate, an unknown action or `Deny` + `Warn`.
    pub fn parse(actions: &[String]) -> Result<Self, String> {
        if actions.is_empty() {
            return Err("spec.validationActions: Required value: at least one validation action is required".to_owned());
        }
        let mut out = Self::default();
        for a in actions {
            let slot = match a.as_str() {
                "Deny" => &mut out.deny,
                "Warn" => &mut out.warn,
                "Audit" => &mut out.audit,
                other => {
                    return Err(format!(
                        "spec.{}",
                        super::unsupported("validationActions", other, &["Audit", "Deny", "Warn"])
                    ));
                }
            };
            if *slot {
                return Err(format!("spec.validationActions: Duplicate value: {a:?}"));
            }
            *slot = true;
        }
        if out.deny && out.warn {
            return Err("spec.validationActions: Invalid value: [\"Deny\",\"Warn\"]: must not contain both Deny and Warn (repeating the same validation failure information in the API response and headers serves no purpose)".to_owned());
        }
        Ok(out)
    }

    fn names(self) -> Vec<&'static str> {
        let mut v = Vec::with_capacity(3);
        if self.deny {
            v.push("Deny");
        }
        if self.warn {
            v.push("Warn");
        }
        if self.audit {
            v.push("Audit");
        }
        v
    }
}

/// A compiled `ValidatingAdmissionPolicyBinding`.
#[derive(Clone, Debug)]
pub struct CompiledBinding {
    /// `metadata.name`.
    pub name: String,
    /// `spec.policyName`.
    pub policy_name: String,
    /// `spec.paramRef`.
    pub param_ref: Option<ParamRef>,
    /// `spec.matchResources`.
    pub match_resources: Option<MatchResources>,
    /// `spec.validationActions`.
    pub actions: ValidationActions,
}

/// Compiles a binding.
///
/// # Errors
/// An empty `policyName` or invalid `validationActions`.
pub fn compile_binding(b: &ValidatingAdmissionPolicyBinding) -> Result<CompiledBinding, String> {
    if b.spec.policy_name.is_empty() {
        return Err(format!(
            "ValidatingAdmissionPolicyBinding {:?}: spec.policyName: Required value",
            b.metadata.name
        ));
    }
    let actions = ValidationActions::parse(&b.spec.validation_actions).map_err(|e| {
        format!(
            "ValidatingAdmissionPolicyBinding {:?}: {e}",
            b.metadata.name
        )
    })?;
    Ok(CompiledBinding {
        name: b.metadata.name.clone(),
        policy_name: b.spec.policy_name.clone(),
        param_ref: b.spec.param_ref.as_deref().cloned(),
        match_resources: b.spec.match_resources.as_deref().cloned(),
        actions,
    })
}

/// The aggregated result of dynamic admission policies / webhooks.
#[derive(Debug, Default)]
pub struct Decisions {
    /// The first rejection (if any).
    pub denial: Option<AdmissionError>,
    /// `Warning` headers.
    pub warnings: Vec<String>,
    /// Audit annotations `(key, value)`.
    pub audit_annotations: Vec<(String, String)>,
}

/// Whether a policy with optional `matchConstraints` and a binding with
/// optional `matchResources` both match.
///
/// # Errors
/// A selector / match policy error.
pub(crate) fn policy_binding_matches(
    constraints: Option<&MatchResources>,
    binding: Option<&MatchResources>,
    inp: &MatchInputs<'_>,
) -> Result<bool, String> {
    Ok(policy_binding_version(constraints, binding, inp)?.is_some())
}

/// The version a (policy, binding) pair matches at: the version the
/// policy's `matchConstraints` matched (the request version, or an
/// equivalent served one), provided the binding's `matchResources` match.
///
/// # Errors
/// A selector / match policy error.
pub(crate) fn policy_binding_version(
    constraints: Option<&MatchResources>,
    binding: Option<&MatchResources>,
    inp: &MatchInputs<'_>,
) -> Result<Option<String>, String> {
    let Some(c) = constraints else {
        return Ok(None);
    };
    let Some(v) = match_resources_version(c, inp, false)? else {
        return Ok(None);
    };
    match binding {
        Some(b) if !match_resources(b, inp, true)? => Ok(None),
        _ => Ok(Some(v)),
    }
}

/// Evaluates `matchConditions`: `Ok(false)` if any is `false`, otherwise
/// the first error, otherwise `Ok(true)`.
///
/// # Errors
/// An evaluation error when no condition is `false`.
pub(crate) fn eval_match_conditions(
    conds: &[(String, CompiledExpr)],
    ev: &mut Evaluator<'_>,
) -> Result<bool, String> {
    let mut first_err = None;
    for (name, c) in conds {
        match ev.eval_bool(c) {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!("matchConditions {name:?}: {e}"));
                }
            }
        }
    }
    first_err.map_or(Ok(true), Err)
}

/// One violated validation.
struct Violation {
    message: String,
    reason: String,
    index: usize,
}

/// The request presented at an equivalent served version: `req` at that
/// version (`requestKind` / `requestResource` keep the original), the
/// objects converted to it, and its `request` CEL variable.
#[derive(Clone, Debug)]
pub struct VersionView {
    /// The request at the version.
    pub req: RequestAttrs,
    /// The converted object.
    pub object: Option<Value>,
    /// The converted old object.
    pub old_object: Option<Value>,
    /// The `request` CEL variable at the version.
    pub request: Value,
}

/// Static inputs of a policy-set evaluation.
#[derive(Clone, Copy)]
pub struct EvalInputs<'a> {
    /// Match inputs (request, objects, namespace labels).
    pub inp: MatchInputs<'a>,
    /// The `request` CEL variable (`AdmissionRequest` JSON).
    pub request: &'a Value,
    /// The `namespaceObject` CEL variable.
    pub namespace_object: Option<&'a Value>,
    /// The request at the equivalent versions policies matched at
    /// ([`ValidatingPolicySet::matched_versions`]).
    pub views: &'a [VersionView],
    /// The `authorizer` library's authorizer (the requesting user).
    pub authorizer: Option<&'a dyn CelAuthorizer>,
}

impl core::fmt::Debug for EvalInputs<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvalInputs")
            .field("inp", &self.inp)
            .field("views", &self.views.len())
            .field("authorizer", &self.authorizer.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> EvalInputs<'a> {
    /// These inputs at `version`: themselves for the request version, else
    /// the matching [`VersionView`].
    ///
    /// # Errors
    /// No view of `version` was prepared (the conversion failed).
    fn at(&self, version: &str) -> Result<Self, String> {
        if version == self.inp.req.version {
            return Ok(*self);
        }
        let v = self
            .views
            .iter()
            .find(|v| v.req.version == version)
            .ok_or_else(|| {
                format!("the request could not be converted to the matched version {version:?}")
            })?;
        Ok(Self {
            inp: MatchInputs {
                req: &v.req,
                object: v.object.as_ref(),
                old_object: v.old_object.as_ref(),
                namespace_labels: self.inp.namespace_labels,
            },
            request: &v.request,
            namespace_object: self.namespace_object,
            views: &[],
            authorizer: self.authorizer,
        })
    }
}

fn message_of(v: &CompiledValidation, ev: &mut Evaluator<'_>) -> String {
    if let Some(me) = &v.message_expr {
        if let Ok(EvalValue::String(s)) = ev.eval(me) {
            let t = s.trim();
            if !t.is_empty() && !t.contains(['\n', '\r']) {
                return t.to_owned();
            }
        }
    }
    if v.message.is_empty() {
        format!("failed expression: {}", v.expr.source())
    } else {
        v.message.clone()
    }
}

/// One evaluation of a policy (one parameter object).
struct Evaluated {
    /// Validation failures (and validation errors under `Fail`).
    violations: Vec<Violation>,
    /// The first audit-annotation error (handled by `failurePolicy` on its
    /// own, never discarding `violations`).
    audit_error: Option<String>,
}

/// Lazily converts the shared request inputs (`object`, `oldObject`, `request`,
/// `namespaceObject`) once per matched version and reuses them via `Arc<DynDoc>`
/// across every matching `(policy, binding, param)` evaluation.
struct ActivationCache<'a> {
    entries: Vec<(&'a str, Result<Activation, String>)>,
}

impl<'a> ActivationCache<'a> {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn get_or_init(&mut self, e: &EvalInputs<'a>) -> Result<&Activation, String> {
        let version = e.inp.req.version.as_str();
        if let Some(pos) = self.entries.iter().position(|(v, _)| *v == version) {
            return match self.entries.get(pos) {
                Some((_, Ok(act))) => Ok(act),
                Some((_, Err(err))) => Err(err.clone()),
                None => Err("activation cache miss".to_owned()),
            };
        }
        let built = Activation::new(
            e.inp.object,
            e.inp.old_object,
            e.request,
            None,
            e.namespace_object,
        );
        self.entries.push((version, built));
        match self.entries.last() {
            Some((_, Ok(act))) => Ok(act),
            Some((_, Err(err))) => Err(err.clone()),
            None => Err("activation cache miss".to_owned()),
        }
    }
}

/// Evaluates a policy once (one parameter object): validations first, then
/// — independently — audit annotations. Only a `matchConditions` /
/// activation error is a whole-evaluation error.
fn eval_once(
    p: &CompiledValidatingPolicy,
    base_act: &Activation,
    authorizer: Option<&dyn CelAuthorizer>,
    param: Option<&Value>,
    annotations: &mut Vec<(String, String)>,
) -> Result<Evaluated, String> {
    let owned_act;
    let act = if param.is_some() {
        owned_act = base_act.with_params(param)?;
        &owned_act
    } else {
        base_act
    };
    let mut mc_ev = Evaluator::new(act, &[]).with_authorizer(authorizer);
    let mut out = Evaluated {
        violations: Vec::new(),
        audit_error: None,
    };
    if !eval_match_conditions(&p.match_conditions, &mut mc_ev)? {
        return Ok(out);
    }
    let mut ev = Evaluator::new(act, &p.variables)
        .with_cost_used(mc_ev.cost_used())
        .with_authorizer(authorizer);
    for (index, v) in p.validations.iter().enumerate() {
        let message = match ev.eval_bool(&v.expr) {
            Ok(false) => message_of(v, &mut ev),
            Err(err) if p.failure_policy == FailurePolicy::Fail => {
                format!("expression '{}' resulted in error: {err}", v.expr.source())
            }
            Ok(true) | Err(_) => continue,
        };
        out.violations.push(Violation {
            message,
            reason: v.reason.clone(),
            index,
        });
    }
    for (key, a) in &p.audit_annotations {
        let a = match a {
            Ok(a) => a,
            Err(err) => {
                if out.audit_error.is_none() {
                    out.audit_error = Some(format!("failed to compile audit annotation: {err}"));
                }
                continue;
            }
        };
        let err = match ev.eval(a) {
            Ok(EvalValue::String(s)) => {
                annotations.push((format!("{}/{key}", p.name), s));
                continue;
            }
            Ok(EvalValue::Null) => continue,
            Ok(_) => format!(
                "valueExpression of audit annotation {key:?} must evaluate to a string or null"
            ),
            Err(err) => format!("audit annotation {key:?}: {err}"),
        };
        if out.audit_error.is_none() {
            out.audit_error = Some(err);
        }
    }
    Ok(out)
}

/// The compiled policies and bindings of a cluster.
#[derive(Clone, Debug, Default)]
pub struct ValidatingPolicySet {
    policies: Vec<Arc<CompiledValidatingPolicy>>,
    bindings: Vec<CompiledBinding>,
}

impl ValidatingPolicySet {
    /// A set over compiled `policies` and `bindings` (bindings evaluate in
    /// name order).
    #[must_use]
    pub fn new(
        policies: Vec<Arc<CompiledValidatingPolicy>>,
        mut bindings: Vec<CompiledBinding>,
    ) -> Self {
        bindings.sort_by(|a, b| a.name.cmp(&b.name));
        Self { policies, bindings }
    }

    /// `true` without bindings (nothing can ever be evaluated).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    fn pairs(&self) -> impl Iterator<Item = (&CompiledValidatingPolicy, &CompiledBinding)> {
        self.bindings.iter().filter_map(|b| {
            self.policies
                .iter()
                .find(|p| p.name == b.policy_name)
                .map(|p| (&**p, b))
        })
    }

    /// The equivalent served versions (other than the request's) that
    /// matching policies matched at: the request must be converted to each
    /// ([`VersionView`]) before [`Self::evaluate`].
    #[must_use]
    pub fn matched_versions(&self, inp: &MatchInputs<'_>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (p, b) in self.pairs() {
            if let Ok(Some(v)) = policy_binding_version(
                p.match_constraints.as_ref(),
                b.match_resources.as_ref(),
                inp,
            ) {
                if v != inp.req.version && !out.contains(&v) {
                    out.push(v);
                }
            }
        }
        out
    }

    /// Parameter lookups needed by the bindings matching `inp`.
    #[must_use]
    pub fn param_queries(&self, inp: &MatchInputs<'_>) -> Vec<ParamQuery> {
        let mut out: Vec<ParamQuery> = Vec::new();
        for (p, b) in self.pairs() {
            let matched = policy_binding_matches(
                p.match_constraints.as_ref(),
                b.match_resources.as_ref(),
                inp,
            )
            .unwrap_or(false);
            if !matched || p.error.is_some() {
                continue;
            }
            if let Some(q) = params::query_of(p.param_kind.as_ref(), b.param_ref.as_ref(), inp.req)
            {
                if !out.contains(&q) {
                    out.push(q);
                }
            }
        }
        out
    }

    /// Evaluates every matching binding.
    #[must_use]
    pub fn evaluate(&self, e: &EvalInputs<'_>, src: &dyn ParamSource) -> Decisions {
        let mut d = Decisions::default();
        let mut audit_failures: Vec<Value> = Vec::new();
        let mut acts = ActivationCache::new();
        for (p, b) in self.pairs() {
            let violations = match evaluate_pair(p, b, e, src, &mut acts, &mut d.audit_annotations)
            {
                Ok(v) => v,
                Err(err) if p.failure_policy == FailurePolicy::Fail => vec![Violation {
                    message: err,
                    reason: String::new(),
                    index: 0,
                }],
                Err(_) => Vec::new(),
            };
            // Validation failures are reported first: an audit-annotation
            // error added under `Fail` never hides a validation denial.
            for v in violations {
                report(p, b, &v, &mut d, &mut audit_failures);
            }
        }
        if !audit_failures.is_empty() {
            d.audit_annotations.push((
                VALIDATION_FAILURE_ANNOTATION.to_owned(),
                Value::Array(audit_failures).to_string(),
            ));
        }
        d
    }
}

fn evaluate_pair<'a>(
    p: &CompiledValidatingPolicy,
    b: &CompiledBinding,
    e: &EvalInputs<'a>,
    src: &dyn ParamSource,
    acts: &mut ActivationCache<'a>,
    annotations: &mut Vec<(String, String)>,
) -> Result<Vec<Violation>, String> {
    let Some(version) = policy_binding_version(
        p.match_constraints.as_ref(),
        b.match_resources.as_ref(),
        &e.inp,
    )?
    else {
        return Ok(Vec::new());
    };
    if let Some(err) = &p.error {
        return Err(format!("failed to compile policy: {err}"));
    }
    let e = e.at(&version)?;
    let sets = match params::resolve(p.param_kind.as_ref(), b.param_ref.as_ref(), e.inp.req, src)? {
        Params::Skip => return Ok(Vec::new()),
        Params::Each(sets) => sets,
    };
    let base_act = acts.get_or_init(&e)?.clone();
    let mut out = Vec::new();
    let mut audit_errors = Vec::new();
    // Every parameter evaluates on its own: a failing parameter (its
    // `matchConditions` / activation errors) is handled by `failurePolicy`
    // for that parameter alone and never discards the violations already
    // collected from the others.
    for param in &sets {
        match eval_once(p, &base_act, e.authorizer, param.as_ref(), annotations) {
            Ok(ev) => {
                out.extend(ev.violations);
                audit_errors.extend(ev.audit_error);
            }
            Err(err) if p.failure_policy == FailurePolicy::Fail => out.push(Violation {
                message: err,
                reason: String::new(),
                index: 0,
            }),
            Err(_) => {}
        }
    }
    if p.failure_policy == FailurePolicy::Fail {
        if let Some(err) = audit_errors.into_iter().next() {
            out.push(Violation {
                message: err,
                reason: String::new(),
                index: 0,
            });
        }
    }
    Ok(out)
}

fn report(
    p: &CompiledValidatingPolicy,
    b: &CompiledBinding,
    v: &Violation,
    d: &mut Decisions,
    audit_failures: &mut Vec<Value>,
) {
    if b.actions.deny && d.denial.is_none() {
        let code = reason_code(&v.reason).unwrap_or(422);
        let reason = if v.reason.is_empty() {
            "Invalid"
        } else {
            &v.reason
        };
        let msg = format!(
            "ValidatingAdmissionPolicy '{}' with binding '{}' denied request: {}",
            p.name, b.name, v.message
        );
        d.denial = Some(AdmissionError::from_status(
            PLUGIN_NAME,
            Status::failure(code, reason, msg),
        ));
    }
    if b.actions.warn {
        d.warnings.push(format!(
            "Validation failed for ValidatingAdmissionPolicy '{}' with binding '{}': {}",
            p.name, b.name, v.message
        ));
    }
    if b.actions.audit {
        audit_failures.push(json!({
            "message": v.message,
            "policy": p.name,
            "binding": b.name,
            "expressionIndex": v.index,
            "validationActions": b.actions.names(),
        }));
    }
}
