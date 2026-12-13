//! `MutatingAdmissionPolicy` + `MutatingAdmissionPolicyBinding`.
//!
//! A matching (policy, binding) pair evaluates its `mutations` in order
//! against the current object (each mutation sees the result of the
//! previous one):
//!
//! * `ApplyConfiguration` — the expression yields an `Object{…}` apply
//!   configuration merged into the object with schema-directed
//!   structured-merge semantics ([`super::jsonpatch::MergeSchema`]: maps
//!   merge, associative lists merge by key, sets union, atomic values are
//!   replaced),
//! * `JSONPatch` — the expression yields a list of `JSONPatch{op, path,
//!   value, from}` operations applied as RFC 6902.
//!
//! All mutations of one evaluation share a single runtime cost budget.
//! Errors follow `failurePolicy`. Reinvocation is driven by the
//! [`ReinvocationTracker`] shared with mutating webhooks: an `IfNeeded`
//! hook is re-run at most once, and only when a later hook changed the
//! object after it ran.

use std::sync::Arc;

use rk_api_admissionregistration::{
    MatchResources, MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, ParamKind, ParamRef,
};
use rk_cel::CelAuthorizer;
use serde_json::Value;

use super::cel::{self, Activation, CompiledExpr, CompiledVariable, Evaluator, eval_to_json};
use super::jsonpatch::{MergeSchema, merge_apply_with, patched};
use super::matching::{MatchInputs, RequestAttrs};
use super::params::{self, ParamQuery, ParamSource, Params};
use super::validating::{
    compile_match_conditions, eval_match_conditions, policy_binding_matches, policy_binding_version,
};
use super::{FailurePolicy, MAX_MUTATING_PASSES, ReinvocationPolicy};
use crate::error::AdmissionError;

/// Plugin name reported on rejections.
pub const PLUGIN_NAME: &str = "MutatingAdmissionPolicy";

/// `mutations[i].patchType`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PatchType {
    /// `ApplyConfiguration`.
    ApplyConfiguration,
    /// `JSONPatch`.
    JsonPatch,
}

/// A compiled `MutatingAdmissionPolicy` (or its compile error).
#[derive(Clone, Debug)]
pub struct CompiledMutatingPolicy {
    /// `metadata.name`.
    pub name: String,
    /// `spec.failurePolicy`.
    pub failure_policy: FailurePolicy,
    /// `spec.reinvocationPolicy`.
    pub reinvocation: ReinvocationPolicy,
    /// `spec.paramKind`.
    pub param_kind: Option<ParamKind>,
    /// `spec.matchConstraints`.
    pub match_constraints: Option<MatchResources>,
    match_conditions: Vec<(String, CompiledExpr)>,
    variables: Vec<CompiledVariable>,
    mutations: Vec<(PatchType, CompiledExpr)>,
    /// The compile error, if any.
    pub error: Option<String>,
}

fn compile_spec(
    p: &MutatingAdmissionPolicy,
    out: &mut CompiledMutatingPolicy,
) -> Result<(), String> {
    let s = &p.spec;
    out.reinvocation = ReinvocationPolicy::parse(Some(s.reinvocation_policy.as_str()))
        .map_err(|e| format!("spec.{e}"))?;
    out.variables = cel::compile_variables(&s.variables)?;
    let names: Vec<String> = out.variables.iter().map(|v| v.name.clone()).collect();
    out.match_conditions =
        compile_match_conditions(&s.match_conditions, &names).map_err(|e| format!("spec.{e}"))?;
    if s.mutations.is_empty() {
        return Err(
            "spec.mutations: Required value: mutations must contain at least one item".to_owned(),
        );
    }
    for (i, m) in s.mutations.iter().enumerate() {
        let (ty, src) = match (m.patch_type.as_str(), &m.apply_configuration, &m.json_patch) {
            ("ApplyConfiguration", Some(ac), None) => {
                (PatchType::ApplyConfiguration, &ac.expression)
            }
            ("JSONPatch", None, Some(jp)) => (PatchType::JsonPatch, &jp.expression),
            (t, _, _) => {
                return Err(format!(
                    "spec.mutations[{i}]: Invalid value: {t:?}: patchType must be ApplyConfiguration or JSONPatch with exactly the matching field set"
                ));
            }
        };
        let e = match ty {
            PatchType::ApplyConfiguration => cel::compile_apply_configuration(src, &names)
                .map_err(|e| format!("spec.mutations[{i}].applyConfiguration.expression: {e}"))?,
            PatchType::JsonPatch => cel::compile_json_patch(src, &names)
                .map_err(|e| format!("spec.mutations[{i}].jsonPatch.expression: {e}"))?,
        };
        out.mutations.push((ty, e));
    }
    Ok(())
}

/// Compiles a `MutatingAdmissionPolicy` (compile errors are recorded).
#[must_use]
pub fn compile_policy(p: &MutatingAdmissionPolicy) -> CompiledMutatingPolicy {
    let fp = FailurePolicy::parse(p.spec.failure_policy.as_deref());
    let mut out = CompiledMutatingPolicy {
        name: p.metadata.name.clone(),
        failure_policy: fp.clone().unwrap_or_default(),
        reinvocation: ReinvocationPolicy::Never,
        param_kind: p.spec.param_kind.as_deref().cloned(),
        match_constraints: p.spec.match_constraints.as_deref().cloned(),
        match_conditions: Vec::new(),
        variables: Vec::new(),
        mutations: Vec::new(),
        error: None,
    };
    if let Err(e) = fp.and_then(|_| compile_spec(p, &mut out)) {
        out.error = Some(e);
    }
    out
}

/// A compiled `MutatingAdmissionPolicyBinding`.
#[derive(Clone, Debug)]
pub struct CompiledMutatingBinding {
    /// `metadata.name`.
    pub name: String,
    /// `spec.policyName`.
    pub policy_name: String,
    /// `spec.paramRef`.
    pub param_ref: Option<ParamRef>,
    /// `spec.matchResources`.
    pub match_resources: Option<MatchResources>,
}

/// Compiles a binding.
///
/// # Errors
/// An empty `policyName`.
pub fn compile_binding(
    b: &MutatingAdmissionPolicyBinding,
) -> Result<CompiledMutatingBinding, String> {
    if b.spec.policy_name.is_empty() {
        return Err(format!(
            "MutatingAdmissionPolicyBinding {:?}: spec.policyName: Required value",
            b.metadata.name
        ));
    }
    Ok(CompiledMutatingBinding {
        name: b.metadata.name.clone(),
        policy_name: b.spec.policy_name.clone(),
        param_ref: b.spec.param_ref.as_deref().cloned(),
        match_resources: b.spec.match_resources.as_deref().cloned(),
    })
}

/// One (policy, binding) mutation hook.
#[derive(Clone, Debug)]
pub struct MutatingPolicyHook {
    /// The policy.
    pub policy: Arc<CompiledMutatingPolicy>,
    /// The binding.
    pub binding: CompiledMutatingBinding,
}

/// Static inputs of one hook invocation (the object comes from the
/// caller's current state).
#[derive(Clone, Copy)]
pub struct MutateInputs<'a> {
    /// Match inputs (request, current object, old object, namespace
    /// labels).
    pub inp: MatchInputs<'a>,
    /// The `request` CEL variable.
    pub request: &'a Value,
    /// The `namespaceObject` CEL variable.
    pub namespace_object: Option<&'a Value>,
    /// The list / map semantics `ApplyConfiguration` merges follow.
    pub merge_schema: &'a dyn MergeSchema,
    /// The `authorizer` library's authorizer (the requesting user).
    pub authorizer: Option<&'a dyn CelAuthorizer>,
    /// Scheme / CRD re-typing applied to the object after EVERY single
    /// mutation (upstream `policy/mutating/dispatcher.go` `dispatchOne`:
    /// decode + `Default` per mutation), so the next mutation of the same
    /// policy sees defaulted fields. An error (the mutated object no longer
    /// decodes) is a policy failure under its `failurePolicy`. `None`:
    /// no defaulting, a mutation changed the object iff its bytes differ.
    pub defaulter: Option<&'a MutationDefaulter<'a>>,
}

/// Re-types the object after one mutation ([`MutateInputs::defaulter`]):
/// `(before, after)` — `after` is decoded, defaulted and re-encoded in
/// place; returns whether its decoded, NOT-yet-defaulted form differs from
/// `before` (that mutation changed the object). `Err` when `after` no
/// longer decodes. Request-scoped (`'a`): it may borrow the request's
/// schema / codec.
pub type MutationDefaulter<'a> = dyn Fn(&Value, &mut Value) -> Result<bool, String> + Sync + 'a;

/// What one `MutatingAdmissionPolicy` invocation produced
/// ([`MutatingPolicyHook::invoke_matched_tracked`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Mutated {
    /// The mutated (and, with a [`MutateInputs::defaulter`], re-defaulted)
    /// object.
    pub object: Value,
    /// Whether ANY single mutation changed the object — compared decoded
    /// and BEFORE defaulting when a defaulter is set. The `IfNeeded`
    /// reinvocation signal: a mutation removing a defaulted field counts
    /// even though defaulting restores it.
    pub changed: bool,
}

impl core::fmt::Debug for MutateInputs<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MutateInputs")
            .field("inp", &self.inp)
            .field("authorizer", &self.authorizer.is_some())
            .field("defaulter", &self.defaulter.is_some())
            .finish_non_exhaustive()
    }
}

impl MutatingPolicyHook {
    /// The hook's reinvocation policy.
    #[must_use]
    pub fn reinvocation(&self) -> ReinvocationPolicy {
        self.policy.reinvocation
    }

    /// The version this hook matches the request at (the request version,
    /// or an equivalent served version its `matchConstraints` name, to
    /// which the caller converts the objects before [`Self::invoke`]).
    #[must_use]
    pub fn match_version(&self, inp: &MatchInputs<'_>) -> Option<String> {
        policy_binding_version(
            self.policy.match_constraints.as_ref(),
            self.binding.match_resources.as_ref(),
            inp,
        )
        .ok()
        .flatten()
    }

    /// The version this hook matches `inp` — the **original incoming
    /// request** — at (the request version, or an equivalent served version
    /// its `matchConstraints` name), before any conversion: `Ok(None)` for
    /// no match (or a match error ignored under `failurePolicy: Ignore`).
    /// The binding's `matchResources` are evaluated here, against the
    /// incoming request, and never again against a converted view
    /// ([`Self::invoke_matched`]).
    ///
    /// # Errors
    /// A match error under `failurePolicy: Fail`.
    pub fn matched_version(&self, inp: &MatchInputs<'_>) -> Result<Option<String>, AdmissionError> {
        match policy_binding_version(
            self.policy.match_constraints.as_ref(),
            self.binding.match_resources.as_ref(),
            inp,
        ) {
            Ok(v) => Ok(v),
            Err(_) if self.policy.failure_policy == FailurePolicy::Ignore => Ok(None),
            Err(e) => Err(self.reject(&e)),
        }
    }

    /// Parameter lookup of a hook already matched by
    /// [`Self::matched_version`] (`req` at the matched version), if it has
    /// parameters.
    #[must_use]
    pub fn matched_param_query(&self, req: &RequestAttrs) -> Option<ParamQuery> {
        if self.policy.error.is_some() {
            return None;
        }
        params::query_of(
            self.policy.param_kind.as_ref(),
            self.binding.param_ref.as_ref(),
            req,
        )
    }

    /// Parameter lookup of this hook, if it matches and has parameters.
    #[must_use]
    pub fn param_query(&self, inp: &MatchInputs<'_>) -> Option<ParamQuery> {
        let p = &self.policy;
        let matched = policy_binding_matches(
            p.match_constraints.as_ref(),
            self.binding.match_resources.as_ref(),
            inp,
        )
        .unwrap_or(false);
        if !matched || p.error.is_some() {
            return None;
        }
        params::query_of(
            p.param_kind.as_ref(),
            self.binding.param_ref.as_ref(),
            inp.req,
        )
    }

    fn reject(&self, err: &str) -> AdmissionError {
        AdmissionError::internal(
            PLUGIN_NAME,
            &format!(
                "MutatingAdmissionPolicy '{}' with binding '{}' failed: {err}",
                self.policy.name, self.binding.name
            ),
        )
    }

    /// Runs the hook on `object`: `Ok(None)` when it does not apply (no
    /// match, a `false` match condition, `Allow`-skipped parameters or an
    /// ignored error), else the mutated object.
    ///
    /// # Errors
    /// A failure under `failurePolicy: Fail`.
    pub fn invoke(
        &self,
        object: &Value,
        m: &MutateInputs<'_>,
        src: &dyn ParamSource,
    ) -> Result<Option<Value>, AdmissionError> {
        Ok(self
            .finish(self.try_invoke(object, m, src, true))?
            .map(|r| r.object))
    }

    /// [`Self::invoke`] for a hook already matched against the original
    /// request by [`Self::matched_version`], with `object` / `m` at the
    /// matched version: the (policy, binding) match is **not** re-checked
    /// (an `Exact` binding on the incoming version never silently skips a
    /// mutation converted to an `Equivalent` policy version).
    ///
    /// # Errors
    /// A failure under `failurePolicy: Fail`.
    pub fn invoke_matched(
        &self,
        object: &Value,
        m: &MutateInputs<'_>,
        src: &dyn ParamSource,
    ) -> Result<Option<Value>, AdmissionError> {
        Ok(self
            .invoke_matched_tracked(object, m, src)?
            .map(|r| r.object))
    }

    /// [`Self::invoke_matched`], also reporting whether any single mutation
    /// changed the object ([`Mutated::changed`]).
    ///
    /// # Errors
    /// A failure under `failurePolicy: Fail`.
    pub fn invoke_matched_tracked(
        &self,
        object: &Value,
        m: &MutateInputs<'_>,
        src: &dyn ParamSource,
    ) -> Result<Option<Mutated>, AdmissionError> {
        self.finish(self.try_invoke(object, m, src, false))
    }

    fn finish<T>(&self, r: Result<Option<T>, String>) -> Result<Option<T>, AdmissionError> {
        match r {
            Ok(v) => Ok(v),
            Err(_) if self.policy.failure_policy == FailurePolicy::Ignore => Ok(None),
            Err(e) => Err(self.reject(&e)),
        }
    }

    fn try_invoke(
        &self,
        object: &Value,
        m: &MutateInputs<'_>,
        src: &dyn ParamSource,
        check_match: bool,
    ) -> Result<Option<Mutated>, String> {
        let p = &self.policy;
        let inp = MatchInputs {
            object: Some(object),
            ..m.inp
        };
        if check_match
            && !policy_binding_matches(
                p.match_constraints.as_ref(),
                self.binding.match_resources.as_ref(),
                &inp,
            )?
        {
            return Ok(None);
        }
        if let Some(err) = &p.error {
            return Err(format!("failed to compile policy: {err}"));
        }
        let sets = match params::resolve(
            p.param_kind.as_ref(),
            self.binding.param_ref.as_ref(),
            inp.req,
            src,
        )? {
            Params::Skip => return Ok(None),
            Params::Each(sets) => sets,
        };
        let mut cur = object.clone();
        let mut applied = false;
        let mut changed = false;
        // One runtime cost budget for the whole evaluation: every match
        // condition and every mutation of every parameter set.
        let mut cost = 0;
        let mut base_act: Option<Activation> = None;
        let mut base_act_dirty = false;
        for param in &sets {
            let act = match (&base_act, base_act_dirty) {
                (None, _) => {
                    let built = Activation::new(
                        Some(&cur),
                        inp.old_object,
                        m.request,
                        None,
                        m.namespace_object,
                    )?;
                    let with_p = if param.is_some() {
                        built.with_params(param.as_ref())?
                    } else {
                        built.clone()
                    };
                    base_act = Some(built);
                    with_p
                }
                (Some(base), true) => {
                    let updated = base.with_object(&cur)?;
                    let with_p = if param.is_some() {
                        updated.with_params(param.as_ref())?
                    } else {
                        updated.clone()
                    };
                    base_act = Some(updated);
                    base_act_dirty = false;
                    with_p
                }
                (Some(base), false) => {
                    if param.is_some() {
                        base.with_params(param.as_ref())?
                    } else {
                        base.clone()
                    }
                }
            };
            let mut ev = Evaluator::new(&act, &p.variables)
                .with_cost_used(cost)
                .with_authorizer(m.authorizer);
            let holds = eval_match_conditions(&p.match_conditions, &mut ev);
            cost = ev.cost_used();
            if !holds? {
                continue;
            }
            applied = true;
            let mut step_act = act;
            let mut step_dirty = false;
            for (ty, e) in &p.mutations {
                if step_dirty {
                    step_act = step_act.with_object(&cur)?;
                    step_dirty = false;
                }
                let mut ev = Evaluator::new(&step_act, &p.variables)
                    .with_cost_used(cost)
                    .with_authorizer(m.authorizer);
                let out = ev.eval(e);
                cost = ev.cost_used();
                let out = eval_to_json(out?)?;
                let step_changed =
                    if m.defaulter.is_none() && changed && *ty == PatchType::ApplyConfiguration {
                        apply_configuration_in_place(&mut cur, &out, m.merge_schema)?;
                        true
                    } else {
                        let mut next = apply_mutation_cloned(&cur, *ty, &out, m.merge_schema)?;
                        let did_change = match m.defaulter {
                            Some(retype) => retype(&cur, &mut next)?,
                            None => next != cur,
                        };
                        cur = next;
                        did_change
                    };
                if step_changed {
                    changed = true;
                    step_dirty = true;
                    base_act_dirty = true;
                } else if m.defaulter.is_some() {
                    // Defaulter may have materialized default fields even when
                    // the pre-default decoded form equaled `before`.
                    step_dirty = true;
                    base_act_dirty = true;
                }
            }
        }
        Ok(applied.then_some(Mutated {
            object: cur,
            changed,
        }))
    }
}

fn apply_configuration_in_place(
    cur: &mut Value,
    out: &Value,
    schema: &dyn MergeSchema,
) -> Result<(), String> {
    if !out.is_object() {
        return Err("ApplyConfiguration expression must evaluate to an Object{…}".to_owned());
    }
    merge_apply_with(cur, out, schema)
}

fn apply_mutation_cloned(
    cur: &Value,
    ty: PatchType,
    out: &Value,
    schema: &dyn MergeSchema,
) -> Result<Value, String> {
    match ty {
        PatchType::ApplyConfiguration => {
            if !out.is_object() {
                return Err(
                    "ApplyConfiguration expression must evaluate to an Object{…}".to_owned(),
                );
            }
            let mut next = cur.clone();
            merge_apply_with(&mut next, out, schema)?;
            Ok(next)
        }
        PatchType::JsonPatch => patched(cur, out),
    }
}

/// The compiled mutating policies and bindings of a cluster.
#[derive(Clone, Debug, Default)]
pub struct MutatingPolicySet {
    hooks: Vec<MutatingPolicyHook>,
}

impl MutatingPolicySet {
    /// A set over compiled `policies` and `bindings` (hooks run in binding
    /// name order; bindings of unknown policies are inert).
    #[must_use]
    pub fn new(
        policies: &[Arc<CompiledMutatingPolicy>],
        mut bindings: Vec<CompiledMutatingBinding>,
    ) -> Self {
        bindings.sort_by(|a, b| a.name.cmp(&b.name));
        let hooks = bindings
            .into_iter()
            .filter_map(|b| {
                policies
                    .iter()
                    .find(|p| p.name == b.policy_name)
                    .map(|p| MutatingPolicyHook {
                        policy: Arc::clone(p),
                        binding: b,
                    })
            })
            .collect();
        Self { hooks }
    }

    /// The hooks in invocation order.
    #[must_use]
    pub fn hooks(&self) -> &[MutatingPolicyHook] {
        &self.hooks
    }

    /// `true` without hooks.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }
}

/// Bounded reinvocation bookkeeping shared by `MutatingAdmissionPolicy`
/// hooks and mutating webhooks (upstream `webhookReinvokeContext`).
///
/// Every successful object change bumps a generation. A hook is re-invoked
/// in the (single) second pass only when its policy is `IfNeeded`, it was
/// invoked in the first pass, and a **later** hook changed the object after
/// it ran (its own change never re-triggers it).
#[derive(Debug)]
pub struct ReinvocationTracker {
    policies: Vec<ReinvocationPolicy>,
    invoked_at: Vec<Option<u64>>,
    generation: u64,
}

impl ReinvocationTracker {
    /// A tracker for hooks with `policies` (in invocation order).
    #[must_use]
    pub fn new(policies: Vec<ReinvocationPolicy>) -> Self {
        let n = policies.len();
        Self {
            policies,
            invoked_at: vec![None; n],
            generation: 0,
        }
    }

    /// Whether hook `i` runs in `pass` (`0` = first pass; passes beyond
    /// [`MAX_MUTATING_PASSES`] never run anything).
    #[must_use]
    pub fn should_invoke(&self, pass: usize, i: usize) -> bool {
        match pass {
            0 => true,
            p if p < MAX_MUTATING_PASSES => {
                self.policies.get(i) == Some(&ReinvocationPolicy::IfNeeded)
                    && self
                        .invoked_at
                        .get(i)
                        .copied()
                        .flatten()
                        .is_some_and(|g| g < self.generation)
            }
            _ => false,
        }
    }

    /// Records that hook `i` ran and whether it changed the object.
    pub fn record(&mut self, i: usize, changed: bool) {
        if changed {
            self.generation += 1;
        }
        if let Some(slot) = self.invoked_at.get_mut(i) {
            *slot = Some(self.generation);
        }
    }

    /// Whether any hook needs the second pass.
    #[must_use]
    pub fn needs_reinvocation(&self) -> bool {
        (0..self.policies.len()).any(|i| self.should_invoke(1, i))
    }
}
