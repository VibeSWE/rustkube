//! ValidatingAdmissionPolicy status controller (upstream
//! `pkg/controller/validatingadmissionpolicystatus/controller.go`, v1.37.3;
//! registered as `validatingadmissionpolicy-status`).
//!
//! For every `admissionregistration.k8s.io/v1` `ValidatingAdmissionPolicy`
//! whose `metadata.generation` is ahead of `status.observedGeneration`, it
//! writes `status.observedGeneration = metadata.generation`
//! ([`status_to_write`]), so a rollout that waits for the policy's status to
//! catch up with an edit completes. Policies already observed are left
//! alone; deleted ones are ignored. `status.conditions` is never touched.
//!
//! # Type checking
//!
//! With a [`PolicySchemaSource`] (the served API catalog, injected by the
//! server), every generation advance also publishes upstream's
//! `status.typeChecking`: [`crate::vaptypecheck::check_policy`] type checks
//! each `spec.validations[i].expression` / `messageExpression` against the
//! served schema of every kind the policy matches, and the warnings (none =
//! `typeChecking: {}`, "completed, no warnings") are written with the new
//! `observedGeneration`. A policy whose generation is already observed but
//! whose result is missing (written by a build without type checking) is
//! checked and published too. Any stored result, `{}` included, is complete
//! and kept until the next generation, as upstream does
//! (`controller.go:147-154`): a kind whose schema becomes served later is
//! not re-checked at the same generation.
//!
//! Without a source the controller cannot type check, so it never claims it
//! completed: `typeChecking` stays absent on every write and a stored empty
//! one is cleared.
//!
//! # Differences from upstream
//!
//! * Upstream checks only at a generation advance; the equal-generation
//!   revisit above repairs only results an earlier RustKube build left
//!   missing.
//! * **Write**: upstream server-side applies the two fields (field manager
//!   [`FIELD_MANAGER`], forced). This port `PUT`s `/status` from the cached
//!   object with its `resourceVersion` and the same field manager; a
//!   conflict retries from the refreshed cache. The stored status is the
//!   same.

use rk_api_admissionregistration::{
    TypeChecking, ValidatingAdmissionPolicy, ValidatingAdmissionPolicyStatus,
};
use rk_client_api::{RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::ControllerContext;
use crate::vaptypecheck::{PolicySchemaResolver, PolicySchemaSource, check_policy};

type PolicyObj = Kube<ValidatingAdmissionPolicy>;

/// Upstream controller name (`--controllers` and RBAC role suffix).
pub const CONTROLLER_NAME: &str = "validatingadmissionpolicy-status-controller";

/// Upstream field manager of the status write.
pub const FIELD_MANAGER: &str = "validatingadmissionpolicy-status";

/// The status to write for `policy` (upstream `reconcile`), `conditions`
/// always kept. With a `resolver`:
///
/// * a generation ahead of `status.observedGeneration`: `observedGeneration`
///   advanced to it and `typeChecking` set to the check result;
/// * an observed generation without `typeChecking`: the check result;
/// * otherwise `None` (nothing to write): an observed generation with any
///   `typeChecking` result, `{}` included, is complete (upstream
///   `controller.go:147-154`).
///
/// Without one, a new generation is written with `typeChecking` removed (a
/// result of an earlier generation does not describe this one) and a stored
/// `typeChecking: {}` (a completion claim nothing here verified) is cleared.
#[must_use]
pub fn status_to_write(
    policy: &ValidatingAdmissionPolicy,
    resolver: Option<&dyn PolicySchemaResolver>,
) -> Option<ValidatingAdmissionPolicyStatus> {
    let new_generation = policy.metadata.generation > policy.status.observed_generation;
    let stored = policy.status.type_checking.as_deref();
    let stored_empty = stored.is_some_and(|t| *t == TypeChecking::default());
    let type_checking = match resolver {
        None if new_generation || stored_empty => None,
        // Upstream controller.go:147-154: an observed generation with a
        // result present (`{}` included) is complete; only a missing one
        // is repaired.
        Some(r) if new_generation || stored.is_none() => Some(Box::new(TypeChecking {
            expression_warnings: check_policy(r, policy),
        })),
        Some(r) if stored_empty => {
            let expression_warnings = check_policy(r, policy);
            if expression_warnings.is_empty() {
                return None;
            }
            Some(Box::new(TypeChecking {
                expression_warnings,
            }))
        }
        _ => return None,
    };
    let mut status = policy.status.clone();
    status.observed_generation = status.observed_generation.max(policy.metadata.generation);
    status.type_checking = type_checking;
    Some(status)
}

/// Keeps every policy's `status.observedGeneration` (and, with a schema
/// source, `status.typeChecking`) current.
pub struct ValidatingAdmissionPolicyStatusController<C, S> {
    ctx: ControllerContext<C, S>,
    policies: Lister<PolicyObj>,
    schema: Option<PolicySchemaSource>,
}
impl<C, S> core::fmt::Debug for ValidatingAdmissionPolicyStatusController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ValidatingAdmissionPolicyStatusController")
            .finish_non_exhaustive()
    }
}

impl<C, S> ValidatingAdmissionPolicyStatusController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over a `ValidatingAdmissionPolicy` informer;
    /// `schema` enables type checking (module docs).
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        policies: &SharedIndexInformer<PolicyObj>,
        schema: Option<PolicySchemaSource>,
    ) -> Self {
        Self {
            ctx,
            policies: policies.lister(),
            schema,
        }
    }

    /// Wires the informer: every add or update enqueues the policy
    /// (upstream `enqueuePolicy`); deletes enqueue nothing.
    ///
    /// # Errors
    /// Propagates [`Controller::new`] errors.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        policies: &SharedIndexInformer<PolicyObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(policies, |ev: &InformerEvent<PolicyObj>| match ev {
            InformerEvent::Deleted(_) => None,
            ev => Some(ObjectKey::cluster(&ev.object().metadata.name)),
        });
        Ok(ctrl)
    }

    async fn sync(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(cached) = self.policies.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        let resolver = self.schema.as_ref().map(|s| &*s.0);
        let Some(status) = status_to_write(&cached.0, resolver) else {
            return Ok(ReconcileAction::Done);
        };
        let mut policy = cached.0.clone();
        policy.status = status;
        let opts = UpdateOptions {
            field_manager: FIELD_MANAGER.to_owned(),
            ..UpdateOptions::default()
        };
        self.ctx
            .sink
            .update_status(&self.ctx.request, &Kube::new(policy), &opts)
            .await
            .map_err(|e| {
                ControllerError::reconcile(format!(
                    "update validatingadmissionpolicy {name} status: {e}"
                ))
            })?;
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<ObjectKey> for ValidatingAdmissionPolicyStatusController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(key.name()).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rk_api_admissionregistration::{
        ExpressionWarning, MatchResources, NamedRuleWithOperations, Rule, RuleWithOperations,
        Validation,
    };
    use rk_api_meta::Condition;
    use rk_cel::{CelType, ObjectSchema};

    use super::*;
    use crate::vaptypecheck::{BudgetExceeded, Gvk};

    /// `apps/v1` `deployments` with an integer `spec.replicas`.
    struct Deployments;

    impl PolicySchemaResolver for Deployments {
        fn kinds_for(&self, group: &str, version: &str, resource: &str) -> Vec<Gvk> {
            match (group, version, resource) {
                ("apps", "v1", "deployments") => vec![Gvk::new("apps", "v1", "Deployment")],
                _ => Vec::new(),
            }
        }

        fn decl_type(
            &self,
            gvk: &Gvk,
            _budget: &mut u64,
        ) -> Result<Option<CelType>, BudgetExceeded> {
            let spec = ObjectSchema::new().with_field("replicas", CelType::Int);
            Ok((gvk.kind == "Deployment").then(|| {
                CelType::object(ObjectSchema::new().with_field("spec", CelType::object(spec)))
            }))
        }
    }

    /// A policy on `apps/v1` `deployments` validating `expr`.
    fn checked(generation: i64, observed: i64, expr: &str) -> ValidatingAdmissionPolicy {
        let mut p = policy(generation, observed);
        p.spec.match_constraints = Some(Box::new(MatchResources {
            resource_rules: vec![NamedRuleWithOperations {
                rule_with_operations: RuleWithOperations {
                    operations: vec!["CREATE".to_owned()],
                    rule: Rule {
                        api_groups: vec!["apps".to_owned()],
                        api_versions: vec!["v1".to_owned()],
                        resources: vec!["deployments".to_owned()],
                        ..Rule::default()
                    },
                },
                ..NamedRuleWithOperations::default()
            }],
            ..MatchResources::default()
        }));
        p.spec.validations = vec![Validation {
            expression: expr.to_owned(),
            ..Validation::default()
        }];
        p
    }

    const CONFUSED: &str = "object.spec.replicas > '1'";
    const CONFUSED_WARNING: &str = "apps/v1, Kind=Deployment: ERROR: <input>:1:22: found no matching overload for '_>_' applied to '(int, string)'\n | object.spec.replicas > '1'\n | .....................^\n";

    fn result(s: &ValidatingAdmissionPolicyStatus) -> Option<Vec<(String, String)>> {
        s.type_checking.as_deref().map(|t| {
            t.expression_warnings
                .iter()
                .map(|w| (w.field_ref.clone(), w.warning.clone()))
                .collect()
        })
    }

    /// RC16FB-03-A, upstream `reconcile` with a schema source: a generation
    /// advance publishes the check result with the new `observedGeneration`
    /// (`{}` for a clean policy, the cel-go warning for a confused one) and
    /// keeps `conditions`; an observed generation is left alone.
    #[test]
    fn rc17_fb03a_publishes_the_type_check_on_a_generation_advance() {
        let r: &dyn PolicySchemaResolver = &Deployments;
        let mut valid = checked(2, 1, "object.spec.replicas > 1");
        valid.status.conditions.push(Condition {
            type_: "Ready".to_owned(),
            ..Condition::default()
        });
        let s = status_to_write(&valid, Some(r)).unwrap();
        assert_eq!((s.observed_generation, result(&s)), (2, Some(vec![])));
        assert_eq!(s.conditions, valid.status.conditions);

        let s = status_to_write(&checked(1, 0, CONFUSED), Some(r)).unwrap();
        let confused = s.type_checking.clone();
        assert_eq!(
            result(&s),
            Some(vec![(
                "spec.validations[0].expression".to_owned(),
                CONFUSED_WARNING.to_owned()
            )])
        );

        // A corrective edit replaces the previous generation's warning.
        let mut fixed = checked(2, 1, "object.spec.replicas > 1");
        fixed.status.type_checking = s.type_checking.clone();
        let s = status_to_write(&fixed, Some(r)).unwrap();
        assert_eq!((s.observed_generation, result(&s)), (2, Some(vec![])));

        let mut done = checked(2, 2, CONFUSED);
        done.status.type_checking = confused;
        assert_eq!(status_to_write(&done, Some(r)), None);
    }

    /// RC16FB-03-A revisit, RC16FB-03-D stop rule (upstream
    /// `controller.go:147-154`): at an observed generation only a missing
    /// result is computed and published; any stored result, `{}` included
    /// (even one that a check now would contradict), is complete and kept.
    #[test]
    fn rc17_fb03d_repairs_only_missing_results() {
        let r: &dyn PolicySchemaResolver = &Deployments;
        let s = status_to_write(&checked(3, 3, CONFUSED), Some(r)).unwrap();
        assert_eq!(s.observed_generation, 3);
        assert_eq!(result(&s).map(|w| w.len()), Some(1));
        let s = status_to_write(&checked(3, 3, "true"), Some(r)).unwrap();
        assert_eq!(result(&s), Some(vec![]));

        let mut complete = checked(3, 3, CONFUSED);
        complete.status.type_checking = Some(Box::new(TypeChecking::default()));
        assert_eq!(status_to_write(&complete, Some(r)), None);
        // An older observed generation than the object's is still new.
        complete.metadata.generation = 4;
        let s = status_to_write(&complete, Some(r)).unwrap();
        assert_eq!(s.observed_generation, 4);
        assert_eq!(result(&s).map(|w| w.len()), Some(1));
        // A generation behind the observed one is never rewritten.
        complete.metadata.generation = 2;
        assert_eq!(status_to_write(&complete, Some(r)), None);
        let mut verified = checked(3, 3, "true");
        verified.status.type_checking = Some(Box::new(TypeChecking::default()));
        assert_eq!(status_to_write(&verified, Some(r)), None);

        let mut kept = checked(3, 3, "true");
        kept.status.type_checking = Some(Box::new(TypeChecking {
            expression_warnings: vec![ExpressionWarning {
                field_ref: "spec.validations[0].expression".to_owned(),
                warning: "w".to_owned(),
            }],
        }));
        assert_eq!(status_to_write(&kept, Some(r)), None);
    }

    fn policy(generation: i64, observed: i64) -> ValidatingAdmissionPolicy {
        let mut p = ValidatingAdmissionPolicy::default();
        p.metadata.name = "p".to_owned();
        p.metadata.generation = generation;
        p.status.observed_generation = observed;
        p
    }

    /// Upstream `reconcile`: only a generation ahead of the observed one is
    /// written; the write advances `observedGeneration` and keeps
    /// `conditions`.
    #[test]
    fn writes_only_new_generations_and_keeps_conditions() {
        assert_eq!(status_to_write(&policy(3, 3), None), None);
        assert_eq!(status_to_write(&policy(2, 3), None), None);
        let mut p = policy(4, 3);
        p.status.conditions.push(Condition {
            type_: "Ready".to_owned(),
            ..Condition::default()
        });
        let s = status_to_write(&p, None).unwrap();
        assert_eq!(s.observed_generation, 4);
        assert_eq!(s.conditions, p.status.conditions);
        assert_eq!(
            status_to_write(&policy(1, 0), None)
                .unwrap()
                .observed_generation,
            1
        );
    }

    /// RC16FB-03-A, no schema source: no type checking is performed, so the
    /// status never claims it completed: `typeChecking` stays absent on
    /// every write, a stale result of an earlier generation is dropped, and
    /// a stored empty result (a completion claim nothing computed) is
    /// cleared even when the generation is already observed.
    #[test]
    fn rc17_fb03a_without_a_schema_never_claims_type_checking_completed() {
        let fresh = status_to_write(&policy(1, 0), None).unwrap();
        assert_eq!(fresh.type_checking, None);

        let mut stale = policy(2, 1);
        stale.status.type_checking = Some(Box::new(TypeChecking {
            expression_warnings: vec![rk_api_admissionregistration::ExpressionWarning {
                field_ref: "spec.validations[0].expression".to_owned(),
                warning: "an earlier generation's warning".to_owned(),
            }],
        }));
        let s = status_to_write(&stale, None).unwrap();
        assert_eq!((s.observed_generation, s.type_checking), (2, None));

        let mut claimed = policy(3, 3);
        claimed.status.conditions.push(Condition {
            type_: "Ready".to_owned(),
            ..Condition::default()
        });
        claimed.status.type_checking = Some(Box::new(TypeChecking::default()));
        let s = status_to_write(&claimed, None).unwrap();
        assert_eq!(s.observed_generation, 3);
        assert_eq!(s.type_checking, None);
        assert_eq!(s.conditions, claimed.status.conditions);
        assert_eq!(
            status_to_write(&policy(3, 3), None),
            None,
            "nothing left to clear"
        );
    }
}
