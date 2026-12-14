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
//! # Stored size
//!
//! A status write must stay storable: the server refuses an object whose
//! storage encoding passes [`MAX_OBJECT_BYTES`] (1,572,864 bytes), and a
//! controller that keeps retrying a refused write never advances. The
//! warnings are therefore rendered within the room the policy leaves under
//! [`STATUS_LIMIT`] ([`MAX_OBJECT_BYTES`] less [`STATUS_SIZE_MARGIN`]):
//! rendering stops before that room is used up, and the result ends with
//! [`crate::vaptypecheck::output_warning`], so it is visibly incomplete
//! (still a result, kept until the next generation like any other). The
//! candidate is measured once more before the write; one that would still
//! pass the limit is reduced to that single warning, and one that cannot
//! carry even that is not written at all ([`status_to_write`] returns
//! `None`, deterministically, so the same write is never retried). A later
//! edit that shrinks the policy reconciles as usual.
//!
//! # Worker use
//!
//! A check is bounded (see [`crate::vaptypecheck`]: work budget and output
//! allowance), and it runs on tokio's blocking pool (`spawn_blocking`), so
//! a long one occupies this controller's single reconcile slot, never an
//! async worker thread that other controllers' reconciles run on.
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
    ExpressionWarning, TypeChecking, ValidatingAdmissionPolicy, ValidatingAdmissionPolicyStatus,
};
use rk_client_api::{RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::ControllerContext;
use crate::vaptypecheck::{
    PolicySchemaResolver, PolicySchemaSource, TYPE_CHECK_BUDGET, check_policy_within,
    output_warning,
};

type PolicyObj = Kube<ValidatingAdmissionPolicy>;

/// Upstream controller name (`--controllers` and RBAC role suffix).
pub const CONTROLLER_NAME: &str = "validatingadmissionpolicy-status-controller";

/// Upstream field manager of the status write.
pub const FIELD_MANAGER: &str = "validatingadmissionpolicy-status";

/// The server's object size limit (key plus storage encoding):
/// `rk_store_api::MAX_OBJECT_BYTES`, etcd's default 1.5 MiB request limit.
/// This crate may not depend on storage crates; the server, which depends
/// on both, asserts at compile time that the two agree.
pub const MAX_OBJECT_BYTES: usize = 1_572_864;

/// Bytes kept free below [`MAX_OBJECT_BYTES`] for what the measured
/// encoding of the candidate does not include: the storage key (at most a
/// few hundred bytes for a policy name), the `managedFields` entry the
/// server records for [`FIELD_MANAGER`] (a few hundred bytes), the
/// `apiVersion`/`kind` stamp and growth of varint fields such as
/// `resourceVersion` and `generation`. Together they stay under 2 KiB; the
/// margin is eight times that.
pub const STATUS_SIZE_MARGIN: usize = 16 * 1024;

/// The largest storage encoding a status write produces
/// ([module docs](self#stored-size)).
pub const STATUS_LIMIT: usize = MAX_OBJECT_BYTES - STATUS_SIZE_MARGIN;

const _: () = assert!(STATUS_SIZE_MARGIN >= 8 * 1024 && STATUS_LIMIT > 1_500_000);

/// The storage encoding size of `policy` (what the server stores and
/// measures), `usize::MAX` if it cannot be encoded.
#[must_use]
pub fn encoded_len(policy: &ValidatingAdmissionPolicy) -> usize {
    let mut out = Vec::new();
    match rk_wire::encode_protobuf(policy, &mut out) {
        Ok(()) => out.len(),
        Err(_) => usize::MAX,
    }
}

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
///
/// The written policy's storage encoding stays within [`STATUS_LIMIT`]
/// ([module docs](self#stored-size)); a status that cannot is `None`.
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
        Some(r) if new_generation || stored.is_none() => {
            return checked_status(policy, r);
        }
        _ => return None,
    };
    let mut status = policy.status.clone();
    status.observed_generation = status.observed_generation.max(policy.metadata.generation);
    status.type_checking = type_checking;
    Some(status)
}

/// The advanced status of `policy` carrying its type-check result, rendered
/// within the room the policy leaves under [`STATUS_LIMIT`].
fn checked_status(
    policy: &ValidatingAdmissionPolicy,
    resolver: &dyn PolicySchemaResolver,
) -> Option<ValidatingAdmissionPolicyStatus> {
    let mut candidate = policy.clone();
    candidate.status.observed_generation = candidate
        .status
        .observed_generation
        .max(policy.metadata.generation);
    candidate.status.type_checking = Some(Box::default());
    let room = STATUS_LIMIT.saturating_sub(encoded_len(&candidate));
    let warnings = check_policy_within(resolver, policy, TYPE_CHECK_BUDGET, room);
    candidate.status.type_checking = Some(Box::new(TypeChecking {
        expression_warnings: warnings,
    }));
    if encoded_len(&candidate) > STATUS_LIMIT {
        // Not expected (the allowance over-counts each warning); keep the
        // result storable and visibly incomplete.
        let first = policy.spec.validations.first().map(|_| ExpressionWarning {
            field_ref: "spec.validations[0].expression".to_owned(),
            warning: output_warning(),
        });
        candidate.status.type_checking = Some(Box::new(TypeChecking {
            expression_warnings: first.into_iter().collect(),
        }));
        if encoded_len(&candidate) > STATUS_LIMIT {
            return None;
        }
    }
    Some(candidate.status)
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
        let status = match self.schema.clone() {
            // Type checking: bounded, but CPU work, so off the async workers
            // ([module docs](self#worker-use)).
            Some(schema) => {
                let policy = std::sync::Arc::clone(&cached);
                tokio::task::spawn_blocking(move || status_to_write(&policy.0, Some(&*schema.0)))
                    .await
                    .map_err(|e| {
                        ControllerError::reconcile(format!(
                            "type check validatingadmissionpolicy {name}: {e}"
                        ))
                    })?
            }
            None => status_to_write(&cached.0, None),
        };
        let Some(status) = status else {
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

    /// RC16FB-03-F: a storable policy whose warnings would render to
    /// megabytes (50 validations of ~5 KB, eight typed errors each, every
    /// one quoting its 5 KB source line) gets a status that encodes within
    /// [`STATUS_LIMIT`]: whole warnings for the leading expressions, then
    /// the output warning; the same result every time, and a later edit
    /// that fixes the expressions reconciles to `{}`.
    #[test]
    fn rc17_fb03f_status_stays_within_the_object_limit() {
        let r: &dyn PolicySchemaResolver = &Deployments;
        let literal = "x".repeat(600);
        let expr = (0..8)
            .map(|_| format!("object.spec.replicas > '{literal}'"))
            .collect::<Vec<_>>()
            .join(" || ");
        let mut p = checked(1, 0, &expr);
        p.spec.validations = (0..50)
            .map(|_| Validation {
                expression: expr.clone(),
                ..Validation::default()
            })
            .collect();
        assert!(encoded_len(&p) < 300_000, "the policy itself is storable");
        let s = status_to_write(&p, Some(r)).unwrap();
        let warnings = &s.type_checking.as_deref().unwrap().expression_warnings;
        let last = warnings.last().unwrap();
        assert_eq!(last.warning, crate::vaptypecheck::output_warning());
        assert!(
            warnings.len() > 5 && warnings.len() < 50,
            "{}",
            warnings.len()
        );
        assert_eq!(
            last.field_ref,
            format!("spec.validations[{}].expression", warnings.len() - 1)
        );
        let mut written = p.clone();
        written.status = s.clone();
        let size = encoded_len(&written);
        assert!(size <= STATUS_LIMIT, "{size}");
        assert!(size > STATUS_LIMIT - 200_000, "the room is used: {size}");
        assert_eq!(status_to_write(&p, Some(r)), Some(s));

        written.metadata.generation = 2;
        for v in &mut written.spec.validations {
            v.expression = "object.spec.replicas > 1".to_owned();
        }
        let s = status_to_write(&written, Some(r)).unwrap();
        assert_eq!((s.observed_generation, result(&s)), (2, Some(vec![])));
    }

    /// RC16FB-03-F fallback: a policy that leaves no room for any warning
    /// gets only the output warning; one that cannot carry even that
    /// (already at the limit) is not written.
    #[test]
    fn rc17_fb03f_no_room_reduces_or_skips_the_write() {
        let r: &dyn PolicySchemaResolver = &Deployments;
        let mut p = checked(1, 0, CONFUSED);
        p.metadata.annotations =
            Some([("pad".to_owned(), "p".repeat(STATUS_LIMIT - 1_000))].into());
        let s = status_to_write(&p, Some(r)).unwrap();
        assert_eq!(
            result(&s),
            Some(vec![(
                "spec.validations[0].expression".to_owned(),
                crate::vaptypecheck::output_warning()
            )])
        );
        let mut written = p.clone();
        written.status = s;
        assert!(encoded_len(&written) <= STATUS_LIMIT);

        p.metadata.annotations = Some([("pad".to_owned(), "p".repeat(STATUS_LIMIT))].into());
        assert_eq!(status_to_write(&p, Some(r)), None);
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
