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
//! # Differences from upstream
//!
//! * **Type checking is not performed, so `status.typeChecking` is never
//!   written.** Upstream compiles every `spec.validations[*].expression` /
//!   `messageExpression` and `spec.auditAnnotations[*].valueExpression`
//!   against the OpenAPI schema of each kind the policy's
//!   `matchConstraints` resolve to, and stores the type errors as
//!   `typeChecking.expressionWarnings` (e.g. `object.spec.replicas > '1'`
//!   on `apps/v1` `deployments`: no `_>_` overload for `(int, string)`).
//!   RustKube has no OpenAPI-derived CEL types for built-in kinds
//!   (admission evaluates policies with dynamically typed variables), so it
//!   cannot produce those warnings. The v1 API defines the PRESENCE of
//!   `typeChecking` as "type checking completed", and an empty one as "no
//!   warnings", so writing `{}` would report a wrong result for a policy
//!   with a type error. The field therefore stays ABSENT ("not completed"):
//!   `observedGeneration` still advances, and a type error still surfaces
//!   when the expression is evaluated. A stored empty `typeChecking` (the
//!   completion claim an earlier build of this controller wrote without
//!   checking) is cleared; a non-empty one, which only another writer can
//!   have stored, is left to that writer until the next generation.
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

type PolicyObj = Kube<ValidatingAdmissionPolicy>;

/// Upstream controller name (`--controllers` and RBAC role suffix).
pub const CONTROLLER_NAME: &str = "validatingadmissionpolicy-status-controller";

/// Upstream field manager of the status write.
pub const FIELD_MANAGER: &str = "validatingadmissionpolicy-status";

/// The status to write for `policy` (upstream `reconcile`, without its
/// type check: see the module docs), `conditions` always kept:
///
/// * a generation ahead of `status.observedGeneration`: `observedGeneration`
///   advanced to it and `typeChecking` removed (a result of an earlier
///   generation does not describe this one);
/// * an observed generation whose status claims completed type checking
///   with no warnings (`typeChecking: {}`, never computed here): that claim
///   removed;
/// * otherwise `None` (nothing to write).
#[must_use]
pub fn status_to_write(
    policy: &ValidatingAdmissionPolicy,
) -> Option<ValidatingAdmissionPolicyStatus> {
    let new_generation = policy.metadata.generation > policy.status.observed_generation;
    let unchecked_claim = policy
        .status
        .type_checking
        .as_deref()
        .is_some_and(|t| *t == TypeChecking::default());
    if !new_generation && !unchecked_claim {
        return None;
    }
    let mut status = policy.status.clone();
    status.observed_generation = status.observed_generation.max(policy.metadata.generation);
    status.type_checking = None;
    Some(status)
}

/// Keeps every policy's `status.observedGeneration` current.
pub struct ValidatingAdmissionPolicyStatusController<C, S> {
    ctx: ControllerContext<C, S>,
    policies: Lister<PolicyObj>,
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
    /// Creates the controller over a `ValidatingAdmissionPolicy` informer.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, policies: &SharedIndexInformer<PolicyObj>) -> Self {
        Self {
            ctx,
            policies: policies.lister(),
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
        let Some(status) = status_to_write(&cached.0) else {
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
    use rk_api_meta::Condition;

    use super::*;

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
        assert_eq!(status_to_write(&policy(3, 3)), None);
        assert_eq!(status_to_write(&policy(2, 3)), None);
        let mut p = policy(4, 3);
        p.status.conditions.push(Condition {
            type_: "Ready".to_owned(),
            ..Condition::default()
        });
        let s = status_to_write(&p).unwrap();
        assert_eq!(s.observed_generation, 4);
        assert_eq!(s.conditions, p.status.conditions);
        assert_eq!(
            status_to_write(&policy(1, 0)).unwrap().observed_generation,
            1
        );
    }

    /// RC16FB-03-A: no type checking is performed, so the status never
    /// claims it completed: `typeChecking` stays absent on every write, a
    /// stale result of an earlier generation is dropped, and a stored empty
    /// result (a completion claim nothing computed) is cleared even when the
    /// generation is already observed.
    #[test]
    fn rc17_fb03a_never_claims_type_checking_completed() {
        let fresh = status_to_write(&policy(1, 0)).unwrap();
        assert_eq!(fresh.type_checking, None);

        let mut stale = policy(2, 1);
        stale.status.type_checking = Some(Box::new(TypeChecking {
            expression_warnings: vec![rk_api_admissionregistration::ExpressionWarning {
                field_ref: "spec.validations[0].expression".to_owned(),
                warning: "an earlier generation's warning".to_owned(),
            }],
        }));
        let s = status_to_write(&stale).unwrap();
        assert_eq!((s.observed_generation, s.type_checking), (2, None));

        let mut claimed = policy(3, 3);
        claimed.status.conditions.push(Condition {
            type_: "Ready".to_owned(),
            ..Condition::default()
        });
        claimed.status.type_checking = Some(Box::new(TypeChecking::default()));
        let s = status_to_write(&claimed).unwrap();
        assert_eq!(s.observed_generation, 3);
        assert_eq!(s.type_checking, None);
        assert_eq!(s.conditions, claimed.status.conditions);
        assert_eq!(
            status_to_write(&policy(3, 3)),
            None,
            "nothing left to clear"
        );
    }
}
