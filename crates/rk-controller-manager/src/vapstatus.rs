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
//! A status write must stay storable: the server refuses (`413`) an object
//! whose storage encoding passes [`MAX_OBJECT_BYTES`] (1,572,864 bytes).
//!
//! * **Rendering budget.** The warnings are rendered within the room the
//!   policy leaves under [`RENDER_LIMIT`] ([`MAX_OBJECT_BYTES`] less
//!   [`STATUS_SIZE_MARGIN`]): rendering stops before that room is used up
//!   and the result ends with [`crate::vaptypecheck::output_warning`], so
//!   it is visibly incomplete (still a result, kept until the next
//!   generation like any other). A clean result (`{}`) has nothing to
//!   render and is never reduced, however little room the policy leaves.
//! * **Write decision.** The margin only sizes the rendering; whether a
//!   status fits is decided exactly, by the server: the controller writes
//!   the result ([`status_candidates`]) and, only on a confirmed size
//!   rejection (`413`; any other error is retried with backoff as before),
//!   falls back to the minimal incomplete result (the output warning
//!   alone), then to `observedGeneration` alone (`typeChecking` absent: no
//!   warnings and no completion claim). The refused writes change nothing,
//!   so nothing re-enqueues the policy and no write is retried in a loop.
//!   A later edit that shrinks the policy reconciles as usual.
//! * **Report.** Only when the generation could not be observed at all
//!   (the `observedGeneration`-only write itself refused for an outstanding
//!   generation) is a `Warning` Event (reason [`STATUS_TOO_LARGE_REASON`])
//!   recorded. A refused result at an already observed generation (a
//!   missing result being repaired, `typeChecking` left absent) is silent:
//!   the generation was written. The Event is named for the policy's UID,
//!   generation and reason ([`too_large_event_name`]) and created through
//!   the controller's write sink (fenced by its lease term, like the status
//!   writes), `AlreadyExists` meaning delivered, so every controller term
//!   and restart records one Event per policy instance and generation; a
//!   recreated policy (new UID) or a new generation gets its own. Once the
//!   Event expires (the server's Event TTL), a later attempt records it
//!   again, as upstream's recorder would. A failed Event create is retried
//!   on its own (a few attempts) and does not repeat the status writes.
//!
//! # Worker use
//!
//! A check is bounded (see [`crate::vaptypecheck`]: work budget and output
//! allowance), and it runs on tokio's blocking pool (`spawn_blocking`).
//! This controller runs exactly one reconcile at a time, whatever the
//! manager's `--concurrent-syncs`
//! ([`ValidatingAdmissionPolicyStatusController::into_controller`]), so at most one check
//! holds a blocking thread and its schema and diagnostic allocations, and
//! no async worker thread that other controllers' reconciles run on.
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
use rk_api_core::{Event, EventSource};
use rk_client_api::{CreateOptions, RkClient, UpdateOptions};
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

/// Bytes the warning rendering leaves free below [`MAX_OBJECT_BYTES`] for
/// what the measured encoding of the candidate does not include: the
/// storage key (at most a few hundred bytes for a policy name), the
/// `managedFields` entry the server records for [`FIELD_MANAGER`] (a few
/// hundred bytes), the `apiVersion`/`kind` stamp and growth of varint
/// fields such as `resourceVersion` and `generation`. Together they stay
/// under 2 KiB; the margin is eight times that. It sizes the rendering
/// only: the write decision is the server's ([module docs](self#stored-size)).
pub const STATUS_SIZE_MARGIN: usize = 16 * 1024;

/// The encoded size up to which warnings are rendered
/// ([module docs](self#stored-size)).
pub const RENDER_LIMIT: usize = MAX_OBJECT_BYTES - STATUS_SIZE_MARGIN;

const _: () = assert!(STATUS_SIZE_MARGIN >= 8 * 1024 && RENDER_LIMIT > 1_500_000);

/// Reason of the `Warning` Event recorded for a generation whose
/// `observedGeneration` could not be stored ([module docs](self#stored-size)).
pub const STATUS_TOO_LARGE_REASON: &str = "StatusTooLarge";

/// Namespace of the controller's Events about (cluster-scoped) policies,
/// as upstream's recorder places them.
pub const EVENT_NAMESPACE: &str = "default";

/// The deterministic name of the [`STATUS_TOO_LARGE_REASON`] Event for
/// generation `generation` of the policy named `name` with UID `uid`:
/// `<name>.<16 hex digits>`, the digits an FNV-1a 64 hash of the UID,
/// generation and reason (the name shortened, if need be, to stay a valid
/// 253-character DNS subdomain).
#[must_use]
pub fn too_large_event_name(name: &str, uid: &str, generation: i64) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let generation = generation.to_string();
    let parts = [
        uid.as_bytes(),
        generation.as_bytes(),
        STATUS_TOO_LARGE_REASON.as_bytes(),
    ];
    for part in parts {
        for &b in part.iter().chain(&[0u8]) {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    let base = name.get(..name.len().min(253 - 17)).unwrap_or(name);
    let base = base.trim_end_matches(['.', '-']);
    format!("{base}.{hash:016x}")
}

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
/// always kept: the first of [`status_candidates`]. With a `resolver`:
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
    status_candidates(policy, resolver).into_iter().next()
}

/// The statuses to try for `policy`, in order, each tried only when the
/// server refused the previous one as too large
/// ([module docs](self#stored-size)); empty when there is nothing to write.
/// With a `resolver` and a check to publish: the check result (warnings
/// rendered within [`RENDER_LIMIT`]), then the output warning alone (when
/// the result has other warnings), then `observedGeneration` alone
/// (`typeChecking` absent; omitted when it is the stored status). Without
/// one: the single status [`status_to_write`] describes.
#[must_use]
pub fn status_candidates(
    policy: &ValidatingAdmissionPolicy,
    resolver: Option<&dyn PolicySchemaResolver>,
) -> Vec<ValidatingAdmissionPolicyStatus> {
    let new_generation = policy.metadata.generation > policy.status.observed_generation;
    let stored = policy.status.type_checking.as_deref();
    let stored_empty = stored.is_some_and(|t| *t == TypeChecking::default());
    let mut advanced = policy.status.clone();
    advanced.observed_generation = advanced.observed_generation.max(policy.metadata.generation);
    advanced.type_checking = None;
    match resolver {
        None if new_generation || stored_empty => vec![advanced],
        // Upstream controller.go:147-154: an observed generation with a
        // result present (`{}` included) is complete; only a missing one
        // is repaired.
        Some(r) if new_generation || stored.is_none() => {
            let checked = checked_status(policy, r, &advanced);
            let warnings = checked
                .type_checking
                .as_deref()
                .map_or(&[][..], |t| &t.expression_warnings[..]);
            let mut out = Vec::with_capacity(3);
            if warnings.len() > 1
                || warnings
                    .first()
                    .is_some_and(|w| w.warning != output_warning())
            {
                let mut minimal = advanced.clone();
                minimal.type_checking = Some(Box::new(TypeChecking {
                    expression_warnings: vec![ExpressionWarning {
                        field_ref: "spec.validations[0].expression".to_owned(),
                        warning: output_warning(),
                    }],
                }));
                out.push(checked);
                out.push(minimal);
            } else {
                out.push(checked);
            }
            if advanced != policy.status {
                out.push(advanced);
            }
            out
        }
        _ => Vec::new(),
    }
}

/// `advanced` carrying `policy`'s type-check result, rendered within the
/// room the policy leaves under [`RENDER_LIMIT`].
fn checked_status(
    policy: &ValidatingAdmissionPolicy,
    resolver: &dyn PolicySchemaResolver,
    advanced: &ValidatingAdmissionPolicyStatus,
) -> ValidatingAdmissionPolicyStatus {
    let mut candidate = policy.clone();
    candidate.status = advanced.clone();
    candidate.status.type_checking = Some(Box::default());
    let room = RENDER_LIMIT.saturating_sub(encoded_len(&candidate));
    let warnings = check_policy_within(resolver, policy, TYPE_CHECK_BUDGET, room);
    candidate.status.type_checking = Some(Box::new(TypeChecking {
        expression_warnings: warnings,
    }));
    candidate.status
}

/// Whether the server refused a write as too large to store (`413
/// RequestEntityTooLarge`), as opposed to any other (retried) failure.
#[must_use]
pub fn is_too_large(err: &ControllerError) -> bool {
    err.client_error()
        .is_some_and(|e| e.status_code() == Some(413))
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
    /// (upstream `enqueuePolicy`); deletes enqueue nothing. The controller
    /// runs one reconcile at a time, whatever `config` asks
    /// ([module docs](self#worker-use)).
    ///
    /// # Errors
    /// Propagates [`Controller::new`] errors.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        policies: &SharedIndexInformer<PolicyObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config.with_max_concurrent_reconciles(1))?;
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
        let candidates = match self.schema.clone() {
            // Type checking: bounded, but CPU work, so off the async workers
            // ([module docs](self#worker-use)).
            Some(schema) => {
                let policy = std::sync::Arc::clone(&cached);
                tokio::task::spawn_blocking(move || status_candidates(&policy.0, Some(&*schema.0)))
                    .await
                    .map_err(|e| {
                        ControllerError::reconcile(format!(
                            "type check validatingadmissionpolicy {name}: {e}"
                        ))
                    })?
            }
            None => status_candidates(&cached.0, None),
        };
        if candidates.is_empty() {
            return Ok(ReconcileAction::Done);
        }
        let opts = UpdateOptions {
            field_manager: FIELD_MANAGER.to_owned(),
            ..UpdateOptions::default()
        };
        for status in candidates {
            let mut policy = cached.0.clone();
            policy.status = status;
            match self
                .ctx
                .sink
                .update_status(&self.ctx.request, &Kube::new(policy), &opts)
                .await
            {
                Ok(_) => return Ok(ReconcileAction::Done),
                // Confirmed size rejection: try the next, smaller status.
                Err(e) if is_too_large(&e) => {}
                Err(e) => {
                    return Err(ControllerError::reconcile(format!(
                        "update validatingadmissionpolicy {name} status: {e}"
                    )));
                }
            }
        }
        // Every candidate was refused as too large. For an outstanding
        // generation the last one was `observedGeneration` alone, so the
        // generation could not be observed: report it. At an observed
        // generation (a missing result) the generation is written: silent.
        let policy = &cached.0;
        if policy.metadata.generation > policy.status.observed_generation {
            self.report_too_large(policy).await?;
        }
        Ok(ReconcileAction::Done)
    }

    /// Creates the [`STATUS_TOO_LARGE_REASON`] Event for `policy`'s
    /// generation under its deterministic name ([`too_large_event_name`]);
    /// `AlreadyExists` means an earlier attempt (any term) delivered it.
    async fn report_too_large(
        &self,
        policy: &ValidatingAdmissionPolicy,
    ) -> Result<(), ControllerError> {
        let meta = &policy.metadata;
        let now = crate::util::now_time(&self.ctx.clock);
        let mut ev = Event::default();
        ev.metadata.name = too_large_event_name(&meta.name, &meta.uid, meta.generation);
        ev.metadata.namespace = EVENT_NAMESPACE.to_owned();
        ev.involved_object = crate::util::object_ref(policy);
        ev.reason = STATUS_TOO_LARGE_REASON.to_owned();
        ev.message = format!(
            "status of generation {} cannot be stored: the policy is too close to the \
             {MAX_OBJECT_BYTES}-byte object limit for observedGeneration to be written",
            meta.generation
        );
        ev.source = EventSource {
            component: CONTROLLER_NAME.to_owned(),
            host: String::new(),
        };
        ev.first_timestamp = now;
        ev.last_timestamp = now;
        ev.count = 1;
        ev.type_ = "Warning".to_owned();
        ev.reporting_component = CONTROLLER_NAME.to_owned();
        let ev = Kube::new(ev);
        let mut attempt = 0u32;
        loop {
            let created = self
                .ctx
                .sink
                .create_typed(&self.ctx.request, &ev, &CreateOptions::default())
                .await;
            match created {
                Ok(_) => return Ok(()),
                Err(e) if crate::util::is_already_exists(&e) => return Ok(()),
                Err(e) if attempt >= 2 => {
                    return Err(ControllerError::reconcile(format!(
                        "record {STATUS_TOO_LARGE_REASON} event for validatingadmissionpolicy {}: {e}",
                        meta.name
                    )));
                }
                Err(_) => {
                    attempt += 1;
                    tokio::time::sleep(core::time::Duration::from_millis(200 << attempt)).await;
                }
            }
        }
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
    /// [`RENDER_LIMIT`]: whole warnings for the leading expressions, then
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
        assert!(size <= RENDER_LIMIT, "{size}");
        assert!(size > RENDER_LIMIT - 200_000, "the room is used: {size}");
        assert_eq!(status_to_write(&p, Some(r)), Some(s));

        written.metadata.generation = 2;
        for v in &mut written.spec.validations {
            v.expression = "object.spec.replicas > 1".to_owned();
        }
        let s = status_to_write(&written, Some(r)).unwrap();
        assert_eq!((s.observed_generation, result(&s)), (2, Some(vec![])));
    }

    /// A policy on Deployments with one validation `expr` whose message
    /// is `message_bytes` long.
    fn large_message(
        generation: i64,
        observed: i64,
        expr: &str,
        message_bytes: usize,
    ) -> ValidatingAdmissionPolicy {
        let mut p = checked(generation, observed, expr);
        p.spec.validations[0].message = "m".repeat(message_bytes);
        p
    }

    /// RC16FB-03-F write ladder: the check result first, whatever room the
    /// policy leaves; a clean result is `{}` even when the policy alone
    /// passes [`RENDER_LIMIT`] (the margin sizes rendering, not the write
    /// decision); then, for the server to fall back to on a size
    /// rejection, the output warning alone and `observedGeneration` alone.
    #[test]
    fn rc17_fb03f_candidates_put_the_result_first() {
        let r: &dyn PolicySchemaResolver = &Deployments;
        let clean = large_message(1, 0, "true", 1_560_000);
        assert!(encoded_len(&clean) > RENDER_LIMIT);
        let c = status_candidates(&clean, Some(r));
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].observed_generation, result(&c[0])), (1, Some(vec![])));
        assert_eq!((c[1].observed_generation, result(&c[1])), (1, None));
        assert_eq!(status_to_write(&clean, Some(r)), Some(c[0].clone()));

        // No room to render: the result is the output warning alone.
        let incomplete = vec![(
            "spec.validations[0].expression".to_owned(),
            crate::vaptypecheck::output_warning(),
        )];
        let confused = large_message(2, 1, CONFUSED, 1_560_000);
        let c = status_candidates(&confused, Some(r));
        assert_eq!(c.len(), 2);
        assert_eq!(result(&c[0]), Some(incomplete.clone()));
        assert_eq!((c[1].observed_generation, result(&c[1])), (2, None));

        // Room to render: the full result, then the two fallbacks.
        let c = status_candidates(&checked(1, 0, CONFUSED), Some(r));
        assert_eq!(c.len(), 3);
        assert_eq!(
            result(&c[0]).map(|w| w[0].1.clone()),
            Some(CONFUSED_WARNING.to_owned())
        );
        assert_eq!(result(&c[1]), Some(incomplete));
        assert_eq!(result(&c[2]), None);

        // A missing result at an observed generation: no status-only
        // fallback (it is the stored status).
        let c = status_candidates(&large_message(3, 3, "true", 1_560_000), Some(r));
        assert_eq!(c.len(), 1);
        assert_eq!(result(&c[0]), Some(vec![]));
        assert_eq!(c.iter().filter(|s| s.observed_generation == 3).count(), 1);
    }

    /// RC16FB-03-I: the Event name is a function of the policy instance
    /// (UID) and generation only: the same in every term and process, new
    /// for a recreated policy or a new generation, and a valid DNS
    /// subdomain however long the policy name.
    #[test]
    fn rc17_fb03i_event_name_is_deterministic() {
        let a = too_large_event_name("p", "uid-1", 1);
        assert_eq!(a, too_large_event_name("p", "uid-1", 1));
        assert_ne!(a, too_large_event_name("p", "uid-2", 1));
        assert_ne!(a, too_large_event_name("p", "uid-1", 2));
        assert!(a.starts_with("p.") && a.len() == 2 + 16, "{a}");
        let long = format!("{}.{}", "a".repeat(200), "b".repeat(52));
        let n = too_large_event_name(&long, "uid-1", 1);
        assert!(n.len() <= 253, "{}", n.len());
        assert!(
            !n.contains("..") && n.split('.').all(|l| !l.is_empty()),
            "{n}"
        );
        let trailing = format!("{}.b", "a".repeat(235));
        let n = too_large_event_name(&trailing, "uid-1", 1);
        assert!(n.len() <= 253 && !n.contains(".."), "{n}");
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
