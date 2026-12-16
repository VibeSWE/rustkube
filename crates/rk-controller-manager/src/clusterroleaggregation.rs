//! ClusterRole aggregation controller (upstream
//! `pkg/controller/clusterroleaggregation/clusterroleaggregation_controller.go`,
//! v1.37.3).
//!
//! Writes the aggregated rules of every `ClusterRole` that has an
//! `aggregationRule` into its stored `.rules`, so `kubectl get clusterrole
//! admin -o yaml` shows (for example) a CRD's `aggregate-to-admin` rules.
//!
//! * The rules come from [`rk_authz::aggregation::aggregate_cluster_roles`],
//!   the same resolution the authorizer evaluates, so writing them back
//!   never changes an authorization decision: the authorizer ignores an
//!   aggregated role's stored rules.
//! * A role is written only when its stored rules differ from the aggregate
//!   under `equality.Semantic.DeepEqual` (order-sensitive, `nil` == empty;
//!   [`rules_semantically_equal`]).
//! * Any `ClusterRole` add, update or delete requeues every aggregated role
//!   (upstream `enqueue`), as a selector may start or stop matching.
//! * Upstream server-side applies `.rules` (field manager
//!   `clusterrole-aggregation-controller`, falling back to update); this
//!   port updates with the cached `resourceVersion`, and a conflict retries
//!   from the refreshed cache. The stored result is identical.

use rk_api_rbac::{ClusterRole, PolicyRule};
use rk_authz::aggregation::{aggregate_cluster_roles, semantic_rule_eq};
use rk_client_api::{RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::ControllerContext;

type RoleObj = Kube<ClusterRole>;

/// Upstream controller (and field manager) name.
pub const CONTROLLER_NAME: &str = "clusterrole-aggregation-controller";

/// `equality.Semantic.DeepEqual(a, b)` for two rule lists: same length and
/// pairwise [`semantic_rule_eq`] (order matters; `nil` == empty).
#[must_use]
pub fn rules_semantically_equal(a: &[PolicyRule], b: &[PolicyRule]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| semantic_rule_eq(x, y))
}

/// The aggregated rules `name` should store, or `None` when `name` is not
/// an aggregated role in `roles` or already stores them.
#[must_use]
pub fn rules_to_write(roles: &[ClusterRole], name: &str) -> Option<Vec<PolicyRule>> {
    let i = roles.iter().position(|r| r.metadata.name == name)?;
    let role = roles.get(i)?;
    role.aggregation_rule.as_ref()?;
    let want = aggregate_cluster_roles(roles).into_iter().nth(i)?;
    let stored = role.rules.as_deref().unwrap_or_default();
    (!rules_semantically_equal(&want, stored)).then_some(want)
}

/// Keeps aggregated `ClusterRole`s' stored rules converged.
pub struct ClusterRoleAggregationController<C, S> {
    ctx: ControllerContext<C, S>,
    roles: Lister<RoleObj>,
}

impl<C, S> core::fmt::Debug for ClusterRoleAggregationController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterRoleAggregationController")
            .finish_non_exhaustive()
    }
}

impl<C, S> ClusterRoleAggregationController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over a `ClusterRole` informer.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, roles: &SharedIndexInformer<RoleObj>) -> Self {
        Self {
            ctx,
            roles: roles.lister(),
        }
    }

    /// Wires the informer: any change requeues every aggregated role.
    ///
    /// # Errors
    /// Propagates [`Controller::new`] errors.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        roles: &SharedIndexInformer<RoleObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let lister = roles.lister();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_many(roles, move |_: &InformerEvent<RoleObj>| {
            lister
                .list_all()
                .iter()
                .filter(|r| r.aggregation_rule.is_some())
                .map(|r| ObjectKey::cluster(&r.metadata.name))
                .collect::<Vec<_>>()
        });
        Ok(ctrl)
    }

    async fn sync(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let cached = self.roles.list_all();
        let roles: Vec<ClusterRole> = cached.iter().map(|r| r.0.clone()).collect();
        let Some(rules) = rules_to_write(&roles, name) else {
            return Ok(ReconcileAction::Done);
        };
        let Some(mut role) = roles.into_iter().find(|r| r.metadata.name == name) else {
            return Ok(ReconcileAction::Done);
        };
        role.rules = Some(rules);
        self.ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(role),
                &UpdateOptions::default(),
            )
            .await
            .map_err(|e| ControllerError::reconcile(format!("update clusterrole {name}: {e}")))?;
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<ObjectKey> for ClusterRoleAggregationController<C, S>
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::collections::BTreeMap;

    use rk_api_meta::LabelSelector;
    use rk_api_rbac::AggregationRule;

    use super::*;

    fn rule(verb: &str) -> PolicyRule {
        PolicyRule {
            verbs: Some(vec![verb.to_owned()]),
            ..PolicyRule::default()
        }
    }

    fn role(name: &str, label: Option<&str>, rules: Vec<PolicyRule>) -> ClusterRole {
        let mut r = ClusterRole::default();
        r.metadata.name = name.to_owned();
        r.metadata.labels = label.map(|l| BTreeMap::from([(l.to_owned(), "true".to_owned())]));
        r.rules = Some(rules);
        r
    }

    fn aggregated(name: &str, select: &[&str], stored: Option<Vec<PolicyRule>>) -> ClusterRole {
        let mut r = role(name, None, Vec::new());
        r.rules = stored;
        r.aggregation_rule = Some(Box::new(AggregationRule {
            cluster_role_selectors: select
                .iter()
                .map(|l| LabelSelector {
                    match_labels: Some(BTreeMap::from([((*l).to_owned(), "true".to_owned())])),
                    ..LabelSelector::default()
                })
                .collect(),
        }));
        r
    }

    /// Upstream `TestSyncClusterRole` table: which roles get written, and
    /// with what.
    #[test]
    fn sync_cluster_role_table() {
        type Case<'a> = (&'a str, Vec<ClusterRole>, Option<Vec<PolicyRule>>);
        let cases: Vec<Case<'_>> = vec![
            (
                "no aggregation rule: never written",
                vec![
                    role("target", None, vec![rule("get")]),
                    role("a", Some("x"), vec![rule("list")]),
                ],
                None,
            ),
            (
                "first aggregation fills empty rules",
                vec![
                    aggregated("target", &["x"], None),
                    role("a", Some("x"), vec![rule("list")]),
                ],
                Some(vec![rule("list")]),
            ),
            (
                "no change: already stores the aggregate",
                vec![
                    aggregated("target", &["x"], Some(vec![rule("list")])),
                    role("a", Some("x"), vec![rule("list")]),
                ],
                None,
            ),
            (
                "no matches and nil stored rules: semantically equal, no write",
                vec![
                    aggregated("target", &["x"], None),
                    role("a", None, vec![rule("list")]),
                ],
                None,
            ),
            (
                "stale stored rules replaced; duplicates collapsed",
                vec![
                    aggregated("target", &["x", "y"], Some(vec![rule("delete")])),
                    role("a", Some("x"), vec![rule("list")]),
                    role("b", Some("y"), vec![rule("list"), rule("watch")]),
                ],
                Some(vec![rule("list"), rule("watch")]),
            ),
            (
                "order differs: written (DeepEqual is order-sensitive)",
                vec![
                    aggregated("target", &["x"], Some(vec![rule("watch"), rule("list")])),
                    role("a", Some("x"), vec![rule("list")]),
                    role("b", Some("x"), vec![rule("watch")]),
                ],
                Some(vec![rule("list"), rule("watch")]),
            ),
            (
                "selected role removed: rules shrink to empty",
                vec![aggregated("target", &["x"], Some(vec![rule("list")]))],
                Some(Vec::new()),
            ),
        ];
        for (name, roles, want) in cases {
            assert_eq!(rules_to_write(&roles, "target"), want, "{name}");
        }
        assert_eq!(rules_to_write(&[], "target"), None, "missing role");
    }

    #[test]
    fn semantic_equality_treats_nil_verbs_as_empty() {
        let nil = PolicyRule::default();
        let empty = PolicyRule {
            verbs: Some(Vec::new()),
            ..PolicyRule::default()
        };
        assert!(rules_semantically_equal(&[nil], &[empty]));
        assert!(!rules_semantically_equal(&[rule("get")], &[]));
    }
}
