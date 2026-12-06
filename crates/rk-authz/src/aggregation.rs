//! `ClusterRole` `aggregationRule` resolution (upstream
//! `pkg/controller/clusterroleaggregation`).
//!
//! For every `ClusterRole` with an `aggregationRule`, its rules become the
//! concatenation — in selector order, then candidate-name order — of the rules of
//! every *other* `ClusterRole` whose labels match one of its
//! `clusterRoleSelectors`, skipping rules already present
//! (`equality.Semantic.DeepEqual`, so `nil` and empty lists compare equal).
//!
//! The result is the controller's converged state computed directly, never
//! from stale stored rules:
//! * aggregation starts from **leaf** rules only — the stored rules of plain
//!   `ClusterRole`s (and of aggregated roles whose selector fails to parse,
//!   which the controller leaves untouched); an aggregated role's own stored
//!   rules never feed back into the result;
//! * the selector graph is expanded per aggregated role by an ordered,
//!   iterative depth-first walk with a visited set: an aggregated candidate is
//!   expanded in place (exactly the controller's fixed point on acyclic
//!   graphs), and a cycle (including self-selection) contributes nothing
//!   beyond the leaves reachable from it — the least fixed point of the
//!   monotone set union.
//!
//! The output depends only on names, labels, selectors and leaf rules: it is
//! deterministic, independent of input order, and unaffected by unrelated
//! roles.

use std::collections::{BTreeMap, BTreeSet};

use rk_api_rbac::{ClusterRole, PolicyRule};

static EMPTY_LABELS: BTreeMap<String, String> = BTreeMap::new();

fn verbs(rule: &PolicyRule) -> &[String] {
    rule.verbs.as_deref().unwrap_or_default()
}

/// `equality.Semantic.DeepEqual` for policy rules (`nil` == empty).
#[must_use]
pub fn semantic_rule_eq(a: &PolicyRule, b: &PolicyRule) -> bool {
    semantic_key(a) == semantic_key(b)
}

type RuleKey<'a> = (
    &'a [String],
    &'a [String],
    &'a [String],
    &'a [String],
    &'a [String],
);

fn semantic_key(r: &PolicyRule) -> RuleKey<'_> {
    (
        verbs(r),
        &r.api_groups,
        &r.resources,
        &r.resource_names,
        &r.non_resource_urls,
    )
}

/// Ordered candidates (selector order, then name order, self skipped) of an
/// aggregated role; `None` for a leaf (no `aggregationRule`, or a selector
/// that fails to parse — the controller then keeps the stored rules).
fn candidates(roles: &[ClusterRole], by_name: &[usize], target: usize) -> Option<Vec<usize>> {
    let role = roles.get(target)?;
    let rule = role.aggregation_rule.as_ref()?;
    let mut out = Vec::new();
    for selector in &rule.cluster_role_selectors {
        for &j in by_name {
            let Some(candidate) = roles.get(j) else {
                continue;
            };
            if candidate.metadata.name == role.metadata.name {
                continue;
            }
            let labels = candidate.metadata.labels.as_ref().unwrap_or(&EMPTY_LABELS);
            if selector.matches(labels).ok()? {
                out.push(j);
            }
        }
    }
    Some(out)
}

fn leaf_rules(role: Option<&ClusterRole>) -> &[PolicyRule] {
    role.and_then(|r| r.rules.as_deref()).unwrap_or_default()
}

/// Ordered DFS expansion of aggregated role `root` down to leaf rules.
fn expand(roles: &[ClusterRole], graph: &[Option<Vec<usize>>], root: usize) -> Vec<PolicyRule> {
    let mut visited = vec![false; roles.len()];
    if let Some(v) = visited.get_mut(root) {
        *v = true;
    }
    let mut out: Vec<PolicyRule> = Vec::new();
    let mut seen: BTreeSet<RuleKey<'_>> = BTreeSet::new();
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    while let Some(top) = stack.last_mut() {
        let (node, pos) = *top;
        let next = graph
            .get(node)
            .and_then(Option::as_ref)
            .and_then(|c| c.get(pos))
            .copied();
        let Some(j) = next else {
            stack.pop();
            continue;
        };
        top.1 += 1;
        match visited.get_mut(j) {
            Some(v) if !*v => *v = true,
            _ => continue,
        }
        if graph.get(j).is_some_and(Option::is_some) {
            stack.push((j, 0));
            continue;
        }
        for r in leaf_rules(roles.get(j)) {
            if seen.insert(semantic_key(r)) {
                out.push(r.clone());
            }
        }
    }
    out
}

/// Effective rules of every `ClusterRole` (index-aligned with `roles`):
/// stored rules for plain roles (and aggregated roles with an unparsable
/// selector), aggregated rules for roles with an `aggregationRule`.
#[must_use]
pub fn aggregate_cluster_roles(roles: &[ClusterRole]) -> Vec<Vec<PolicyRule>> {
    let mut order: Vec<(&str, usize)> = roles
        .iter()
        .enumerate()
        .map(|(i, r)| (r.metadata.name.as_str(), i))
        .collect();
    order.sort_unstable();
    let by_name: Vec<usize> = order.iter().map(|&(_, i)| i).collect();
    let graph: Vec<Option<Vec<usize>>> = (0..roles.len())
        .map(|i| candidates(roles, &by_name, i))
        .collect();
    roles
        .iter()
        .enumerate()
        .map(|(i, role)| match graph.get(i) {
            Some(Some(_)) => expand(roles, &graph, i),
            _ => leaf_rules(Some(role)).to_vec(),
        })
        .collect()
}

/// Field manager of every aggregation write (upstream
/// `applyClusterRoles`, `clusterroleaggregation_controller.go:139`).
pub const AGGREGATION_FIELD_MANAGER: &str = "clusterrole-aggregation-controller";

/// `equality.Semantic.DeepEqual` over two rule lists (`nil` == empty, at the
/// list and at every field; order significant).
#[must_use]
pub fn rules_semantic_eq(a: &[PolicyRule], b: &[PolicyRule]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| semantic_rule_eq(x, y))
}

/// Outcome of [`sync_cluster_role`] for one `ClusterRole`.
#[derive(Clone, Debug, PartialEq)]
pub enum AggregationSync {
    /// No `aggregationRule`: the controller ignores the role.
    NotAggregated,
    /// A selector failed `LabelSelectorAsSelector`: upstream returns the
    /// error (reported via `utilruntime.HandleError` and requeued with
    /// rate-limited backoff, `clusterroleaggregation_controller.go:104-107,215-216`)
    /// and writes nothing.
    InvalidSelector(String),
    /// The stored rules already equal the aggregate: nothing to write.
    UpToDate,
    /// The rules the controller server-side-applies (field manager
    /// [`AGGREGATION_FIELD_MANAGER`], `force: true`) onto `.rules`.
    Apply(Vec<PolicyRule>),
}

/// Port of the upstream clusterrole-aggregation controller's
/// `syncClusterRole` (`pkg/controller/clusterroleaggregation/
/// clusterroleaggregation_controller.go:85-133`) for `target` against the
/// informer view `roles` (every stored `ClusterRole`):
///
/// for each `clusterRoleSelectors` entry in order, the roles it selects
/// sorted by name (`byName`), skipping `target` itself, contribute their
/// **stored** rules in order, each appended unless an
/// `equality.Semantic.DeepEqual` rule is already present (`ruleExists`,
/// `:162-169`); the result is applied only when it is not semantically equal
/// to `target`'s stored rules (`:127-129`).
///
/// Unlike [`aggregate_cluster_roles`] (the authorizer's converged view),
/// this is one controller step: nested aggregations converge because every
/// `ClusterRole` add / update / delete re-enqueues every aggregated role
/// (`enqueue`, `:221-243`).
#[must_use]
pub fn sync_cluster_role(roles: &[ClusterRole], target: &ClusterRole) -> AggregationSync {
    let Some(rule) = target.aggregation_rule.as_ref() else {
        return AggregationSync::NotAggregated;
    };
    let mut by_name: Vec<&ClusterRole> = roles.iter().collect();
    by_name.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
    let mut out: Vec<PolicyRule> = Vec::new();
    for selector in &rule.cluster_role_selectors {
        if let Err(err) = selector.validate() {
            return AggregationSync::InvalidSelector(err.to_string());
        }
        for candidate in &by_name {
            let labels = candidate.metadata.labels.as_ref().unwrap_or(&EMPTY_LABELS);
            match selector.matches(labels) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => return AggregationSync::InvalidSelector(err.to_string()),
            }
            if candidate.metadata.name == target.metadata.name {
                continue;
            }
            for r in candidate.rules.as_deref().unwrap_or_default() {
                if !out.iter().any(|have| semantic_rule_eq(have, r)) {
                    out.push(r.clone());
                }
            }
        }
    }
    if rules_semantic_eq(&out, target.rules.as_deref().unwrap_or_default()) {
        AggregationSync::UpToDate
    } else {
        AggregationSync::Apply(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::LabelSelector;
    use rk_api_rbac::AggregationRule;

    fn role(
        name: &str,
        labels: &[(&str, &str)],
        rules: Vec<PolicyRule>,
        select: Option<&str>,
    ) -> ClusterRole {
        let mut cr = ClusterRole::default();
        cr.metadata.name = name.into();
        if !labels.is_empty() {
            cr.metadata.labels = Some(
                labels
                    .iter()
                    .map(|(k, v)| ((*k).into(), (*v).into()))
                    .collect(),
            );
        }
        cr.rules = Some(rules);
        cr.aggregation_rule = select.map(|l| {
            Box::new(AggregationRule {
                cluster_role_selectors: vec![LabelSelector {
                    match_labels: Some([(l.to_owned(), "true".to_owned())].into_iter().collect()),
                    match_expressions: Vec::new(),
                }],
            })
        });
        cr
    }

    fn rule(verb: &str, res: &str) -> PolicyRule {
        PolicyRule {
            verbs: Some(vec![verb.into()]),
            api_groups: vec![String::new()],
            resources: vec![res.into()],
            ..PolicyRule::default()
        }
    }

    #[test]
    fn nested_aggregation_converges_and_dedups() {
        let roles = vec![
            role("admin", &[], vec![rule("stale", "x")], Some("to-admin")),
            role("edit", &[("to-admin", "true")], vec![], Some("to-edit")),
            role("view", &[("to-edit", "true")], vec![], Some("to-view")),
            role(
                "z-view-rules",
                &[("to-view", "true")],
                vec![rule("get", "pods")],
                None,
            ),
            role(
                "a-edit-rules",
                &[("to-edit", "true")],
                vec![rule("create", "pods"), rule("get", "pods")],
                None,
            ),
            role(
                "self",
                &[("to-self", "true")],
                vec![rule("get", "self")],
                Some("to-self"),
            ),
        ];
        let eff = aggregate_cluster_roles(&roles);
        assert_eq!(eff[2], vec![rule("get", "pods")]);
        assert_eq!(eff[1], vec![rule("create", "pods"), rule("get", "pods")]);
        assert_eq!(eff[0], vec![rule("create", "pods"), rule("get", "pods")]);
        assert_eq!(eff[3], vec![rule("get", "pods")]);
        assert!(!eff[0].contains(&rule("stale", "x")));
        assert!(eff[5].is_empty(), "self-selection is skipped");
    }

    #[test]
    fn invalid_selector_keeps_stored_rules() {
        let mut bad = role("bad", &[], vec![rule("get", "kept")], Some("x"));
        if let Some(agg) = bad.aggregation_rule.as_mut() {
            agg.cluster_role_selectors[0].match_expressions.push(
                rk_api_meta::LabelSelectorRequirement {
                    key: "k".into(),
                    operator: "Bogus".into(),
                    values: vec![],
                },
            );
        }
        let eff = aggregate_cluster_roles(&[
            bad,
            role("src", &[("x", "true")], vec![rule("get", "new")], None),
        ]);
        assert_eq!(eff[0], vec![rule("get", "kept")]);
    }

    #[test]
    fn cycles_drop_stale_rules_and_are_deterministic() {
        let leaf = role("leaf", &[("to-b", "true")], vec![rule("get", "pods")], None);
        let a = role(
            "a",
            &[("to-b", "true")],
            vec![rule("stale", "a")],
            Some("to-a"),
        );
        let b = role(
            "b",
            &[("to-a", "true")],
            vec![rule("stale", "b")],
            Some("to-b"),
        );
        let eff = aggregate_cluster_roles(&[a.clone(), b.clone(), leaf.clone()]);
        assert_eq!(
            eff[0],
            vec![rule("get", "pods")],
            "stale stored rules never survive"
        );
        assert_eq!(eff[1], vec![rule("get", "pods")]);
        assert_eq!(eff[2], vec![rule("get", "pods")]);
        // Unrelated roles and input order do not change the result.
        let mut more = vec![leaf, b, a];
        for i in 0..50 {
            more.push(role(
                &format!("noise-{i}"),
                &[],
                vec![rule("get", "x")],
                None,
            ));
        }
        let eff2 = aggregate_cluster_roles(&more);
        assert_eq!(eff2[2], eff[0]);
        assert_eq!(eff2[1], eff[1]);
    }

    /// RB2: one controller step uses the candidates' STORED rules in
    /// selector-then-name order with semantic dedupe, and converges to the
    /// authorizer's view when re-run until quiescent (upstream re-enqueue).
    #[test]
    fn controller_step_matches_upstream_and_converges() {
        let mut roles = vec![
            role("admin", &[], vec![], Some("to-admin")),
            role("edit", &[("to-admin", "true")], vec![], Some("to-edit")),
            role("view", &[("to-edit", "true")], vec![], Some("to-view")),
            role(
                "z-view-rules",
                &[("to-view", "true")],
                vec![rule("get", "pods"), rule("get", "pods")],
                None,
            ),
            role(
                "a-edit-rules",
                &[("to-edit", "true")],
                vec![rule("create", "pods"), rule("get", "pods")],
                None,
            ),
            role("plain", &[], vec![rule("get", "x")], None),
        ];
        roles[0].rules = None;
        assert_eq!(
            sync_cluster_role(&roles, &roles[5]),
            AggregationSync::NotAggregated
        );
        // view: only the leaf, deduplicated.
        assert_eq!(
            sync_cluster_role(&roles, &roles[2]),
            AggregationSync::Apply(vec![rule("get", "pods")])
        );
        // edit from STORED view rules (still empty): only a-edit-rules.
        assert_eq!(
            sync_cluster_role(&roles, &roles[1]),
            AggregationSync::Apply(vec![rule("create", "pods"), rule("get", "pods")])
        );
        // Drive to quiescence like the re-enqueueing controller.
        for _ in 0..8 {
            let snapshot = roles.clone();
            for r in &mut roles {
                if let AggregationSync::Apply(new) = sync_cluster_role(&snapshot, r) {
                    r.rules = Some(new);
                }
            }
        }
        let converged = aggregate_cluster_roles(&roles);
        for (r, eff) in roles.iter().zip(&converged) {
            assert_eq!(
                sync_cluster_role(&roles, r),
                if r.aggregation_rule.is_some() {
                    AggregationSync::UpToDate
                } else {
                    AggregationSync::NotAggregated
                }
            );
            assert!(rules_semantic_eq(
                r.rules.as_deref().unwrap_or_default(),
                eff
            ));
        }
        // An empty aggregate equals `rules: null` (no write).
        let lonely = role("lonely", &[], vec![], Some("nobody"));
        let mut lonely_nil = lonely.clone();
        lonely_nil.rules = None;
        assert_eq!(
            sync_cluster_role(core::slice::from_ref(&lonely), &lonely_nil),
            AggregationSync::UpToDate
        );
        // A newly labelled role is picked up on the next step.
        roles.push(role(
            "widgets-view",
            &[("to-view", "true")],
            vec![rule("get", "widgets")],
            None,
        ));
        assert_eq!(
            sync_cluster_role(&roles, &roles[2]),
            AggregationSync::Apply(vec![rule("get", "widgets"), rule("get", "pods")])
        );
    }

    #[test]
    fn controller_step_invalid_selector_writes_nothing() {
        let mut bad = role("bad", &[], vec![rule("get", "kept")], Some("x"));
        if let Some(agg) = bad.aggregation_rule.as_mut() {
            agg.cluster_role_selectors[0].match_expressions.push(
                rk_api_meta::LabelSelectorRequirement {
                    key: "k".into(),
                    operator: "Bogus".into(),
                    values: vec![],
                },
            );
        }
        assert!(
            matches!(
                sync_cluster_role(&[bad.clone()], &bad),
                AggregationSync::InvalidSelector(msg) if !msg.is_empty()
            ),
            "invalid selector must return an error message"
        );
    }

    #[test]
    fn nil_and_empty_verbs_are_semantically_equal() {
        let a = PolicyRule {
            verbs: None,
            ..PolicyRule::default()
        };
        let b = PolicyRule {
            verbs: Some(vec![]),
            ..PolicyRule::default()
        };
        assert!(semantic_rule_eq(&a, &b));
    }
}
