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

use std::borrow::{Borrow, Cow};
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
fn candidates<R: Borrow<ClusterRole>>(
    roles: &[R],
    by_name: &[usize],
    target: usize,
) -> Option<Vec<usize>> {
    let role = roles.get(target)?.borrow();
    let rule = role.aggregation_rule.as_ref()?;
    let mut out = Vec::new();
    for selector in &rule.cluster_role_selectors {
        for &j in by_name {
            let Some(candidate) = roles.get(j).map(Borrow::borrow) else {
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
fn expand<R: Borrow<ClusterRole>>(
    roles: &[R],
    graph: &[Option<Vec<usize>>],
    root: usize,
) -> Vec<PolicyRule> {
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
        for r in leaf_rules(roles.get(j).map(Borrow::borrow)) {
            if seen.insert(semantic_key(r)) {
                out.push(r.clone());
            }
        }
    }
    out
}

/// Effective rules of every `ClusterRole` (index-aligned with `roles`),
/// borrowing leaf rule slices without cloning and only materialising owned
/// `Vec<PolicyRule>`s for roles with a valid `aggregationRule`.
pub(crate) fn effective_cluster_role_rules<R: Borrow<ClusterRole>>(
    roles: &[R],
) -> Vec<Cow<'_, [PolicyRule]>> {
    let mut order: Vec<(&str, usize)> = roles
        .iter()
        .enumerate()
        .map(|(i, r)| (r.borrow().metadata.name.as_str(), i))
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
            Some(Some(_)) => Cow::Owned(expand(roles, &graph, i)),
            _ => Cow::Borrowed(leaf_rules(Some(role.borrow()))),
        })
        .collect()
}

/// Effective rules of every `ClusterRole` (index-aligned with `roles`):
/// stored rules for plain roles (and aggregated roles with an unparsable
/// selector), aggregated rules for roles with an `aggregationRule`.
#[must_use]
pub fn aggregate_cluster_roles(roles: &[ClusterRole]) -> Vec<Vec<PolicyRule>> {
    effective_cluster_role_rules(roles)
        .into_iter()
        .map(Cow::into_owned)
        .collect()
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
