//! `proptest` invariants of `aggregationRule` resolution.

use proptest::prelude::*;
use proptest::sample::select;
use rk_api_rbac::ClusterRole;
use rk_authz::aggregation::{aggregate_cluster_roles, semantic_rule_eq};

use crate::{aggregated_role, cluster_role, rule};

const LABELS: &[&str] = &["a", "b", "c"];
const VERBS: &[&str] = &["get", "list", "create"];
const RESOURCES: &[&str] = &["pods", "secrets", "nodes"];

fn arb_roles() -> impl Strategy<Value = Vec<ClusterRole>> {
    prop::collection::vec(
        (
            prop::option::of(select(LABELS)),
            prop::option::weighted(0.4, select(LABELS)),
            prop::collection::vec((select(VERBS), select(RESOURCES)), 0..3),
        ),
        1..8,
    )
    .prop_map(|specs| {
        specs
            .into_iter()
            .enumerate()
            .map(|(i, (label, selects, rules))| {
                let name = format!("role-{i}");
                let labels: Vec<(&str, &str)> = label.map(|l| (l, "true")).into_iter().collect();
                let rules = rules
                    .into_iter()
                    .map(|(v, r)| rule(&[v], &[""], &[r]))
                    .collect();
                match selects {
                    Some(sel) => {
                        let mut cr = aggregated_role(&name, &[(sel, "true")]);
                        cr.metadata.labels =
                            cluster_role(&name, &labels, Vec::new()).metadata.labels;
                        cr.rules = Some(rules);
                        cr
                    }
                    None => cluster_role(&name, &labels, rules),
                }
            })
            .collect()
    })
}

fn label_of(cr: &ClusterRole, key: &str) -> bool {
    cr.metadata
        .labels
        .as_ref()
        .is_some_and(|l| l.get(key).is_some_and(|v| v == "true"))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn aggregation_is_deduplicated_sourced_and_order_independent(roles in arb_roles(), rot in 0usize..8) {
        let eff = aggregate_cluster_roles(&roles);
        prop_assert_eq!(eff.len(), roles.len());
        for (i, cr) in roles.iter().enumerate() {
            let Some(agg) = cr.aggregation_rule.as_ref() else {
                prop_assert_eq!(&eff[i], cr.rules.as_ref().unwrap());
                continue;
            };
            let key = agg.cluster_role_selectors[0].match_labels.as_ref().unwrap().keys().next().unwrap().clone();
            for (a, x) in eff[i].iter().enumerate() {
                prop_assert!(!eff[i][..a].iter().any(|y| semantic_rule_eq(x, y)), "duplicate rule");
                let sourced = roles.iter().enumerate().any(|(j, other)| {
                    j != i && label_of(other, &key) && eff[j].iter().any(|y| semantic_rule_eq(x, y))
                });
                prop_assert!(sourced, "rule not sourced from a matching role");
            }
            // Every rule of a matching non-aggregated role is included.
            for (j, other) in roles.iter().enumerate() {
                if j != i && other.aggregation_rule.is_none() && label_of(other, &key) {
                    for y in other.rules.as_ref().unwrap() {
                        prop_assert!(eff[i].iter().any(|x| semantic_rule_eq(x, y)));
                    }
                }
            }
        }
        // Input order does not matter (names are unique).
        let mut rotated = roles.clone();
        let n = rotated.len();
        rotated.rotate_left(rot % n);
        let eff_rot = aggregate_cluster_roles(&rotated);
        for (k, cr) in rotated.iter().enumerate() {
            let i = roles.iter().position(|r| r.metadata.name == cr.metadata.name).unwrap();
            prop_assert_eq!(&eff_rot[k], &eff[i]);
        }
    }
}
