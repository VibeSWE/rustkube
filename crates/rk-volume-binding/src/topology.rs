//! Node topology matching: PV `nodeAffinity` (`corev1.MatchNodeSelectorTerms`)
//! and `StorageClass.allowedTopologies` (`MatchTopologySelectorTerms`).

use std::collections::BTreeMap;

use rk_api_core::core_v1::{NodeSelectorRequirement, NodeSelectorTerm};
use rk_api_core::{NodeSelector, PersistentVolume, TopologySelectorTerm};

fn requirement_matches(r: &NodeSelectorRequirement, value: Option<&str>) -> bool {
    match r.operator.as_str() {
        "In" => value.is_some_and(|v| r.values.iter().any(|x| x == v)),
        "NotIn" => value.is_none_or(|v| r.values.iter().all(|x| x != v)),
        "Exists" => value.is_some(),
        "DoesNotExist" => value.is_none(),
        op @ ("Gt" | "Lt") => {
            let [operand] = r.values.as_slice() else {
                return false;
            };
            let (Some(v), Ok(want)) = (value, operand.parse::<i64>()) else {
                return false;
            };
            v.parse::<i64>()
                .is_ok_and(|have| if op == "Gt" { have > want } else { have < want })
        }
        _ => false,
    }
}

fn term_matches(t: &NodeSelectorTerm, labels: &BTreeMap<String, String>, name: &str) -> bool {
    if t.match_expressions.is_empty() && t.match_fields.is_empty() {
        // An empty term matches no objects.
        return false;
    }
    t.match_expressions
        .iter()
        .all(|r| requirement_matches(r, labels.get(&r.key).map(String::as_str)))
        && t.match_fields.iter().all(|r| {
            let v = (r.key == "metadata.name").then_some(name);
            requirement_matches(r, v)
        })
}

/// `MatchNodeSelectorTerms`: the terms are ORed, requirements within a term
/// ANDed; a selector without terms matches nothing.
#[must_use]
pub fn node_selector_matches(
    sel: &NodeSelector,
    labels: &BTreeMap<String, String>,
    node_name: &str,
) -> bool {
    sel.node_selector_terms
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|t| term_matches(t, labels, node_name))
}

const LABEL_TOPOLOGY_ZONE: &str = "topology.kubernetes.io/zone";
const LABEL_BETA_ZONE: &str = "failure-domain.beta.kubernetes.io/zone";
const LABEL_TOPOLOGY_REGION: &str = "topology.kubernetes.io/region";
const LABEL_BETA_REGION: &str = "failure-domain.beta.kubernetes.io/region";

/// Checks legacy PV zone/region labels (`VolumeZone` plugin) against node
/// labels. Supports multi-zone PV label values separated by `"__"` (upstream
/// `volumehelpers.LabelZonesToSet`).
fn pv_legacy_zone_region_matches(
    pv_labels: &BTreeMap<String, String>,
    node_labels: &BTreeMap<String, String>,
) -> bool {
    for (ga, beta) in [
        (LABEL_TOPOLOGY_ZONE, LABEL_BETA_ZONE),
        (LABEL_TOPOLOGY_REGION, LABEL_BETA_REGION),
    ] {
        let pv_val = pv_labels.get(ga).or_else(|| pv_labels.get(beta));
        let Some(pv_val) = pv_val else {
            continue;
        };
        if pv_val.is_empty() {
            continue;
        }
        let node_val = node_labels.get(ga).or_else(|| node_labels.get(beta));
        let Some(node_val) = node_val else {
            return false;
        };
        if !pv_val.split("__").any(|allowed| allowed == node_val) {
            return false;
        }
    }
    true
}

/// `CheckNodeAffinity(pv, nodeLabels)` + legacy `VolumeZone` label check: no
/// `nodeAffinity` (or no `required`) and no zone/region PV labels matches every
/// node.
#[must_use]
pub fn pv_node_affinity_matches(
    pv: &PersistentVolume,
    labels: &BTreeMap<String, String>,
    node_name: &str,
) -> bool {
    let affinity_ok = pv
        .spec
        .node_affinity
        .as_deref()
        .and_then(|a| a.required.as_deref())
        .is_none_or(|r| node_selector_matches(r, labels, node_name));
    if !affinity_ok {
        return false;
    }
    pv.metadata
        .labels
        .as_ref()
        .is_none_or(|pv_labels| pv_legacy_zone_region_matches(pv_labels, labels))
}

/// `MatchTopologySelectorTerms`: no terms match everything; otherwise some
/// **non-empty** term must have every `matchLabelExpressions` key present
/// with an allowed value. An empty term (`allowedTopologies: [{}]`) matches
/// nothing (like an empty `NodeSelectorTerm`), so it can never admit every
/// node.
#[must_use]
pub fn topology_terms_match(
    terms: &[TopologySelectorTerm],
    labels: &BTreeMap<String, String>,
) -> bool {
    if terms.is_empty() {
        return true;
    }
    terms
        .iter()
        .filter(|t| !t.match_label_expressions.is_empty())
        .any(|t| {
            t.match_label_expressions.iter().all(|r| {
                labels.get(&r.key).is_some_and(|v| {
                    r.values
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|x| x == v)
                })
            })
        })
}
