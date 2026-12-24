//! Strategy warnings shared across API groups: ports of
//! `k8s.io/kubernetes/pkg/api/node/util.go` (Kubernetes v1.38).
//!
//! A warning never rejects a request; the API server returns it in the
//! `Warning` response header of a successful (or dry-run) write.

use rk_api_meta::generated::meta_v1::LabelSelector;
use rk_api_meta::validation::{FieldPath, is_valid_label_value};

use crate::core_v1::NodeSelectorTerm;

/// `deprecatedNodeLabels`.
const DEPRECATED_NODE_LABELS: [(&str, &str); 8] = [
    (
        "beta.kubernetes.io/arch",
        "deprecated since v1.14; use \"kubernetes.io/arch\" instead",
    ),
    (
        "beta.kubernetes.io/os",
        "deprecated since v1.14; use \"kubernetes.io/os\" instead",
    ),
    (
        "failure-domain.beta.kubernetes.io/region",
        "deprecated since v1.17; use \"topology.kubernetes.io/region\" instead",
    ),
    (
        "failure-domain.beta.kubernetes.io/zone",
        "deprecated since v1.17; use \"topology.kubernetes.io/zone\" instead",
    ),
    (
        "beta.kubernetes.io/instance-type",
        "deprecated since v1.17; use \"node.kubernetes.io/instance-type\" instead",
    ),
    ("app.kubernetes.io/created-by", "deprecated since v1.9"),
    (
        "scheduler.alpha.kubernetes.io/preferAvoidPods",
        "deprecated since v1.22; use Taints and Tolerations instead",
    ),
    (
        "node-role.kubernetes.io/master",
        "deprecated since v1.20; use \"node-role.kubernetes.io/control-plane\" instead",
    ),
];

/// `GetNodeLabelDeprecatedMessage`: the deprecation message of node label
/// `key`, if it is deprecated.
#[must_use]
pub fn deprecated_node_label_message(key: &str) -> Option<&'static str> {
    DEPRECATED_NODE_LABELS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, msg)| *msg)
}

/// `GetWarningsForNodeSelector`: deprecated node labels in the
/// `matchExpressions` keys and `matchLabels` keys of `selector` (map keys in
/// sorted order; upstream iterates a Go map).
#[must_use]
pub fn warnings_for_node_selector(
    selector: Option<&LabelSelector>,
    path: &FieldPath,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(selector) = selector else {
        return warnings;
    };
    let ep = path.child("matchExpressions");
    for (i, expr) in selector.match_expressions.iter().enumerate() {
        if let Some(msg) = deprecated_node_label_message(&expr.key) {
            warnings.push(format!(
                "{}: {} is {msg}",
                ep.index(i).child("key").as_str(),
                expr.key
            ));
        }
    }
    let lp = path.child("matchLabels");
    for label in selector.match_labels.iter().flat_map(|m| m.keys()) {
        if let Some(msg) = deprecated_node_label_message(label) {
            warnings.push(format!("{}.{label}: {msg}", lp.as_str()));
        }
    }
    warnings
}

/// `GetWarningsForNodeSelectorTerm` (`pkg/api/node/util.go:95`): deprecated
/// node labels in `matchExpressions[*].key`, and (when `check_label_value` is
/// `true`, as in preferred node affinity) invalid label values in
/// `matchExpressions[*].values[*]`.
#[must_use]
pub fn warnings_for_node_selector_term(
    term: &NodeSelectorTerm,
    check_label_value: bool,
    path: &FieldPath,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let ep = path.child("matchExpressions");
    for (i, expr) in term.match_expressions.iter().enumerate() {
        let idx = ep.index(i);
        if let Some(msg) = deprecated_node_label_message(&expr.key) {
            warnings.push(format!(
                "{}: {} is {msg}",
                idx.child("key").as_str(),
                expr.key
            ));
        }
        if check_label_value {
            let vp = idx.child("values");
            for (j, value) in expr.values.iter().enumerate() {
                for msg in is_valid_label_value(value) {
                    warnings.push(format!(
                        "{}: {value} is invalid, {msg}",
                        vp.index(j).as_str()
                    ));
                }
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::generated::meta_v1::LabelSelectorRequirement;

    #[test]
    fn node_selector_warnings_match_upstream_text() {
        let sel = LabelSelector {
            match_labels: Some(
                [
                    ("beta.kubernetes.io/os".to_owned(), "linux".to_owned()),
                    ("kubernetes.io/arch".to_owned(), "amd64".to_owned()),
                ]
                .into_iter()
                .collect(),
            ),
            match_expressions: vec![LabelSelectorRequirement {
                key: "failure-domain.beta.kubernetes.io/zone".to_owned(),
                operator: "In".to_owned(),
                values: vec!["a".to_owned()],
            }],
        };
        assert_eq!(
            warnings_for_node_selector(Some(&sel), &FieldPath::new("nodeTopology")),
            [
                "nodeTopology.matchExpressions[0].key: failure-domain.beta.kubernetes.io/zone is deprecated since v1.17; use \"topology.kubernetes.io/zone\" instead",
                "nodeTopology.matchLabels.beta.kubernetes.io/os: deprecated since v1.14; use \"kubernetes.io/os\" instead",
            ]
        );
        assert!(warnings_for_node_selector(None, &FieldPath::new("x")).is_empty());
        assert_eq!(deprecated_node_label_message("kubernetes.io/os"), None);
        assert_eq!(
            deprecated_node_label_message("node-role.kubernetes.io/master"),
            Some("deprecated since v1.20; use \"node-role.kubernetes.io/control-plane\" instead")
        );
    }

    #[test]
    fn node_selector_term_warnings_match_upstream_text() {
        use crate::core_v1::NodeSelectorRequirement;
        let term = NodeSelectorTerm {
            match_expressions: vec![NodeSelectorRequirement {
                key: "beta.kubernetes.io/os".to_owned(),
                operator: "In".to_owned(),
                values: vec!["linux".to_owned(), "bad value!".to_owned()],
            }],
            match_fields: Vec::new(),
        };
        let p = FieldPath::new("spec")
            .child("affinity")
            .child("nodeAffinity")
            .child("requiredDuringSchedulingIgnoredDuringExecution")
            .child("nodeSelectorTerms")
            .index(0);
        assert_eq!(
            warnings_for_node_selector_term(&term, false, &p),
            [
                "spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key: beta.kubernetes.io/os is deprecated since v1.14; use \"kubernetes.io/os\" instead"
            ]
        );
        let pref_warnings = warnings_for_node_selector_term(&term, true, &p);
        assert_eq!(pref_warnings.len(), 2, "{pref_warnings:?}");
        assert!(pref_warnings[1].contains("matchExpressions[0].values[1]: bad value! is invalid"));
    }
}
