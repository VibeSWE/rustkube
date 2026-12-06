//! Strategy warnings shared across API groups: ports of
//! `k8s.io/kubernetes/pkg/api/node/util.go` (Kubernetes v1.37.3).
//!
//! A warning never rejects a request; the API server returns it in the
//! `Warning` response header of a successful (or dry-run) write.

use rk_api_meta::generated::meta_v1::LabelSelector;
use rk_api_meta::validation::FieldPath;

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
        "use \"node-role.kubernetes.io/control-plane\" instead",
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
    }
}
