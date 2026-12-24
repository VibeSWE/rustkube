//! Rules of the smaller core kinds that Kubernetes v1.38 changed:
//! `ValidateNodeUpdate`, `Validate_NodePodPreemptionPolicy`,
//! `ValidateSecretUpdate` and `content.IsLabelKey`.

use rk_api_core::core_v1::{Node, NodePodPreemptionPolicy, Secret, Toleration};
use rk_api_core::validation::{
    ErrorList, FieldPath, validate_node, validate_node_update, validate_secret_update,
    validate_tolerations,
};

fn msgs(errs: &ErrorList) -> Vec<String> {
    errs.iter().map(ToString::to_string).collect()
}

fn node(pod_cidrs: &[&str], conditions: &[&str]) -> Node {
    let mut n = Node::default();
    "n1".clone_into(&mut n.metadata.name);
    "1".clone_into(&mut n.metadata.resource_version);
    n.spec.pod_cidrs = pod_cidrs.iter().map(|c| (*c).to_owned()).collect();
    n.spec.pod_preemption_policy = Some(Box::new(NodePodPreemptionPolicy {
        disable_resize_preemption: conditions.iter().map(|c| (*c).to_owned()).collect(),
    }));
    n
}

/// `TestValidateNodeUpdate`, the `podCIDRs` cases.
#[test]
fn node_pod_cidrs_are_set_once() {
    const CHANGED: &str =
        "spec.podCIDRs: Forbidden: node updates may not change podCIDR except from \"\" to valid";
    const CLEARED: &str = "spec.podCIDRs: Invalid value: null: field cannot be cleared once set";
    let dual: &[&str] = &["192.0.2.0/24", "2000::/10"];
    for (case, old, new, want) in [
        ("assigned", &[][..], dual, None),
        ("kept", dual, dual, None),
        ("cleared", dual, &[], Some(CLEARED)),
        ("shortened", dual, &["192.0.2.0/24"], Some(CHANGED)),
        (
            "reordered, reported once",
            dual,
            &["2000::/10", "192.0.2.0/24"],
            Some(CHANGED),
        ),
    ] {
        let errs = validate_node_update(&node(new, &[]), &node(old, &[]));
        let want: Vec<&str> = want.into_iter().collect();
        assert_eq!(msgs(&errs), want, "{case}");
    }
}

#[test]
fn node_pod_preemption_policy() {
    const PATH: &str = "spec.podPreemptionPolicy.disableResizePreemption";
    let ok = node(&[], &["Reason", "example.com/Reason"]);
    assert_eq!(msgs(&validate_node(&ok)), Vec::<String>::new());

    let bad = node(&[], &["-bad", "same", "same"]);
    let got = msgs(&validate_node(&bad));
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(
        got[0].starts_with(&format!(
            "{PATH}[0]: Invalid value: \"-bad\": name part must consist of"
        )),
        "{got:?}"
    );
    assert_eq!(got[1], format!("{PATH}[2]: Duplicate value: \"same\""));
    assert_eq!(
        msgs(&validate_node_update(&bad, &bad)),
        Vec::<String>::new(),
        "unchanged data is not validated again"
    );

    let many: Vec<String> = (0..21).map(|i| format!("r{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        msgs(&validate_node(&node(&[], &many))),
        [format!("{PATH}: Too many: 21: must have at most 20 items")]
    );
    assert_eq!(
        msgs(&validate_node(&node(&[], &many[1..]))),
        Vec::<String>::new()
    );
}

/// `Secret.type` is `+k8s:beta(since: "1.38")=+k8s:immutable`.
#[test]
fn secret_type_change_reports_no_value() {
    let secret = |type_: &str| {
        let mut s = Secret::default();
        s.metadata.name = "s".to_owned();
        s.metadata.namespace = "default".to_owned();
        s.metadata.resource_version = "1".to_owned();
        s.type_ = type_.to_owned();
        s
    };
    assert_eq!(
        msgs(&validate_secret_update(
            &secret("example.com/a"),
            &secret("Opaque")
        )),
        ["type: Invalid value: null: field is immutable"]
    );
}

#[test]
fn toleration_key_is_a_label_key() {
    let toleration = Toleration {
        key: "a/b/c".to_owned(),
        operator: "Exists".to_owned(),
        ..Toleration::default()
    };
    let errs = validate_tolerations(&[toleration], &FieldPath::new("spec").child("tolerations"));
    assert_eq!(
        msgs(&errs),
        [
            "spec.tolerations[0].key: Invalid value: \"a/b/c\": a valid label key must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or '123-abc', regex used for validation is '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]') with an optional DNS subdomain prefix and '/' (e.g. 'example.com/MyName')"
        ]
    );
}
