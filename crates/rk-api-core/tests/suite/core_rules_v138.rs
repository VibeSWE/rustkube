//! Rules of the smaller core kinds that Kubernetes v1.38 changed:
//! `ValidateNodeUpdate`, `Validate_NodePodPreemptionPolicy`,
//! `ValidateSecret`, `ValidateSecretUpdate` and `content.IsLabelKey`.

use rk_api_core::core_v1::{Node, NodePodPreemptionPolicy, Secret, Toleration};
use rk_api_core::validation::{
    ErrorList, FieldPath, validate_node, validate_node_update, validate_secret,
    validate_secret_update, validate_tolerations,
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

/// `ValidateSecret` decodes docker config payloads with Go's `json.Unmarshal`
/// into a `map[string]interface{}`.
#[test]
fn docker_config_payload_is_decoded_like_go() {
    const NOT_A_MAP: &str = "into Go value of type map[string]interface {}";
    let not_a_map = |kind: &str| Some(format!("json: cannot unmarshal {kind} {NOT_A_MAP}"));
    let syntax = |detail: &str| Some(detail.to_owned());
    let cases: [(&[u8], Option<String>); 14] = [
        (b"{}", None),
        (b" null ", None),
        (b"{\"note\":\"\xff\"}", None),
        (b"", syntax("unexpected end of JSON input")),
        (b"{\"auths\":", syntax("unexpected end of JSON input")),
        (
            b"{\"auths\" 1}",
            syntax("invalid character '1' after object key"),
        ),
        (
            b"{\"auths\":{},}",
            syntax("invalid character '}' looking for beginning of object key string"),
        ),
        (
            b"{} x",
            syntax("invalid character 'x' after top-level value"),
        ),
        (
            b"[1,]",
            syntax("invalid character ']' looking for beginning of value"),
        ),
        (b"[1e400]", not_a_map("array")),
        (b"1e400", not_a_map("number")),
        (b"\"a\"", not_a_map("string")),
        (b"true", not_a_map("bool")),
        (b"-1", not_a_map("number")),
    ];
    for (type_, key) in [
        ("kubernetes.io/dockercfg", ".dockercfg"),
        ("kubernetes.io/dockerconfigjson", ".dockerconfigjson"),
    ] {
        let check = |payload: &[u8]| {
            let mut s = Secret::default();
            "s".clone_into(&mut s.metadata.name);
            "default".clone_into(&mut s.metadata.namespace);
            type_.clone_into(&mut s.type_);
            s.data = Some([(key.to_owned(), Some(payload.to_vec()))].into());
            msgs(&validate_secret(&s))
        };
        for (payload, want) in &cases {
            let want: Vec<String> = want
                .iter()
                .map(|d| format!("data[{key}]: Invalid value: \"<secret contents redacted>\": {d}"))
                .collect();
            assert_eq!(check(payload), want, "{}", payload.escape_ascii());
        }
        // Well-formed, but the number does not fit a `float64`.
        let overflow = check(b"{\"n\":1e400}");
        assert_eq!(overflow.len(), 1);
        assert!(!overflow[0].contains("1e400"));
    }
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

#[test]
fn toleration_errors_report_the_value_and_join_label_failures() {
    let mut t = Toleration {
        key: "role".into(),
        operator: "Exists".into(),
        value: "worker".into(),
        effect: "NoExecute".into(),
        toleration_seconds: Some(3),
    };
    let path = FieldPath::new("tolerations");
    assert_eq!(
        msgs(&validate_tolerations(std::slice::from_ref(&t), &path)),
        [
            r#"tolerations[0].operator: Invalid value: "worker": value must be empty when `operator` is 'Exists'"#
        ]
    );
    t.operator = "Equal".into();
    t.value = "!".repeat(64);
    let errors = msgs(&validate_tolerations(&[t], &path));
    assert_eq!(errors.len(), 1);
    assert!(
        errors.first().unwrap().contains("63 characters;"),
        "{errors:?}"
    );
}

#[test]
fn duplicate_node_taint_reports_internal_json() {
    let mut n = node(&[], &[]);
    let taint = rk_api_core::Taint {
        key: "role".into(),
        value: "worker".into(),
        effect: "NoExecute".into(),
        time_added: None,
    };
    n.spec.taints = vec![taint; 2];
    for (time, value) in [
        (None, "null"),
        (
            Some(rk_api_meta::Time::from_unix(1, 0)),
            r#""1970-01-01T00:00:01Z""#,
        ),
    ] {
        n.spec.taints.last_mut().unwrap().time_added = time;
        let errors = msgs(&validate_node(&n));
        assert!(errors.contains(&format!(r#"metadata.taints[1]: Duplicate value: {{"Key":"role","Value":"worker","Effect":"NoExecute","TimeAdded":{value}}}: taints must be unique by key and effect pair"#)), "{errors:?}");
    }
}

#[test]
fn disabled_comparison_operators_have_distinct_supported_values() {
    let path = FieldPath::new("tolerations");
    for (op, extra) in [
        ("Lt", r#", "Lt", "Gt""#),
        ("Gt", r#", "Lt", "Gt""#),
        ("Other", ""),
    ] {
        let t = Toleration {
            key: "role".into(),
            operator: op.into(),
            value: "1".into(),
            ..Default::default()
        };
        assert_eq!(
            msgs(&validate_tolerations(&[t], &path)),
            [format!(
                r#"tolerations[0].operator: Unsupported value: "{op}": supported values: "Equal", "Exists"{extra}"#
            )]
        );
    }
}

#[test]
fn node_declared_feature_syntax_length_and_order() {
    let mut n = node(&[], &[]);
    for name in ["A", "A1/B2/c3", &"X".repeat(253)] {
        n.status.declared_features = vec![name.into()];
        assert!(validate_node(&n).is_empty(), "{name}");
    }
    for name in ["", "lower", "1A", "A/", "A//B", "A/2B", "A_B", "A/é"] {
        n.status.declared_features = vec![name.into()];
        let errors = msgs(&validate_node(&n));
        assert_eq!(errors.len(), 1, "{name:?}");
        assert!(
            errors[0].contains("must start with an UpperCamelCase segment"),
            "{errors:?}"
        );
    }
    n.status.declared_features = vec!["X".repeat(254)];
    assert!(msgs(&validate_node(&n))[0].ends_with("must be no more than 253 characters"));
    n.status.declared_features = vec!["B".into(), "A".into(), "A".into()];
    assert_eq!(
        msgs(&validate_node(&n)),
        [
            r#"status.declaredFeatures[1]: Invalid value: "A": list must be sorted alphabetically"#,
            r#"status.declaredFeatures[2]: Duplicate value: "A""#,
        ]
    );
}

#[test]
fn node_status_update_uses_only_the_update_validation_pass() {
    use rk_api_core::validation::validate_node_status_update;
    let old = node(&[], &[]);
    let mut n = old.clone();
    n.status.node_info.swap = Some(Box::new(rk_api_core::core_v1::NodeSwapStatus {
        capacity: Some(0),
    }));
    assert_eq!(
        msgs(&validate_node(&n)),
        ["metadata.nodeSwapStatus.capacity: Invalid value: 0: must be greater than zero"]
    );
    assert!(validate_node_status_update(&n, &old).is_empty());
    n.status.allocatable = Some(
        [(
            "pods".into(),
            rk_api_meta::Quantity::parse("1500m").unwrap(),
        )]
        .into(),
    );
    assert_eq!(
        msgs(&validate_node_status_update(&n, &old)),
        [r#"status.allocatable.pods: Invalid value: "1500m": must be an integer"#]
    );
}
