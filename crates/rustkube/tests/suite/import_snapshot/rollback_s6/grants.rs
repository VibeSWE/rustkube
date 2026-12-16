use super::*;
use rustkube_server_single::control_plane_rbac::ClusterRole;

const VIEW: &str = "/registry/clusterroles/view";
const LEAF: &str = "/registry/clusterroles/window-reader";

fn roles() -> (ClusterRole, ClusterRole) {
    let mut stock = control_plane_rbac();
    let mut view = stock.cluster_roles.remove("view").unwrap();
    UID.clone_into(&mut view.metadata.uid);
    let mut leaf = stock
        .cluster_roles
        .remove("system:aggregate-to-view")
        .unwrap();
    "window-reader".clone_into(&mut leaf.metadata.name);
    "77000000-0000-4000-8000-000000000002".clone_into(&mut leaf.metadata.uid);
    leaf.metadata
        .labels
        .as_mut()
        .unwrap()
        .remove("kubernetes.io/bootstrapping");
    (view, leaf)
}

#[test]
fn converged_generated_view_keeps_its_window_contributor() {
    let (mut view, leaf) = roles();
    let rules = rk_controller_manager::clusterroleaggregation::rules_to_write(
        &[view.clone(), leaf.clone()],
        "view",
    )
    .unwrap();
    assert!(!rules.is_empty());
    view.rules = Some(rules);
    let seed = "/registry/configmaps/default/seed";
    let out = rollback(
        "converged-view",
        &[(seed, pb(cm(seed)))],
        &[(LEAF, pb(leaf.clone())), (VIEW, pb(view.clone()))],
        false,
    );
    assert!(value(&out, VIEW).is_none());
    let back = ClusterRole::decode_from_storage(
        &value(&out, LEAF).unwrap(),
        &rk_wire::DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(back.metadata.uid, leaf.metadata.uid);
    assert_eq!(back.rules, leaf.rules);
    view.aggregation_rule = None;
    rollback(
        "changed-view-selector",
        &[(seed, pb(cm(seed)))],
        &[(LEAF, pb(leaf)), (VIEW, pb(view))],
        true,
    );
}

#[test]
fn unexplained_baseline_view_rules_refuse() {
    let (mut view, leaf) = roles();
    let base = pb(view.clone());
    view.rules = leaf.rules;
    rollback(
        "unexplained-view",
        &[(VIEW, base)],
        &[(VIEW, pb(view))],
        true,
    );
}

#[test]
fn second_node_user_is_not_a_bootstrap_change() {
    let node = "/registry/clusterrolebindings/system:node";
    let mut binding = control_plane_rbac()
        .cluster_role_bindings
        .remove("system:node")
        .unwrap();
    binding.metadata.uid = UID.to_owned();
    let user = |name: &str| Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "User".to_owned(),
        name: format!("system:node:{name}"),
        namespace: String::new(),
    };
    binding.subjects = vec![user("worker-a")];
    let base = pb(binding.clone());
    binding.subjects.push(user("worker-b"));
    rollback(
        "second-node-user",
        &[(node, base)],
        &[(node, pb(binding))],
        true,
    );
}

#[test]
fn unproven_zero_to_one_node_user_is_refused() {
    let node = "/registry/clusterrolebindings/system:node";
    let mut binding = control_plane_rbac()
        .cluster_role_bindings
        .remove("system:node")
        .unwrap();
    binding.metadata.uid = UID.to_owned();
    binding.subjects = vec![Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "Group".to_owned(),
        name: "system:nodes".to_owned(),
        namespace: String::new(),
    }];
    let base = pb(binding.clone());
    binding.subjects.push(Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "User".to_owned(),
        name: "system:node:node-b".to_owned(),
        namespace: String::new(),
    });
    rollback(
        "unproven-zero-to-one-node-user",
        &[(node, base)],
        &[(node, pb(binding))],
        true,
    );
}

#[test]
fn proven_node_binding_roundtrip_reorder_and_reimport() {
    use rk_apiserver::pipeline::publication::{NODE_BINDING_KEY, record_node_binding};
    use rustkube_server_single::control_plane_rbac::ClusterRoleBinding;

    let node = "/registry/clusterrolebindings/system:node";
    let seed = "/registry/configmaps/default/seed";
    let user = |name: &str| Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "User".to_owned(),
        name: format!("system:node:{name}"),
        namespace: String::new(),
    };
    let group = |name: &str| Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "Group".to_owned(),
        name: name.to_owned(),
        namespace: String::new(),
    };
    let mut stock = control_plane_rbac()
        .cluster_role_bindings
        .remove("system:node")
        .unwrap();
    stock.metadata.uid = UID.to_owned();

    // Proven zero-to-one restores baseline and never leaks private receipt to K3s.
    let mut base = stock.clone();
    base.subjects = vec![group("system:nodes")];
    let mut live_a = base.clone();
    live_a.subjects.push(user("node-a"));
    let proof_a = record_node_binding(Some(&base), &live_a, None);
    let out = rollback(
        "proven-zero-to-one-node",
        &[(node, pb(base.clone()))],
        &[
            (node, pb(live_a.clone())),
            (NODE_BINDING_KEY, proof_a.clone()),
        ],
        false,
    );
    let got = ClusterRoleBinding::decode_from_storage(
        &value(&out, node).unwrap(),
        &rk_wire::DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(got.metadata.uid, base.metadata.uid);
    assert_eq!(got.subjects, base.subjects);
    assert!(value(&out, NODE_BINDING_KEY).is_none());

    // Operator replacement against node-a's receipt refuses.
    let mut live_b = base.clone();
    live_b.subjects.push(user("node-b"));
    rollback(
        "node-replacement-mismatch",
        &[(node, pb(base))],
        &[(node, pb(live_b)), (NODE_BINDING_KEY, proof_a)],
        true,
    );

    // Proven writer reorder ([node-a, ops] -> [ops, node-a]) restores original order.
    let mut reorder_base = stock.clone();
    reorder_base.subjects = vec![user("node-a"), group("ops")];
    let mut reordered = stock.clone();
    reordered.subjects = vec![group("ops"), user("node-a")];
    let out = rollback(
        "proven-node-reorder",
        &[(node, pb(reorder_base.clone()))],
        &[
            (node, pb(reordered.clone())),
            (
                NODE_BINDING_KEY,
                record_node_binding(Some(&reorder_base), &reordered, None),
            ),
        ],
        false,
    );
    let got = ClusterRoleBinding::decode_from_storage(
        &value(&out, node).unwrap(),
        &rk_wire::DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(got.subjects, reorder_base.subjects);

    // Unproven generated binding is refused (no guess drop of old unproven grant).
    let mut generated = stock;
    generated.subjects = vec![user("node-a")];
    rollback(
        "unproven-generated-node",
        &[(seed, pb(cm(seed)))],
        &[(node, pb(generated.clone()))],
        true,
    );

    // RustKube re-import carries NODE_BINDING_KEY without altering baseline count
    // and never exports it to K3s.
    let gen_proof = record_node_binding(None, &generated, None);
    let input = [
        (
            BASELINE_COMPLETE_KEY,
            b"rustkube.io/import-baseline/v2/0".to_vec(),
        ),
        (NODE_BINDING_KEY, gen_proof),
        (node, pb(generated)),
        (seed, pb(cm(seed))),
    ];
    let out = rollback("reimport-node-binding-proof", &input, &[], false);
    assert!(value(&out, seed).is_some());
    assert!(value(&out, node).is_none());
    assert!(value(&out, NODE_BINDING_KEY).is_none());
}

#[test]
fn missing_history_summary_does_not_claim_dropped_grants() {
    let mut role = control_plane_rbac()
        .cluster_roles
        .remove("cluster-admin")
        .unwrap();
    role.metadata.uid = UID.to_owned();
    role.metadata.labels = None;
    let seed = "/registry/configmaps/default/seed";
    let out = rollback(
        "missing-summary",
        &[(seed, pb(cm(seed)))],
        &[(BASELINE_COMPLETE_KEY, Vec::new()), (ROLE, pb(role))],
        false,
    );
    assert!(value(&out, ROLE).is_some());
    let snap = out.with_file_name("window.rksnap");
    let args = [
        "migrate",
        "export-snapshot",
        s(&snap),
        "--fence-rev",
        "1",
        "--out",
        s(&out),
        "--force",
        "--target-provider",
        "identity",
    ];
    let t = cli(&args);
    assert_eq!(t.code, 0, "{t:?}");
    assert!(
        !t.stdout.contains("grants left out"),
        "text claims unlabelled grant was dropped"
    );
    assert!(
        t.stdout.contains("history unavailable") && t.stdout.contains("0 dropped"),
        "{t:?}"
    );
    let mut json = args.to_vec();
    json.extend(["-o", "json"]);
    let j = cli(&json);
    assert_eq!(j.code, 0, "{j:?}");
    let v: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
    assert_eq!(v["import_baseline"], false);
    assert_eq!(v["residue_dropped"], serde_json::json!([]));
    assert_eq!(v["rbac_kept_unlabelled"], serde_json::json!([ROLE]));
}

#[test]
fn baseline_view_reverses_expansion_with_operator_contributor_intact() {
    let (mut view, leaf) = roles();
    let original = view.clone();
    view.rules.clone_from(&leaf.rules);
    let out = rollback(
        "view-restored",
        &[(VIEW, pb(original.clone()))],
        &[(LEAF, pb(leaf.clone())), (VIEW, pb(view.clone()))],
        false,
    );
    let read = |key| {
        ClusterRole::decode_from_storage(
            &value(&out, key).unwrap(),
            &rk_wire::DecodeOptions::default(),
        )
        .unwrap()
    };
    let back = read(VIEW);
    assert_eq!(back.metadata.uid, original.metadata.uid);
    assert_eq!(back.aggregation_rule, original.aggregation_rule);
    assert!(back.rules.unwrap_or_default().is_empty());
    assert_eq!(read(LEAF).rules, leaf.rules);
    view.rules.as_mut().unwrap().pop();
    rollback(
        "view-extra",
        &[(VIEW, pb(original))],
        &[(LEAF, pb(leaf)), (VIEW, pb(view))],
        true,
    );
}
