use super::*;
use rustkube_server_single::control_plane_rbac::ClusterRole;

const VIEW: &str = "/registry/clusterroles/view";
const LEAF: &str = "/registry/clusterroles/window-reader";

fn roles() -> (ClusterRole, ClusterRole) {
    let mut stock = control_plane_rbac();
    let mut view = stock.cluster_roles.remove("view").unwrap();
    view.metadata.uid = UID.to_owned();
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
