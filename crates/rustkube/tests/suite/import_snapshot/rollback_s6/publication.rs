use super::*;

const NODE: &str = "/registry/configmaps/kube-system/rustkube-node-config";
const SEED: &str = "/registry/configmaps/default/seed";

fn settings() -> ConfigMap {
    let mut object =
        NodeClusterConfig::from_server(&rustkube_server_single::ServerConfig::for_tests("unused"))
            .unwrap()
            .object()
            .0;
    UID.clone_into(&mut object.metadata.uid);
    object
}

#[test]
fn no_op_node_publisher_must_not_undo_binary_deletion() {
    let live = settings();
    let mut old = live.clone();
    old.binary_data = Some([("extra".to_owned(), Some(vec![0, 255]))].into());
    let out = rollback("node-no-op", &[(NODE, pb(old))], &[(NODE, pb(live))], false);
    assert!(
        exported(&out, NODE).binary_data.is_none(),
        "node publisher resurrected deleted binaryData"
    );
}

#[test]
fn canonical_node_settings_do_not_prove_publication() {
    let old = settings();
    let mut edited = old.clone();
    edited
        .data
        .as_mut()
        .unwrap()
        .insert("clusterDomain".to_owned(), "operator.example".to_owned());
    rollback(
        "node-domain-edit",
        &[(NODE, pb(old))],
        &[(NODE, pb(edited.clone()))],
        true,
    );
    rollback(
        "node-new-domain",
        &[(SEED, pb(cm(SEED)))],
        &[(NODE, pb(edited))],
        true,
    );
}

#[test]
fn aggregation_disabled_does_not_own_a_trust_edit() {
    let mut old = cm(EXTENSION_AUTH_KEY);
    let mut data = trust_data();
    let key = "requestheader-allowed-names".to_owned();
    data.insert(key.clone(), r#"["first","second"]"#.to_owned());
    old.data = Some(data.clone());
    let mut edited = old.clone();
    data.insert(key, r#"["first"]"#.to_owned());
    edited.data = Some(data);
    rollback(
        "trust-operator-edit",
        &[(EXTENSION_AUTH_KEY, pb(old))],
        &[(EXTENSION_AUTH_KEY, pb(edited))],
        true,
    );
}

#[test]
fn foreign_namespace_ca_cannot_be_claimed_by_description() {
    let (_, mut foreign) = root_maps();
    foreign.metadata.labels = None;
    foreign.binary_data = None;
    foreign
        .metadata
        .annotations
        .as_mut()
        .unwrap()
        .remove("example.org/owner");
    rollback(
        "foreign-ca",
        &[(SEED, pb(cm(SEED)))],
        &[(ROOT, pb(foreign))],
        true,
    );
}

#[test]
fn foreign_bundle_on_same_uid_must_not_be_reverted() {
    let (source, mut live) = root_maps();
    live.data = Some([("ca.crt".to_owned(), format!("{SOURCE_CA}{WINDOW_CA}"))].into());
    rollback(
        "foreign-ca-bundle",
        &[(ROOT, pb(source))],
        &[(ROOT, pb(live))],
        true,
    );
}

#[test]
fn private_proof_survives_reimport_but_never_reaches_k3s() {
    use rk_apiserver::pipeline::publication as history;
    let live = settings();
    let key = history::key(&live);
    let input = [
        (
            BASELINE_COMPLETE_KEY,
            b"rustkube.io/import-baseline/v2/0".to_vec(),
        ),
        (&key, history::record(None, &live, None)),
        (NODE, pb(live)),
        (SEED, pb(cm(SEED))),
    ];
    let out = rollback("reimport-proof", &input, &[], false);
    assert!(value(&out, SEED).is_some());
    for private in [key.as_str(), BASELINE_COMPLETE_KEY, NODE] {
        assert!(value(&out, private).is_none(), "{private}");
    }
}

#[test]
fn predecessor_and_uid_must_match_even_after_a_repair() {
    use rk_apiserver::pipeline::publication as history;
    let old = cm(NODE);
    let live = settings();
    let key = history::key(&live);
    let mut changed = live.clone();
    changed
        .data
        .as_mut()
        .unwrap()
        .insert("clusterDomain".to_owned(), "operator.example".to_owned());
    let mut replaced = live.clone();
    replaced.metadata.uid = "77000000-0000-4000-8000-000000000009".to_owned();
    let receipt = history::record(Some(&old), &live, None);
    for (tag, current, proof) in [
        (
            "changed-before-repair",
            live.clone(),
            history::record(Some(&changed), &live, None),
        ),
        ("changed-after-repair", changed, receipt.clone()),
        ("changed-uid", replaced, receipt),
    ] {
        rollback(
            tag,
            &[(NODE, pb(old.clone()))],
            &[(NODE, pb(current)), (&key, proof)],
            true,
        );
    }
}

#[test]
fn removing_node_label_does_not_hide_changed_publisher_state() {
    use rk_apiserver::pipeline::publication as history;
    let mut live = settings();
    let key = history::key(&live);
    let proof = history::record(None, &live, None);
    live.metadata.labels = None;
    rollback(
        "removed-label",
        &[(SEED, pb(cm(SEED)))],
        &[(NODE, pb(live)), (&key, proof)],
        true,
    );
}
