//! Synthetic pre- and post-bootstrap stores through both shipped migration commands.
use std::fs;
use std::path::PathBuf;

use rk_apiserver::ApiKind;
use rustkube::migrate::import_baseline::BASELINE_COMPLETE_KEY;
use rustkube_server_single::control_plane_rbac::{Subject, control_plane_rbac};

use super::super::{SAVE_FLAGS, cli, export_snapshot::put as write, s, test_dir};
use super::{etcd_snapshot, import, open_imported, put};

fn pb<T: ApiKind>(mut obj: T) -> Vec<u8> {
    obj.stamp_type_meta();
    let mut bytes = Vec::new();
    obj.encode_for_storage(&mut bytes).unwrap();
    bytes
}

fn rollback(
    tag: &str,
    base: &[(&str, Vec<u8>)],
    live: &[(&str, Vec<u8>)],
    refuse: bool,
) -> PathBuf {
    let root = test_dir(tag);
    let input = root.join("source.db");
    let dd = root.join("store-dir");
    let history: Vec<_> = base
        .iter()
        .zip(5..)
        .map(|((key, value), rev)| put(rev, key, value.clone()))
        .collect();
    fs::write(&input, etcd_snapshot(&history)).unwrap();
    let (code, v, err) = import(&[s(&input), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{tag}: {v} {err}");
    let store = open_imported(&dd);
    for (key, value) in live {
        if value.is_empty() {
            let outcome = store
                .txn_blocking(rk_store_api::TxnRequest::delete((*key).to_owned(), None))
                .unwrap();
            assert!(matches!(
                outcome,
                rk_store_api::TxnOutcome::Committed { .. }
            ));
        } else {
            write(&store, key, value.clone());
        }
    }
    store.shutdown();
    let snap = root.join("window.rksnap");
    let saved = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&snap),
        "--data-dir",
        s(&dd),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(saved.code, 0, "{saved:?}");
    let out = root.join("rollback.db");
    let r = cli(&[
        "migrate",
        "export-snapshot",
        s(&snap),
        "--fence-rev",
        "1",
        "--out",
        s(&out),
        "--target-provider",
        "identity",
        "--force",
        "--skip-rejects",
        "-o",
        "json",
    ]);
    if refuse {
        assert_eq!(r.code, 6, "{tag} must refuse ambiguous rollback");
        assert!(
            r.stdout.contains("rollback") || r.stdout.contains("baseline"),
            "{r:?}"
        );
        assert!(!out.exists());
    } else {
        assert_eq!(r.code, 0, "{tag}: {r:?}");
    }
    out
}

const BINDING: &str = "/registry/clusterrolebindings/cluster-admin";
const ROLE: &str = "/registry/clusterroles/cluster-admin";
const UID: &str = "77000000-0000-4000-8000-000000000001";

#[test]
fn s6_revoked_subject_and_rule_are_not_restored() {
    let mut stock = control_plane_rbac();
    let mut binding = stock.cluster_role_bindings.remove("cluster-admin").unwrap();
    binding.metadata.uid = UID.to_owned();
    let mut old = binding.clone();
    old.subjects.push(Subject {
        kind: "Group".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "team-old".to_owned(),
        namespace: String::new(),
    });
    rollback(
        "s6-revoked-subject",
        &[(BINDING, pb(old))],
        &[(BINDING, pb(binding))],
        true,
    );
    let mut role = stock.cluster_roles.remove("cluster-admin").unwrap();
    role.metadata.uid = UID.to_owned();
    let mut prior = role.clone();
    let mut rule = role.rules.as_ref().unwrap().first().unwrap().clone();
    rule.resources = vec!["example".to_owned()];
    prior.rules.as_mut().unwrap().push(rule);
    rollback(
        "s6-revoked-rule",
        &[(ROLE, pb(prior))],
        &[(ROLE, pb(role.clone()))],
        true,
    );
    let mut replaced = role.clone();
    replaced.metadata.uid = "77000000-0000-4000-8000-000000000002".to_owned();
    rollback(
        "s6-replaced",
        &[(ROLE, pb(role))],
        &[(ROLE, pb(replaced))],
        true,
    );
}

#[test]
fn s6_labelled_grant_needs_complete_history_and_generated_content() {
    let mut role = control_plane_rbac()
        .cluster_roles
        .remove("cluster-admin")
        .unwrap();
    role.metadata.uid = UID.to_owned();
    let original = pb(role.clone());
    let mut extra = role.rules.as_ref().unwrap().first().unwrap().clone();
    extra.resources = vec!["custom-resource".to_owned()];
    role.rules.as_mut().unwrap().push(extra);
    let unrelated = "/registry/configmaps/default/seed";
    let seed = super::configmap_pb("default", "seed", "uid-seed");
    let base = [(unrelated, seed)];
    rollback("s6-edited-grant", &base, &[(ROLE, pb(role))], true);
    rollback(
        "s6-unknown-history",
        &base,
        &[
            (BASELINE_COMPLETE_KEY, b"unknown".to_vec()),
            (ROLE, original.clone()),
        ],
        true,
    );
    let mut old = control_plane_rbac()
        .cluster_role_bindings
        .remove("cluster-admin")
        .unwrap();
    old.metadata.uid = UID.to_owned();
    old.subjects.push(Subject {
        kind: "Group".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "team-old".to_owned(),
        namespace: String::new(),
    });
    rollback(
        "s6-missing-marker",
        &base,
        &[
            (BASELINE_COMPLETE_KEY, Vec::new()),
            (BINDING, pb(old.clone())),
        ],
        true,
    );
    old.metadata.labels = None;
    let out = rollback(
        "s6-unknown-user",
        &base,
        &[(BASELINE_COMPLETE_KEY, Vec::new()), (BINDING, pb(old))],
        false,
    );
    assert!(value(&out, BINDING).is_some());
    let out = rollback(
        "s6-deleted-grant",
        &[(ROLE, original.clone())],
        &[(ROLE, Vec::new())],
        false,
    );
    assert!(value(&out, ROLE).is_none());
    let out = rollback("s6-complete-empty", &base, &[(ROLE, original)], false);
    assert!(value(&out, ROLE).is_none());
}

fn value(path: &std::path::Path, key: &str) -> Option<Vec<u8>> {
    rustkube::migrate::bolt::read_etcd(&fs::read(path).unwrap())
        .unwrap()
        .kvs
        .into_iter()
        .find(|kv| kv.key == key.as_bytes())
        .map(|kv| kv.value)
}

use rk_api_core::ConfigMap;
use rustkube::migrate::import_baseline::EXTENSION_AUTH_KEY;
use rustkube_server_single::node_config::NodeClusterConfig;
use std::collections::BTreeMap;

fn cm(key: &str) -> ConfigMap {
    let mut cm = ConfigMap::default();
    let mut parts = key.rsplit('/');
    parts.next().unwrap().clone_into(&mut cm.metadata.name);
    parts.next().unwrap().clone_into(&mut cm.metadata.namespace);
    UID.clone_into(&mut cm.metadata.uid);
    cm
}

fn exported(out: &std::path::Path, key: &str) -> ConfigMap {
    let Some(raw) = value(out, key) else {
        panic!("rollback discarded original ConfigMap {key}")
    };
    ConfigMap::decode_from_storage(&raw, &rk_wire::DecodeOptions::default()).unwrap()
}

fn trust_data() -> BTreeMap<String, String> {
    rk_apiserver::aggregation::AggregationConfig::new(
        Vec::new(),
        rustls_pki_types::PrivatePkcs8KeyDer::from(Vec::<u8>::new()).into(),
        "window-placeholder",
        "window-placeholder",
    )
    .authentication_data()
}

// A synthetic committed publication. Actual writer-to-storage paths are
// exercised separately by the live bootstrap tests. Plain rollback() never
// grants provenance to objects injected by the fixture.
fn published(
    tag: &str,
    base: &[(&str, Vec<u8>)],
    live: &[(&str, Vec<u8>)],
    refuse: bool,
) -> PathBuf {
    use rk_apiserver::pipeline::publication;
    let (key, raw) = live.first().unwrap();
    let decode = |bytes: &[u8]| {
        ConfigMap::decode_from_storage(bytes, &rk_wire::DecodeOptions::default()).unwrap()
    };
    let current = decode(raw);
    let original = base
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, bytes)| decode(bytes));
    let record = publication::record(original.as_ref(), &current, None);
    let record_key = publication::key(&current);
    let mut rows = live.to_vec();
    rows.push((&record_key, record));
    rollback(tag, base, &rows, refuse)
}

#[test]
fn s6_extension_trust_restores_only_managed_keys() {
    let key = EXTENSION_AUTH_KEY;
    let mut base = cm(key);
    base.data = Some([("client-ca-file".to_owned(), "source-placeholder".to_owned())].into());
    let mut live = base.clone();
    let mut data = trust_data();
    data.insert("example-owner".to_owned(), "updated".to_owned());
    live.data = Some(data);
    live.metadata.annotations = Some([("example.org/change".to_owned(), "keep".to_owned())].into());
    let out = published(
        "s6-extension",
        &[(key, pb(base))],
        &[(key, pb(live.clone()))],
        false,
    );
    let got = exported(&out, key);
    assert_eq!(
        got.metadata.annotations, live.metadata.annotations,
        "rollback lost operator metadata"
    );
    let data = got.data.unwrap();
    assert_eq!(data["client-ca-file"], "source-placeholder");
    assert_eq!(data["example-owner"], "updated");
    assert_eq!(data.len(), 2);
    let seed = "/registry/configmaps/default/seed";
    let out = published(
        "s6-extension-new",
        &[(seed, pb(cm(seed)))],
        &[(key, pb(live))],
        false,
    );
    let got = exported(&out, key);
    assert_eq!(
        got.data.unwrap(),
        [("example-owner".to_owned(), "updated".to_owned())].into()
    );
}

#[test]
fn s6_node_config_recovers_imported_data_and_operator_metadata() {
    let key = "/registry/configmaps/kube-system/rustkube-node-config";
    let mut base = cm(key);
    base.data = Some([("operator".to_owned(), "keep".to_owned())].into());
    base.binary_data = Some([("extra".to_owned(), Some(vec![0, 255]))].into());
    let mut live =
        NodeClusterConfig::from_server(&rustkube_server_single::ServerConfig::for_tests("unused"))
            .unwrap()
            .object()
            .0;
    live.metadata.uid = UID.to_owned();
    live.metadata.annotations =
        Some([("example.org/operator".to_owned(), "keep".to_owned())].into());
    let out = published(
        "s6-node",
        &[(key, pb(base.clone()))],
        &[(key, pb(live.clone()))],
        false,
    );
    let got = exported(&out, key);
    assert_eq!(
        got.data, base.data,
        "rollback failed to restore imported node settings"
    );
    assert_eq!(got.binary_data, base.binary_data);
    assert_eq!(got.metadata.labels, base.metadata.labels);
    assert_eq!(got.metadata.annotations, live.metadata.annotations);
    assert_eq!(got.metadata.uid, UID);
    let seed = "/registry/configmaps/default/seed";
    published(
        "s6-node-edited",
        &[(seed, pb(cm(seed)))],
        &[(key, pb(live))],
        true,
    );
}

const ROOT: &str = "/registry/configmaps/kube-public/kube-root-ca.crt";
const SOURCE_CA: &str = "-----BEGIN CERTIFICATE-----\nSzNTLUNB\n-----END CERTIFICATE-----\n";
const WINDOW_CA: &str =
    "-----BEGIN CERTIFICATE-----\nUlVTVEtVQkUtQ0E=\n-----END CERTIFICATE-----\n";

fn root_maps() -> (ConfigMap, ConfigMap) {
    use rk_controller_manager::rootca::{DESCRIPTION, DESCRIPTION_ANNOTATION};
    let mut source = cm(ROOT);
    source.data = Some([("ca.crt".to_owned(), SOURCE_CA.to_owned())].into());
    source.metadata.annotations =
        Some([("example.org/owner".to_owned(), "keep".to_owned())].into());
    source.binary_data = Some([("extra".to_owned(), Some(vec![255, 0]))].into());
    let mut changed = source.clone();
    changed.data = Some([("ca.crt".to_owned(), WINDOW_CA.to_owned())].into());
    changed
        .metadata
        .annotations
        .as_mut()
        .unwrap()
        .insert(DESCRIPTION_ANNOTATION.to_owned(), DESCRIPTION.to_owned());
    changed.metadata.labels = Some([("window".to_owned(), "keep".to_owned())].into());
    (source, changed)
}

#[test]
fn s6_root_ca_rollback_without_aggregation() {
    let (source, changed) = root_maps();
    for stale in [true, false] {
        let mut base = vec![(ROOT, pb(source.clone()))];
        if stale {
            let mut ext = cm(EXTENSION_AUTH_KEY);
            ext.metadata.uid = "uid-extension".to_owned();
            ext.data = Some([("client-ca-file".to_owned(), SOURCE_CA.to_owned())].into());
            base.push((EXTENSION_AUTH_KEY, pb(ext)));
        }
        let out = published(
            &format!("s6-no-aggregation-{stale}"),
            &base,
            &[(ROOT, pb(changed.clone()))],
            false,
        );
        assert_eq!(
            exported(&out, ROOT).data,
            source.data,
            "rollback kept window CA with aggregation disabled"
        );
    }
}

#[test]
fn s6_root_ca_retains_uid_and_operator_bytes() {
    let (source, changed) = root_maps();
    let mut ext = cm(EXTENSION_AUTH_KEY);
    ext.metadata.uid = "uid-extension".to_owned();
    ext.data = Some([("client-ca-file".to_owned(), WINDOW_CA.to_owned())].into());
    let base = [(ROOT, pb(source.clone())), (EXTENSION_AUTH_KEY, pb(ext))];
    let out = published(
        "s6-retain-root",
        &base,
        &[(ROOT, pb(changed.clone()))],
        false,
    );
    let restored = exported(&out, ROOT);
    assert_eq!(restored.metadata.uid, source.metadata.uid);
    assert_eq!(restored.metadata.annotations, source.metadata.annotations);
    assert_eq!(restored.metadata.labels, changed.metadata.labels);
    assert_eq!(restored.binary_data, source.binary_data);
    assert_eq!(restored.data, source.data);
    rollback(
        "s6-legacy-root",
        &base,
        &[
            (
                BASELINE_COMPLETE_KEY,
                b"rustkube.io/import-baseline/v1".to_vec(),
            ),
            (ROOT, pb(changed)),
        ],
        true,
    );
}

/// V13/V14 add the storage-version controller's informer rule to the
/// upstream role. No existing permission may disappear in that operation.
#[test]
fn rollback_reverses_only_additive_migrator_reconciliation() {
    use rustkube_server_single::authz::storage_version_migrator_controller_cluster_role;
    use rustkube_server_single::control_plane_rbac::ClusterRole;
    let mut current = storage_version_migrator_controller_cluster_role();
    current.metadata.uid = UID.to_owned();
    let key = format!("/registry/clusterroles/{}", current.metadata.name);
    let mut source = current.clone();
    let rules = source.rules.as_mut().unwrap();
    let informer = rules.pop().unwrap();
    assert!(
        informer
            .resources
            .iter()
            .any(|s| s == "storageversionmigrations")
    );
    let mut operator = informer.clone();
    operator.resources = vec!["examples".to_owned()];
    rules.push(operator);
    // The existing *.* list grant only covers one of the three verbs.
    current.rules = source.rules.clone();
    current.rules.as_mut().unwrap().push(informer.clone());
    let check = |tag: &str, old: &ClusterRole, live: &ClusterRole, refuse: bool| {
        rollback(
            tag,
            &[(&key, pb(old.clone()))],
            &[(&key, pb(live.clone()))],
            refuse,
        )
    };
    let out = check("migrator-additive", &source, &current, false);
    let back = ClusterRole::decode_from_storage(
        &value(&out, &key).unwrap(),
        &rk_wire::DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(back.rules, source.rules);
    assert_eq!(back.metadata.uid, source.metadata.uid);
    let mut removed = source.clone();
    removed.rules.as_mut().unwrap().pop();
    removed.rules.as_mut().unwrap().push(informer.clone());
    check("migrator-operator-removal", &source, &removed, true);
    let mut covered = source.clone();
    for verb in ["get", "watch"] {
        let mut part = informer.clone();
        part.verbs = Some(vec![verb.to_owned()]);
        covered.rules.as_mut().unwrap().push(part);
    }
    let mut redundant = covered.clone();
    redundant.rules.as_mut().unwrap().push(informer);
    check("migrator-already-covered", &covered, &redundant, true);
    let mut changed = current.clone();
    changed.metadata.uid = "77000000-0000-4000-8000-000000000002".to_owned();
    check("migrator-replaced", &source, &changed, true);
    for role in [&mut source, &mut current] {
        role.metadata.annotations.get_or_insert_default().insert(
            "rbac.authorization.kubernetes.io/autoupdate".to_owned(),
            "false".to_owned(),
        );
    }
    check("migrator-autoupdate-disabled", &source, &current, true);
}

#[test]
fn rollback_replays_v19_binding_without_losing_operator_subjects() {
    use rustkube_server_single::authz::vap_status_controller_cluster_role_binding;
    use rustkube_server_single::control_plane_rbac::ClusterRoleBinding;
    let mut source = vap_status_controller_cluster_role_binding();
    source.metadata.uid = UID.to_owned();
    let key = format!("/registry/clusterrolebindings/{}", source.metadata.name);
    let stock = source.subjects.pop().unwrap();
    let mut operator = stock.clone();
    operator.name = "custom-observer".to_owned();
    source.subjects.push(operator.clone());
    let mut current = source.clone();
    current.subjects.push(stock);
    let check = |tag: &str, old: &ClusterRoleBinding, live: &ClusterRoleBinding, refuse: bool| {
        rollback(
            tag,
            &[(&key, pb(old.clone()))],
            &[(&key, pb(live.clone()))],
            refuse,
        )
    };
    let out = check("v19-additive", &source, &current, false);
    let back = ClusterRoleBinding::decode_from_storage(
        &value(&out, &key).unwrap(),
        &rk_wire::DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(back.subjects, source.subjects);
    assert_eq!(back.metadata.uid, source.metadata.uid);
    let mut removed = current.clone();
    removed.subjects.remove(0);
    check("v19-removal", &source, &removed, true);
    let mut extra = current.clone();
    operator.name = "second-observer".to_owned();
    extra.subjects.push(operator);
    check("v19-extra", &source, &extra, true);
    let mut wrong = current.clone();
    wrong.role_ref.name = "another-role".to_owned();
    check("v19-ref", &source, &wrong, true);
    for binding in [&mut source, &mut current] {
        binding.metadata.annotations.get_or_insert_default().insert(
            "rbac.authorization.kubernetes.io/autoupdate".to_owned(),
            "false".to_owned(),
        );
    }
    check("v19-disabled", &source, &current, true);
}

mod grants;
mod merged;
mod native_ha;

mod publication;
