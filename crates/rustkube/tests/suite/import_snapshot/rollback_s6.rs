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
