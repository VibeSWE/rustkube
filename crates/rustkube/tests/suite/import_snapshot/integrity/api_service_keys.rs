//! RC16FA-06-C: raw `apiregistration.k8s.io` keys in etcd and kine snapshots are
//! checked next to the DRA gate, before the lease/TTL skip and the UTF-8 reject.

use std::path::{Path, PathBuf};

use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::APIService;
use serde_json::{Value, json};

use super::super::{
    Ev, Op, configmap_pb, etcd_snapshot, import, kine_rows, patch_etcd_bytes, patch_sqlite_bytes,
    put, s, sqlite_db, test_dir, write_fixture,
};

const PREFIX: &str = "/registry/apiregistration.k8s.io/apiservices/";

/// An APIService `name` (`<version>.<group>`): remote (a `spec.service` backend and
/// CA) or the automanaged local registration.
fn api_service(name: &str, remote: bool) -> Value {
    let (version, group) = name.split_once('.').unwrap();
    let mut o = json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
        "metadata": {"name": name, "uid": "c4000000-0000-4000-8000-000000000001",
            "creationTimestamp": "2026-01-02T03:04:05Z"},
        "spec": {"group": group, "version": version, "groupPriorityMinimum": 100,
            "versionPriority": 100}});
    if remote {
        o["spec"]["service"] =
            json!({"namespace": "kube-system", "name": "metrics-server", "port": 443});
        o["spec"]["caBundle"] = json!("Q0EtQlVORExF");
    } else {
        o["metadata"]["labels"] = json!({"kube-aggregator.kubernetes.io/automanaged": "onstart"});
    }
    o
}

fn as_json(o: &Value) -> Vec<u8> {
    serde_json::to_vec(o).unwrap()
}

/// `o` in the API server's own storage protobuf.
fn as_pb(o: &Value) -> Vec<u8> {
    let mut w = Vec::new();
    let mut a: APIService =
        rk_wire::decode_json(&as_json(o), &rk_wire::DecodeOptions::default(), &mut w).unwrap();
    let mut out = Vec::new();
    a.encode_for_storage(&mut out).unwrap();
    assert!(out.starts_with(b"k8s\0"));
    out
}

/// A snapshot history: a valid ConfigMap and `key` = `value` (`lease`).
fn history(key: &str, value: Vec<u8>, lease: i64) -> Vec<Ev> {
    let cm = configmap_pb("default", "plain", "10000000-0000-4000-8000-000000000001");
    vec![
        put(5, "/registry/configmaps/default/plain", cm),
        Ev {
            rev: 6,
            key: key.to_owned(),
            op: Op::Put(value),
            lease,
        },
    ]
}

/// Imports `snap` in every mode; the outcome of each, or a failure description.
fn outcomes(root: &Path, label: &str, snap: &Path) -> Vec<(String, u8, Value)> {
    let mut out = Vec::new();
    for (mode, flags) in [
        ("precheck", &["--precheck"][..]),
        ("precheck-skip", &["--precheck", "--skip-rejects"][..]),
        ("import", &[][..]),
        ("import-skip", &["--skip-rejects"][..]),
    ] {
        let dd = root.join(format!("dd-{label}-{mode}"));
        let mut args = vec![s(snap), "--data-dir", s(&dd)];
        args.extend_from_slice(flags);
        let (code, v, _) = import(&args);
        if mode.starts_with("precheck") && dd.exists() {
            out.push((format!("{label}/{mode}: precheck wrote"), 255, v));
            continue;
        }
        if code != 0 && dd.exists() {
            out.push((format!("{label}/{mode}: a refused import wrote"), 255, v));
            continue;
        }
        out.push((format!("{label}/{mode}"), code, v));
    }
    out
}

/// Both snapshot formats of `h`, with `needle` in the key bytes replaced by `repl`.
fn snapshots(
    root: &Path,
    label: &str,
    h: &[Ev],
    patch: Option<(&[u8], &[u8])>,
) -> [(String, PathBuf); 2] {
    let (etcd, kine) = (etcd_snapshot(h), sqlite_db(&kine_rows(h)));
    let (etcd, kine) = match patch {
        Some((n, r)) => (patch_etcd_bytes(etcd, n, r), patch_sqlite_bytes(kine, n, r)),
        None => (etcd, kine),
    };
    [
        (
            format!("{label}-etcd"),
            write_fixture(root, &format!("{label}-etcd.db"), &etcd),
        ),
        (
            format!("{label}-kine"),
            write_fixture(root, &format!("{label}-kine.db"), &kine),
        ),
    ]
}

/// Every import of every `(name, snapshot, key prefix)` case is exit 6 with a
/// mandatory reject of a key under that prefix (and, from `outcomes`, nothing
/// written).
fn check_mandatory(root: &Path, cases: &[(String, PathBuf, String)], fails: &mut Vec<String>) {
    for (name, snap, key) in cases {
        for (label, code, v) in outcomes(root, name, snap) {
            let hit = v["rejects"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .any(|r| {
                    r["mandatory"] == true
                        && r["key"]
                            .as_str()
                            .is_some_and(|k| k.starts_with(key.as_str()))
                });
            if code != 6 || !hit {
                fails.push(format!(
                    "{label}: mandatory APIService reject (6): {code} {v}"
                ));
            }
        }
    }
}

/// `key` = `value` (`lease`) next to a valid ConfigMap is skipped and the import
/// succeeds, in etcd and kine and every mode.
fn check_skipped(
    root: &Path,
    label: &str,
    key: &str,
    value: &[u8],
    lease: i64,
    fails: &mut Vec<String>,
) {
    let h = history(key, value.to_vec(), lease);
    for (name, snap) in snapshots(root, label, &h, None) {
        for (l, code, v) in outcomes(root, &name, &snap) {
            let skipped = v["skipped_keys"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .any(|k| k["key"] == key);
            if code != 0 || v["rejected"] != 0 || !skipped {
                fails.push(format!("{l}: skipped, imported: {code} {v}"));
            }
        }
    }
}

/// A leased remote registration (JSON and protobuf), leased and unleased unreadable
/// values, a stored name that differs from its key (even a managed local one), a
/// malformed key under the prefix, another key under the group and an invalid UTF-8
/// suffix are mandatory rejects (exit 6) in etcd and kine, under --precheck, import
/// and --skip-rejects, with nothing written; a managed local registration, leased or
/// not, is skipped and the import succeeds.
#[test]
fn raw_api_service_keys_are_checked_before_lease_and_utf8_handling() {
    let root = test_dir("integrity-raw-apiservice");
    let metrics = format!("{PREFIX}v1beta1.metrics.k8s.io");
    let remote = api_service("v1beta1.metrics.k8s.io", true);
    let mut fails = Vec::new();
    let mandatory: Vec<(&str, String, Vec<u8>, i64)> = vec![
        ("leased-remote-json", metrics.clone(), as_json(&remote), 7),
        ("leased-remote-pb", metrics.clone(), as_pb(&remote), 7),
        ("unreadable", metrics.clone(), b"not an object".to_vec(), 0),
        (
            "leased-unreadable",
            metrics.clone(),
            b"not an object".to_vec(),
            7,
        ),
        (
            "name-mismatch",
            format!("{PREFIX}v1.apps"),
            as_json(&api_service("v1.batch", false)),
            0,
        ),
        ("empty-name", PREFIX.to_owned(), as_json(&remote), 0),
        ("nested-name", format!("{PREFIX}a/b"), as_json(&remote), 0),
        (
            "other-in-group",
            "/registry/apiregistration.k8s.io/other".to_owned(),
            b"{}".to_vec(),
            7,
        ),
    ];
    let mut cases: Vec<(String, PathBuf, String)> = Vec::new();
    for (label, key, value, lease) in mandatory {
        for (name, p) in snapshots(&root, label, &history(&key, value, lease), None) {
            cases.push((name, p, key.clone()));
        }
    }
    let placeholder = format!("{PREFIX}BAD_UTF8_PLACEHOLDER");
    let mut bad = format!("{PREFIX}BAD_UTF8_PLACEHOLDE").into_bytes();
    bad.push(0xff);
    let h = history(&placeholder, as_json(&remote), 0);
    for (name, p) in snapshots(&root, "bad-utf8", &h, Some((placeholder.as_bytes(), &bad))) {
        cases.push((name, p, PREFIX.to_owned()));
    }
    check_mandatory(&root, &cases, &mut fails);
    // A managed local registration, leased or not, is skipped.
    let local = as_pb(&api_service("v1.apps", false));
    for (label, lease) in [("local", 0), ("leased-local", 7)] {
        check_skipped(
            &root,
            label,
            &format!("{PREFIX}v1.apps"),
            &local,
            lease,
            &mut fails,
        );
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-06-D: an automanaged local registration whose name holds a literal `%2F` or
/// an embedded NUL (in its key and in its stored name and group) could never be
/// registered, so it is never skipped as server-managed: a mandatory reject (exit 6)
/// in etcd and kine, as JSON and protobuf, leased or not, also with --skip-rejects,
/// nothing written. The legacy core registration `v1.` (empty group) is still
/// skipped.
#[test]
fn invalid_local_registration_names_are_mandatory_rejects() {
    let root = test_dir("integrity-raw-apiservice-names");
    let mut fails = Vec::new();
    let mut cases: Vec<(String, PathBuf, String)> = Vec::new();
    for (label, name) in [("percent", "v1.apps%2Fextra"), ("nul", "v1.apps\0extra")] {
        let key = format!("{PREFIX}{name}");
        let local = api_service(name, false);
        for (enc, value) in [("json", as_json(&local)), ("pb", as_pb(&local))] {
            for lease in [0, 7] {
                let l = format!("{label}-{enc}-{lease}");
                for (n, p) in snapshots(&root, &l, &history(&key, value.clone(), lease), None) {
                    cases.push((n, p, key.clone()));
                }
            }
        }
    }
    check_mandatory(&root, &cases, &mut fails);
    let core = as_pb(&api_service("v1.", false));
    for (label, lease) in [("core", 0), ("leased-core", 7)] {
        check_skipped(
            &root,
            label,
            &format!("{PREFIX}v1."),
            &core,
            lease,
            &mut fails,
        );
    }
    assert!(fails.is_empty(), "{fails:#?}");
}
