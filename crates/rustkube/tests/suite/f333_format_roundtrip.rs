//! F-333 r2 (audit2 A2-01/A2-02): both migrate directions move a store whose
//! values only an admission-time `format` check would refuse. A custom
//! resource stored before its schema gained `format: hostname` (live updates
//! ratchet such a value, so the state is legal) and an rc16 CRD whose
//! default `"a b"` rc16 admitted (it ignored `hostname`) go through
//! `ctl snapshot save` → `migrate export-snapshot` → `migrate
//! import-snapshot`, by default and with `--skip-rejects`, with nothing
//! rejected or skipped: same keys, bytes and revisions.

// BCE: integration test module only; never compiled into shipped binaries.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fs;

use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::CustomResourceDefinition;
use rk_store_api::{TxnOutcome, TxnRequest};
use rk_wire::{DecodeOptions, FieldValidation};
use rustkube::migrate::bolt;
use serde_json::{Value, json};

use super::import_snapshot::open_imported;
use super::{SAVE_FLAGS, cli, open, s, test_dir};

const GROUP: &str = "f333fmt.example.com";
const CRD_KEYS: &str = "/registry/apiextensions.k8s.io/customresourcedefinitions/";

fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// An established CRD as stored, `v1` served and the storage version.
fn crd(plural: &str, kind: &str, spec_props: &Value) -> Vec<u8> {
    let names = json!({"plural": plural, "singular": plural.trim_end_matches('s'),
        "kind": kind, "listKind": format!("{kind}List")});
    let schema = json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": spec_props}}});
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{GROUP}"), "uid": format!("uid-crd-{plural}"),
            "generation": 2},
        "spec": {"group": GROUP, "scope": "Namespaced", "names": names,
            "conversion": {"strategy": "None"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": schema}}]},
        "status": {"acceptedNames": names, "storedVersions": ["v1"]},
    });
    let mut warnings = Vec::new();
    let mut typed: CustomResourceDefinition = rk_wire::decode_json(
        &serde_json::to_vec(&crd).unwrap(),
        &storage_opts(),
        &mut warnings,
    )
    .unwrap();
    typed.stamp_type_meta();
    let mut out = Vec::new();
    typed.encode_for_storage(&mut out).unwrap();
    out
}

fn cr(plural: &str, kind: &str, name: &str, spec: &Value) -> (String, Vec<u8>) {
    let key = format!("/registry/crds/{GROUP}/{plural}/default/{name}");
    let obj = json!({"apiVersion": format!("{GROUP}/v1"), "kind": kind,
        "metadata": {"name": name, "namespace": "default", "uid": format!("uid-{name}")},
        "spec": spec});
    (key, serde_json::to_vec(&obj).unwrap())
}

/// A stored value: custom resources compare as bytes, CRDs by decoded object.
fn decoded(key: &str, value: &[u8]) -> Value {
    if key.starts_with(CRD_KEYS) {
        let c = CustomResourceDefinition::decode_from_storage(value, &storage_opts()).unwrap();
        json!(format!("{:?}", (c.metadata.name, c.metadata.uid, c.spec)))
    } else {
        json!(String::from_utf8(value.to_vec()).unwrap())
    }
}

#[test]
fn f333_r2_tightened_values_and_rc16_defaults_round_trip_in_both_modes() {
    let root = test_dir("f333-format-roundtrip");
    let src = root.join("src");
    let store = open(&src);
    let put = |key: &str, value: Vec<u8>| {
        let o = store
            .txn_blocking(TxnRequest::put(key.to_owned(), value))
            .unwrap();
        assert!(matches!(o, TxnOutcome::Committed { .. }));
    };
    // The schema gained `format: hostname` after `tight` was stored.
    put(
        &format!("{CRD_KEYS}hosts.{GROUP}"),
        crd(
            "hosts",
            "Host",
            &json!({"host": {"type": "string", "format": "hostname"}}),
        ),
    );
    // rc16 admitted this default; a create today is 422.
    put(
        &format!("{CRD_KEYS}defaults.{GROUP}"),
        crd(
            "defaults",
            "Default",
            &json!({"host": {"type": "string", "format": "hostname", "default": "a b"}}),
        ),
    );
    // F-333 audit2 R2-01: formats under `not` and `oneOf` arms that differ
    // only by format; both values are valid live and must move unchanged.
    put(
        &format!("{CRD_KEYS}composeds.{GROUP}"),
        crd(
            "composeds",
            "Composed",
            &json!({"n": {"type": "string", "not": {"format": "hostname"}},
                "v": {"type": "string", "oneOf": [{"format": "hostname"}, {"format": "ipv4"}]}}),
        ),
    );
    let crs = [
        cr("hosts", "Host", "tight", &json!({"host": "a b"})),
        cr("hosts", "Host", "fine", &json!({"host": "example.com"})),
        cr("defaults", "Default", "d1", &json!({"host": "example.com"})),
        cr(
            "composeds",
            "Composed",
            "c1",
            &json!({"n": "a b", "v": "example.com"}),
        ),
    ];
    for (k, v) in &crs {
        put(k, v.clone());
    }
    put(&crs[0].0, crs[0].1.clone());
    let source: BTreeMap<String, (Value, u64, u64)> = {
        let snap = store.mvcc().snapshot();
        snap.iter_prefix(b"/registry/")
            .map(|e| {
                let k = String::from_utf8(e.key.to_vec()).unwrap();
                let v = decoded(&k, &e.value);
                (k, (v, e.create_rev.get(), e.mod_rev.get()))
            })
            .collect()
    };
    assert_eq!(source.len(), 7);
    store.shutdown();

    let rksnap = root.join("src.rksnap");
    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);

    for (mode, extra) in [("default", None), ("skip-rejects", Some("--skip-rejects"))] {
        let etcd = root.join(format!("k3s-{mode}.db"));
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(&rksnap),
            "--out",
            s(&etcd),
            "--target-provider",
            "identity",
            "-o",
            "json",
        ];
        args.extend(extra);
        let exp = cli(&args);
        assert_eq!(
            exp.code, 0,
            "{mode} export stdout={} stderr={}",
            exp.stdout, exp.stderr
        );
        let j: Value = serde_json::from_str(&exp.stdout).unwrap();
        assert_eq!(j["ok"], true, "{mode} {j}");
        assert_eq!(j["exported_keys"], 7, "{mode} {j}");
        assert_eq!(j["custom_resources"], 4, "{mode} {j}");
        assert_eq!(j["skipped"], 0, "{mode} {j}");

        let exported = bolt::read_etcd(&fs::read(&etcd).unwrap()).unwrap();
        assert!(exported.rejects.is_empty(), "{mode}");
        let got: BTreeMap<String, (Value, u64, u64)> = exported
            .kvs
            .iter()
            .map(|kv| {
                let k = String::from_utf8(kv.key.clone()).unwrap();
                let rk = k.replacen(
                    "/registry/",
                    "/registry/crds/",
                    usize::from(!k.starts_with(CRD_KEYS)),
                );
                let v = decoded(&rk, &kv.value);
                (rk, (v, kv.create_rev, kv.mod_rev))
            })
            .collect();
        assert_eq!(got, source, "{mode} export keeps keys, bytes and revisions");

        let dd = root.join(format!("reimport-{mode}"));
        let mut args = vec![
            "migrate",
            "import-snapshot",
            s(&etcd),
            "--data-dir",
            s(&dd),
            "--unsafe-allow-volatile",
            "-o",
            "json",
        ];
        args.extend(extra);
        let imp = cli(&args);
        assert_eq!(
            imp.code, 0,
            "{mode} import stdout={} stderr={}",
            imp.stdout, imp.stderr
        );
        let ij: Value = serde_json::from_str(&imp.stdout).unwrap();
        assert_eq!(ij["ok"], true, "{mode} {ij}");
        assert_eq!(ij["crds"], 3, "{mode} {ij}");
        assert_eq!(ij["custom_resources"], 4, "{mode} {ij}");
        assert_eq!(ij["rejected"], 0, "{mode} {ij}");
        assert_eq!(ij["skipped"], 0, "{mode} {ij}");
        let offset = ij["revision_offset"].as_u64().unwrap();
        let imported = open_imported(&dd);
        let back: BTreeMap<String, (Value, u64, u64)> = {
            let snap = imported.mvcc().snapshot();
            snap.iter_prefix(b"/registry/")
                .filter(|e| {
                    e.key.starts_with(CRD_KEYS.as_bytes()) || e.key.starts_with(b"/registry/crds/")
                })
                .map(|e| {
                    let k = String::from_utf8(e.key.to_vec()).unwrap();
                    let v = decoded(&k, &e.value);
                    (
                        k,
                        (v, e.create_rev.get() - offset, e.mod_rev.get() - offset),
                    )
                })
                .collect()
        };
        imported.shutdown();
        assert_eq!(
            back, source,
            "{mode} import keeps keys, bytes and revisions"
        );
    }
}
