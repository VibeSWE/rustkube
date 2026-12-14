//! F-320 r2 (audit2 A2-2): both migrate directions read persisted CRDs with
//! the ratcheting, stored-object compile. A RustKube store holding CRDs that
//! rc16 admitted in the four legacy `x-kubernetes-int-or-string` forms
//! (reversed `anyOf` arms, docs on an arm, the pair wrapper after `allOf[0]`,
//! untyped int-or-string with `x-kubernetes-preserve-unknown-fields`) goes
//! through `ctl snapshot save` → `migrate export-snapshot` → `migrate
//! import-snapshot` with nothing skipped or rejected. Every CRD and custom
//! resource keeps its key, value and revisions.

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

const GROUP: &str = "f320legacy.example.com";
const CRD_KEYS: &str = "/registry/apiextensions.k8s.io/customresourcedefinitions/";

fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

fn ios(extra: &Value) -> Value {
    let mut p = json!({"x-kubernetes-int-or-string": true});
    p.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    p
}

/// The four forms rc16 admitted; a strict (create-time) compile refuses each.
fn legacy_schema() -> Value {
    json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
        "reversed": ios(&json!({"anyOf": [{"type": "string"}, {"type": "integer"}]})),
        "documented": ios(&json!({"anyOf": [
            {"type": "integer", "description": "a count"}, {"type": "string", "title": "pct"}]})),
        "wrapped": ios(&json!({"allOf": [
            {"minimum": 1}, {"anyOf": [{"type": "integer"}, {"type": "string"}]}]})),
        "free": ios(&json!({"x-kubernetes-preserve-unknown-fields": true})),
    }}}})
}

fn valid_schema() -> Value {
    json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
        "port": {"x-kubernetes-int-or-string": true}}}}})
}

/// Object, array-item and embedded `metadata` defaults with unknown fields
/// (a create refuses them; a stored one is served pruned).
fn unpruned_defaults_schema() -> Value {
    json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
        "p": {"type": "object", "properties": {"kept": {"type": "string"}},
              "default": {"kept": "yes", "extra": "unexpected"}},
        "l": {"type": "array", "items": {"type": "object",
              "properties": {"a": {"type": "string"}}},
              "default": [{"a": "1", "b": "2"}]},
        "e": {"type": "object", "x-kubernetes-embedded-resource": true,
              "properties": {"s": {"type": "string"}},
              "default": {"apiVersion": "v1", "kind": "K", "s": "v", "z": 1,
                          "metadata": {"name": "n", "bogus": 1}}},
    }}}})
}

/// An established CRD as rc16 stored it: `v1` served, `v1beta1` not.
fn crd(plural: &str, kind: &str, v1: &Value, v1beta1: &Value) -> CustomResourceDefinition {
    let names = json!({"plural": plural, "singular": plural.trim_end_matches('s'),
        "kind": kind, "listKind": format!("{kind}List")});
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{GROUP}"), "uid": format!("uid-crd-{plural}"),
            "generation": 1},
        "spec": {"group": GROUP, "scope": "Namespaced", "names": names,
            "conversion": {"strategy": "None"},
            "versions": [
                {"name": "v1", "served": true, "storage": true,
                 "schema": {"openAPIV3Schema": v1}},
                {"name": "v1beta1", "served": false, "storage": false,
                 "schema": {"openAPIV3Schema": v1beta1}}]},
        "status": {"acceptedNames": names, "storedVersions": ["v1"]},
    });
    let mut warnings = Vec::new();
    rk_wire::decode_json(
        &serde_json::to_vec(&crd).unwrap(),
        &storage_opts(),
        &mut warnings,
    )
    .unwrap()
}

fn cr(plural: &str, kind: &str, name: &str, spec: &Value) -> (String, Vec<u8>) {
    let key = format!("/registry/crds/{GROUP}/{plural}/default/{name}");
    let obj = json!({"apiVersion": format!("{GROUP}/v1"), "kind": kind,
        "metadata": {"name": name, "namespace": "default", "uid": format!("uid-{name}")},
        "spec": spec});
    (key, serde_json::to_vec(&obj).unwrap())
}

/// A stored value: custom resources compare as JSON, CRDs by decoded object.
fn decoded(key: &str, value: &[u8]) -> Value {
    if key.starts_with(CRD_KEYS) {
        let c = CustomResourceDefinition::decode_from_storage(value, &storage_opts()).unwrap();
        json!(format!("{:?}", (c.metadata.name, c.metadata.uid, c.spec)))
    } else {
        serde_json::from_slice(value).unwrap()
    }
}

#[test]
fn f320_r2_rc16_legacy_crds_and_crs_round_trip_export_and_import_unchanged() {
    let root = test_dir("f320-legacy-roundtrip");
    let src = root.join("src");
    let store = open(&src);
    let put = |key: &str, value: Vec<u8>| {
        let o = store
            .txn_blocking(TxnRequest::put(key.to_owned(), value))
            .unwrap();
        assert!(matches!(o, TxnOutcome::Committed { .. }));
    };
    let pb = |mut c: CustomResourceDefinition| {
        c.stamp_type_meta();
        let mut out = Vec::new();
        c.encode_for_storage(&mut out).unwrap();
        out
    };
    let legacy = crd("legacies", "Legacy", &legacy_schema(), &valid_schema());
    let mixed = crd("mixeds", "Mixed", &valid_schema(), &legacy_schema());
    put(&format!("{CRD_KEYS}legacies.{GROUP}"), pb(legacy));
    put(&format!("{CRD_KEYS}mixeds.{GROUP}"), pb(mixed));
    // F-320 r6 (audit2 R5-2): defaults holding unknown fields, which the
    // server serves pruned; migration reads and writes them unchanged.
    let pruned = crd(
        "pruneds",
        "Pruned",
        &unpruned_defaults_schema(),
        &valid_schema(),
    );
    put(&format!("{CRD_KEYS}pruneds.{GROUP}"), pb(pruned));
    let crs = [
        cr(
            "legacies",
            "Legacy",
            "as-int",
            &json!({
            "reversed": 8, "documented": 9, "wrapped": 2, "free": 3}),
        ),
        cr(
            "legacies",
            "Legacy",
            "as-string",
            &json!({
            "reversed": "8%", "documented": "x", "wrapped": "50%", "free": "y"}),
        ),
        cr("mixeds", "Mixed", "m1", &json!({"port": "http"})),
        // Every defaulted property missing.
        cr("pruneds", "Pruned", "p1", &json!({})),
    ];
    for (k, v) in &crs {
        put(k, v.clone());
    }
    // A second write moves `as-int`'s mod revision past its create revision.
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
    let etcd = root.join("k3s.db");
    let exp = cli(&[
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
    ]);
    assert_eq!(
        exp.code, 0,
        "export stdout={} stderr={}",
        exp.stdout, exp.stderr
    );
    let j: Value = serde_json::from_str(&exp.stdout).unwrap();
    assert_eq!(j["ok"], true, "{j}");
    assert_eq!(j["exported_keys"], 7, "{j}");
    assert_eq!(j["custom_resources"], 4, "{j}");
    assert_eq!(j["skipped"], 0, "{j}");

    // Export: K3s CR layout, same values and revisions.
    let exported = bolt::read_etcd(&fs::read(&etcd).unwrap()).unwrap();
    assert!(exported.rejects.is_empty(), "{:?}", exported.rejects.len());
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
    assert_eq!(got, source, "export keeps keys, values and revisions");

    // Import back: nothing rejected, revisions shifted by the reported offset.
    let dd = root.join("reimport");
    let imp = cli(&[
        "migrate",
        "import-snapshot",
        s(&etcd),
        "--data-dir",
        s(&dd),
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ]);
    assert_eq!(
        imp.code, 0,
        "import stdout={} stderr={}",
        imp.stdout, imp.stderr
    );
    let ij: Value = serde_json::from_str(&imp.stdout).unwrap();
    assert_eq!(ij["ok"], true, "{ij}");
    assert_eq!(ij["crds"], 3, "{ij}");
    assert_eq!(ij["custom_resources"], 4, "{ij}");
    assert_eq!(ij["rejected"], 0, "{ij}");
    assert_eq!(ij["skipped"], 0, "{ij}");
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
    assert_eq!(back, source, "import keeps keys, values and revisions");
}
