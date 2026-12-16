//! F-320 audit2 R7-1/R7-3 (and the F-333-A2-R3-1 / F-347-A2-1 cases that
//! extend it): both migrate directions copy a stored custom resource's bytes
//! exactly, whatever its current schema's value checks say. Upstream never
//! validates on read and ratchets an unchanged value on update, so it keeps
//! serving such an object; a migration must too. Each case goes through
//! `ctl snapshot save` → `migrate export-snapshot` → `migrate import-snapshot`,
//! by default and with `--skip-rejects`, with nothing rejected or skipped:
//! same keys, bytes and revisions. Value-check failures are only listed
//! (`value_findings`).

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

pub(super) const GROUP: &str = "persisted.example.com";
const CRD_KEYS: &str = "/registry/apiextensions.k8s.io/customresourcedefinitions/";

fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// One stored CRD of [`GROUP`]: `plural`, `kind` and the `spec` properties
/// of its only (storage) version `v1`.
pub(super) struct StoredCrd<'a> {
    pub plural: &'a str,
    pub kind: &'a str,
    pub spec_props: Value,
}

/// One stored custom resource: its CRD's `plural` and `kind`, its name and
/// the exact bytes of its `spec`.
pub(super) struct StoredCr<'a> {
    pub plural: &'a str,
    pub kind: &'a str,
    pub name: &'a str,
    pub spec: &'a str,
}

/// An established CRD as stored, `v1` served and the storage version.
fn crd_bytes(c: &StoredCrd<'_>) -> Vec<u8> {
    let (plural, kind) = (c.plural, c.kind);
    let names = json!({"plural": plural, "singular": plural.trim_end_matches('s'),
        "kind": kind, "listKind": format!("{kind}List")});
    let schema = json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": c.spec_props}}});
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

/// The key and exact stored bytes of `c` (its `spec` spelled as given).
fn cr_bytes(c: &StoredCr<'_>) -> (String, Vec<u8>) {
    let (plural, name) = (c.plural, c.name);
    let key = format!("/registry/crds/{GROUP}/{plural}/default/{name}");
    let obj = format!(
        r#"{{"apiVersion":"{GROUP}/v1","kind":"{}","metadata":{{"name":"{name}","namespace":"default","uid":"uid-{plural}-{name}"}},"spec":{}}}"#,
        c.kind, c.spec
    );
    (key, obj.into_bytes())
}

/// RustKube keeps CRDs as v1 protobuf. Compare the entire typed document,
/// including the schema, defaults, identity and status, in both directions.
/// Custom resources keep their exact bytes in both stores.
pub(super) fn decoded(key: &str, value: &[u8]) -> Value {
    if key.starts_with(CRD_KEYS) {
        let crd = CustomResourceDefinition::decode_from_storage(value, &storage_opts()).unwrap();
        crd_document(crd)
    } else {
        Value::String(String::from_utf8(value.to_vec()).unwrap())
    }
}

/// F-329 exports CRDs to the upstream etcd v1beta1 JSON storage version.
/// Require that format specifically on the export leg. Reading the native
/// snapshot and the reimported snapshot must still use the protobuf decoder.
pub(super) fn exported_value(key: &str, value: &[u8]) -> Value {
    if !key.starts_with(CRD_KEYS) {
        return decoded(key, value);
    }
    let converted = rustkube::migrate::crd_v1beta1::v1beta1_to_v1(value)
        .unwrap()
        .expect("exported CRD must be v1beta1 JSON");
    assert!(!converted.preserve_unknown_fields);
    let mut warnings = Vec::new();
    let crd = rk_wire::decode_json(&converted.json, &storage_opts(), &mut warnings).unwrap();
    assert!(warnings.is_empty());
    crd_document(crd)
}

fn crd_document(mut crd: CustomResourceDefinition) -> Value {
    crd.stamp_type_meta();
    let mut bytes = Vec::new();
    rk_wire::encode_json(&crd, &mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// K3s keeps signed 64-bit integers exact. An integer outside that range
/// is a float64 in a CRD schema. Its storage spelling can differ from the
/// original protobuf's JSON fragment (for example, 2^63 -> 9223372036854776000).
/// Only build this expectation on the source leg, never on custom resources.
fn expect_schema_numbers(value: &mut Value) {
    match value {
        Value::Number(n) if n.is_u64() && !n.is_i64() => {
            let f = n.as_u64().unwrap().to_string().parse::<f64>().unwrap();
            let mut token = Vec::new();
            rk_api_meta::wellknown::write_json_float(f, &mut token);
            *value = serde_json::from_slice(&token).unwrap();
        }
        Value::Array(items) => items.iter_mut().for_each(expect_schema_numbers),
        Value::Object(map) => map.values_mut().for_each(expect_schema_numbers),
        _ => {}
    }
}

#[test]
fn schema_number_expectation_preserves_signed_integers_and_float_neighbors() {
    let mut values = json!([
        9_007_199_254_740_993_i64,
        i64::MAX,
        9_223_372_036_854_775_808_u64,
        9_223_372_036_854_775_809_u64,
        9_223_372_036_854_777_856_u64
    ]);
    expect_schema_numbers(&mut values);
    assert_eq!(
        values,
        json!([
            9_007_199_254_740_993_i64,
            i64::MAX,
            9_223_372_036_854_776_000_u64,
            9_223_372_036_854_776_000_u64,
            9_223_372_036_854_778_000_u64
        ])
    );
}

type Keyspace = BTreeMap<String, (Value, u64, u64)>;

/// Stores `crds` and `crs` (each custom resource written once), then moves
/// the store through save → export → import in both modes, asserting that
/// nothing is rejected or skipped and that keys, bytes and revisions are
/// kept. Returns the export's `value_findings_total` of the default mode.
pub(super) fn round_trip(label: &str, crds: &[StoredCrd<'_>], crs: &[StoredCr<'_>]) -> u64 {
    let root = test_dir(label);
    let src = root.join("src");
    let store = open(&src);
    let put = |key: &str, value: Vec<u8>| {
        let o = store
            .txn_blocking(TxnRequest::put(key.to_owned(), value))
            .unwrap();
        assert!(matches!(o, TxnOutcome::Committed { .. }));
    };
    for c in crds {
        put(&format!("{CRD_KEYS}{}.{GROUP}", c.plural), crd_bytes(c));
    }
    for c in crs {
        let (k, v) = cr_bytes(c);
        put(&k, v);
    }
    let source: Keyspace = {
        let snap = store.mvcc().snapshot();
        snap.iter_prefix(b"/registry/")
            .map(|e| {
                let k = String::from_utf8(e.key.to_vec()).unwrap();
                let mut v = decoded(&k, &e.value);
                if k.starts_with(CRD_KEYS) {
                    for version in v["spec"]["versions"].as_array_mut().unwrap() {
                        expect_schema_numbers(&mut version["schema"]["openAPIV3Schema"]);
                    }
                }
                (k, (v, e.create_rev.get(), e.mod_rev.get()))
            })
            .collect()
    };
    let total = crds.len() + crs.len();
    assert_eq!(source.len(), total, "{label}");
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
    assert_eq!(save.code, 0, "{label} save stderr={}", save.stderr);
    let mut findings = None;
    for (mode, extra) in [("default", None), ("skip-rejects", Some("--skip-rejects"))] {
        let j = export(&root, &rksnap, mode, extra, label);
        assert_eq!(j["exported_keys"], total, "{label} {mode} {j}");
        assert_eq!(j["custom_resources"], crs.len(), "{label} {mode} {j}");
        assert_eq!(j["skipped"], 0, "{label} {mode} {j}");
        let count = j["value_findings_total"].as_u64().unwrap();
        assert_eq!(*findings.get_or_insert(count), count);
        assert_eq!(j["value_findings"].as_array().unwrap().len() as u64, count);
        let etcd = root.join(format!("k3s-{mode}.db"));
        let exported = bolt::read_etcd(&fs::read(&etcd).unwrap()).unwrap();
        assert!(exported.rejects.is_empty(), "{label} {mode}");
        let got: Keyspace = exported
            .kvs
            .iter()
            .map(|kv| {
                let k = String::from_utf8(kv.key.clone()).unwrap();
                let rk = k.replacen(
                    "/registry/",
                    "/registry/crds/",
                    usize::from(!k.starts_with(CRD_KEYS)),
                );
                let v = exported_value(&rk, &kv.value);
                (rk, (v, kv.create_rev, kv.mod_rev))
            })
            .collect();
        assert_eq!(
            got, source,
            "{label} {mode}: export keeps keys, bytes and revisions"
        );
        let (back, report) = import(&root, &etcd, mode, extra, (label, crds.len(), crs.len()));
        assert_eq!(report["value_findings_total"], count);
        assert_eq!(report["value_findings"], j["value_findings"]);
        assert_eq!(
            back, source,
            "{label} {mode}: import keeps keys, bytes and revisions"
        );
    }
    findings.unwrap_or_default()
}

// Every diagnostic on these fixtures must also appear on stderr.
fn check_stderr(report: &Value, stderr: &str) {
    let findings = report["value_findings"].as_array().unwrap();
    if findings.is_empty() {
        assert!(!stderr.contains("value check finding(s)"), "{stderr}");
        return;
    }
    assert!(
        stderr.contains(&format!("{} value check finding(s)", findings.len())),
        "{stderr}"
    );
    for item in findings {
        let field = |key: &str| item[key].as_str().unwrap();
        let line = format!(
            "{} {} {}/{} {}: {}",
            field("kind"),
            field("resource"),
            field("namespace"),
            field("name"),
            field("field"),
            field("reason")
        );
        assert!(stderr.contains(&line), "{line} absent from {stderr}");
    }
}

fn export(
    root: &std::path::Path,
    rksnap: &std::path::Path,
    mode: &str,
    extra: Option<&str>,
    label: &str,
) -> Value {
    let etcd = root.join(format!("k3s-{mode}.db"));
    let mut args = vec![
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(rksnap),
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
        "{label} {mode} export stdout={} stderr={}",
        exp.stdout, exp.stderr
    );
    let j: Value = serde_json::from_str(&exp.stdout).unwrap();
    assert_eq!(j["ok"], true, "{label} {mode} {j}");
    check_stderr(&j, &exp.stderr);
    j
}

fn import(
    root: &std::path::Path,
    etcd: &std::path::Path,
    mode: &str,
    extra: Option<&str>,
    (label, crds, crs): (&str, usize, usize),
) -> (Keyspace, Value) {
    let dd = root.join(format!("reimport-{mode}"));
    let mut args = vec![
        "migrate",
        "import-snapshot",
        s(etcd),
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
        "{label} {mode} import stdout={} stderr={}",
        imp.stdout, imp.stderr
    );
    let ij: Value = serde_json::from_str(&imp.stdout).unwrap();
    assert_eq!(ij["ok"], true, "{label} {mode} {ij}");
    check_stderr(&ij, &imp.stderr);
    assert_eq!(ij["crds"], crds, "{label} {mode} {ij}");
    assert_eq!(ij["custom_resources"], crs, "{label} {mode} {ij}");
    assert_eq!(ij["rejected"], 0, "{label} {mode} {ij}");
    assert_eq!(ij["skipped"], 0, "{label} {mode} {ij}");
    let offset = ij["revision_offset"].as_u64().unwrap();
    let imported = open_imported(&dd);
    let back: Keyspace = {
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
    (back, ij)
}

/// F-320 audit2 R7-3: a `type: number` enum member and a stored value both
/// spelled `9223372036854775809` (rc16 compared them as equal `u64`s; the
/// enum and report now see the same float64 upstream decodes) move unchanged
/// with no finding. F-320 audit2 R7-1: an rc16 object whose
/// `additionalProperties: true` map holds nested data (which upstream request
/// pruning would empty) moves unchanged too, with no finding.
#[test]
fn f320_r7_stored_values_move_unchanged_in_both_modes() {
    let crds = [
        StoredCrd {
            plural: "enums",
            kind: "Enum",
            spec_props: json!({"q": {"type": "number", "enum": [9_223_372_036_854_775_809_u64]}}),
        },
        StoredCrd {
            plural: "maps",
            kind: "Map",
            spec_props: json!({"m": {"type": "object", "additionalProperties": true}}),
        },
    ];
    let crs = [
        StoredCr {
            plural: "enums",
            kind: "Enum",
            name: "big",
            spec: r#"{"q":9223372036854775809}"#,
        },
        StoredCr {
            plural: "maps",
            kind: "Map",
            name: "rc16",
            spec: r#"{"m":{"k":{"count":7}}}"#,
        },
    ];
    let findings = round_trip("persisted-f320-r7", &crds, &crs);
    assert_eq!(findings, 0);
}

/// F-333-A2-R3-1: a `host: [1]` stored while `host` was
/// `type: string, format: hostname` (the kept format admits arrays) moves
/// unchanged after the format was removed, in both modes, with zero skips
/// and identical bytes; it is listed as a finding.
#[test]
fn f333_r3_1_array_stored_under_a_removed_format_moves_unchanged() {
    let crds = [StoredCrd {
        plural: "hosts",
        kind: "Host",
        spec_props: json!({"host": {"type": "string"}}),
    }];
    let crs = [StoredCr {
        plural: "hosts",
        kind: "Host",
        name: "array",
        spec: r#"{"host":[1]}"#,
    }];
    assert_eq!(round_trip("persisted-f333-r3-1", &crds, &crs), 1);
}

/// F-347 audit2 A2-1: Go writes the float64s ±1e20 in fixed point
/// (`100000000000000000000`); sigs.k8s.io/json reads such a literal back as a
/// float64 (`decode.go:928-941`). Stored under `type: number` they move
/// unchanged in both modes, with zero skips, identical bytes and no finding.
#[test]
fn f347_a2_1_go_fixed_point_floats_move_unchanged() {
    let crds = [StoredCrd {
        plural: "floats",
        kind: "Float",
        spec_props: json!({"n": {"type": "number"}}),
    }];
    let crs = [
        StoredCr {
            plural: "floats",
            kind: "Float",
            name: "p1e20",
            spec: r#"{"n":100000000000000000000}"#,
        },
        StoredCr {
            plural: "floats",
            kind: "Float",
            name: "m1e20",
            spec: r#"{"n":-100000000000000000000}"#,
        },
    ];
    assert_eq!(round_trip("persisted-f347-1e20", &crds, &crs), 0);
}

/// F-347 audit2 A2-1: a `type: number` field whose default and enum are
/// spelled `9223372036854775808` (2^63, a float64 to Go) and a stored value
/// Go wrote as `9223372036854776000` (the same float64) move unchanged in
/// both modes; to Go the value is the enum member, so there is no finding.
#[test]
fn f347_a2_1_two_pow_63_default_enum_and_go_spelling_move_unchanged() {
    let crds = [StoredCrd {
        plural: "pows",
        kind: "Pow",
        spec_props: json!({"q": {"type": "number",
            "default": 9_223_372_036_854_775_808_u64,
            "enum": [9_223_372_036_854_775_808_u64]}}),
    }];
    let crs = [StoredCr {
        plural: "pows",
        kind: "Pow",
        name: "go",
        spec: r#"{"q":9223372036854776000}"#,
    }];
    assert_eq!(round_trip("persisted-f347-2p63", &crds, &crs), 0);
}

/// A different float64 at the same magnitude is still a finding. A second
/// enum checks that signed 64-bit integers do not get rounded via float64.
#[test]
fn f347_a2_1_distinct_enum_values_are_still_reported() {
    let crds = [StoredCrd {
        plural: "pows",
        kind: "Pow",
        spec_props: json!({
            "q": {"type": "number", "enum": [9_223_372_036_854_775_808_u64]},
            "i": {"type": "number", "enum": [9_007_199_254_740_993_i64]}
        }),
    }];
    let crs = [StoredCr {
        plural: "pows",
        kind: "Pow",
        name: "different",
        spec: r#"{"q":9223372036854778000,"i":9007199254740992}"#,
    }];
    assert_eq!(round_trip("persisted-f347-different", &crds, &crs), 2);
}
