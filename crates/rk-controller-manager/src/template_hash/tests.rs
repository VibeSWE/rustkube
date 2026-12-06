//! Golden vectors from the real upstream `controller.ComputeHash` and the
//! apigen-IR generator for [`super::spew_table`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rk_api_core::PodTemplateSpec;
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::Value;

use super::{Kind, Msg, Shape, render, spew_table};
// The entry points every controller calls.
use crate::util::compute_hash;
use crate::workloads::history::{
    daemon_revision_patch, hash_controller_revision, revision_hash, revision_patch,
};

/// Output of `tools/pod-template-hash-golden/run.sh` (upstream v1.37.3
/// `controller.ComputeHash` after a protobuf round trip, as KCM sees it).
const GOLDEN: &str = include_str!("testdata/golden.json");
/// The input corpus the golden file was generated from.
const CORPUS: &str = include_str!("testdata/corpus.json");
/// Checked-in generated table.
const TABLE: &str = include_str!("spew_table.rs");
/// IR the table is generated from.
const IR_TAG: &str = "v1.37.3";

fn decode(template: &Value) -> PodTemplateSpec {
    let raw = serde_json::to_vec(template).unwrap();
    let opts = DecodeOptions {
        validation: FieldValidation::Strict,
        ..DecodeOptions::default()
    };
    let mut warnings = Vec::new();
    let t = rk_wire::decode_json::<PodTemplateSpec>(&raw, &opts, &mut warnings)
        .unwrap_or_else(|e| panic!("decode {template}: {e:?}"));
    assert!(warnings.is_empty(), "{warnings:?}");
    t
}

fn golden() -> Vec<Value> {
    serde_json::from_str::<Value>(GOLDEN)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

/// CD4: every corpus template (nil vs empty lists/maps, pointers to zero
/// values, quantities on both `ParseQuantity` paths and with/without the
/// cached string, int-or-string, null timestamps, nested structs, sorted
/// maps, collisionCount nil/0/1/-1/max, realistic nginx / coredns /
/// multi-container pods) hashes exactly like upstream, and the pinned spew
/// dumps match byte for byte.
#[test]
fn cd4_golden_vectors_match_upstream_compute_hash() {
    let cases = golden();
    assert!(cases.len() >= 60, "golden corpus shrank: {}", cases.len());
    let mut failures = Vec::new();
    let mut dumps = 0;
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let cc = c["collisionCount"]
            .as_i64()
            .map(|v| i32::try_from(v).unwrap());
        let t = decode(&c["template"]);
        let got = compute_hash(&t, cc);
        let want = c["hash"].as_str().unwrap();
        if got != want {
            failures.push(format!("{name}: got {got}, upstream {want}"));
        }
        if let Some(dump) = c.get("dump").and_then(Value::as_str) {
            dumps += 1;
            let mut mine = String::new();
            render(&t, &mut mine);
            assert_eq!(mine, dump, "{name}: spew dump differs");
        }
    }
    assert!(dumps >= 5, "too few pinned dumps: {dumps}");
    assert!(
        failures.is_empty(),
        "hash mismatches:\n{}",
        failures.join("\n")
    );
}

/// CD4-R2: every corpus template's StatefulSet `getPatch` bytes
/// (`pkg/controller/statefulset/stateful_set_utils.go:552-571`), DaemonSet
/// `getPatch` bytes (`pkg/controller/daemon/update.go:505-526`), and
/// `history.HashControllerRevision` (`pkg/controller/history/controller_history.go:134-146`,
/// both with `probe == nil` and decimal `collisionCount`) match real upstream
/// v1.37.3 byte for byte.
#[test]
fn cd4_golden_vectors_match_upstream_controller_revision_patch_and_hash() {
    let cases = golden();
    assert!(cases.len() >= 75, "golden corpus shrank: {}", cases.len());
    let mut failures = Vec::new();
    let mut sts_ds_diff = 0usize;
    let mut nil_probes = 0usize;
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let cc = c["collisionCount"]
            .as_i64()
            .map(|v| i32::try_from(v).unwrap());
        let t = decode(&c["template"]);
        let sts_patch = revision_patch(&t);
        let want_sts_patch = c["stsPatch"].as_str().unwrap();
        if sts_patch.as_slice() != want_sts_patch.as_bytes() {
            failures.push(format!(
                "{name}: stsPatch differs\n  got:  {}\n  want: {want_sts_patch}",
                String::from_utf8_lossy(&sts_patch)
            ));
        }
        let ds_patch = daemon_revision_patch(&t);
        let want_ds_patch = c
            .get("dsPatch")
            .and_then(Value::as_str)
            .unwrap_or(want_sts_patch);
        if want_ds_patch != want_sts_patch {
            sts_ds_diff += 1;
        }
        if ds_patch.as_slice() != want_ds_patch.as_bytes() {
            failures.push(format!(
                "{name}: dsPatch differs\n  got:  {}\n  want: {want_ds_patch}",
                String::from_utf8_lossy(&ds_patch)
            ));
        }
        let got_hash = hash_controller_revision(&sts_patch, cc);
        let want_hash = c["stsRevisionHash"].as_str().unwrap();
        if got_hash != want_hash {
            failures.push(format!(
                "{name}: stsRevisionHash(cc={cc:?}): got {got_hash}, upstream {want_hash}"
            ));
        }
        if cc.is_none() {
            nil_probes += 1;
            let got_h0 = revision_hash(&sts_patch, 0);
            let want_h0 = c["stsRevisionHash0"].as_str().unwrap();
            if got_h0 != want_h0 {
                failures.push(format!(
                    "{name}: stsRevisionHash(cc=0): got {got_h0}, upstream {want_h0}"
                ));
            }
        }
    }
    assert!(
        sts_ds_diff >= 1,
        "corpus must cover StatefulSet float64 vs DaemonSet int64 patch difference"
    );
    assert!(nil_probes >= 10, "too few nil-probe cases: {nil_probes}");
    assert!(
        failures.is_empty(),
        "ControllerRevision mismatches:\n{}",
        failures.join("\n")
    );
}

/// The golden file was generated from exactly the checked-in corpus.
#[test]
fn golden_file_matches_corpus() {
    let corpus: Vec<Value> = serde_json::from_str(CORPUS).unwrap();
    let golden = golden();
    assert_eq!(corpus.len(), golden.len());
    for (c, g) in corpus.iter().zip(&golden) {
        assert_eq!(c["name"], g["name"]);
        assert_eq!(c["template"], g["template"]);
        assert_eq!(c["collisionCount"], g["collisionCount"]);
    }
}

/// Every member of the wire JSON of every corpus template is described by
/// the spew table (a member the table does not know would silently drop
/// out of the hash).
#[test]
fn spew_table_covers_every_wire_field() {
    fn walk(
        msg: &'static Msg,
        obj: &serde_json::Map<String, Value>,
        path: &str,
        out: &mut Vec<String>,
    ) {
        let mut known = BTreeSet::new();
        collect_keys(msg, &mut known);
        for (k, v) in obj {
            if !known.contains(k.as_str()) {
                out.push(format!("{path}.{k}"));
                continue;
            }
            let Some(f) = find(msg, k) else { continue };
            let Kind::Msg(m) = f.kind else { continue };
            let p = format!("{path}.{k}");
            match (f.shape, v) {
                (Shape::List, Value::Array(items)) => {
                    for item in items {
                        if let Some(o) = item.as_object() {
                            walk(m, o, &p, out);
                        }
                    }
                }
                (_, Value::Object(o)) => walk(m, o, &p, out),
                _ => {}
            }
        }
    }
    fn collect_keys(msg: &Msg, out: &mut BTreeSet<&'static str>) {
        for f in msg.fields {
            match (f.inline, f.kind) {
                (true, Kind::Msg(m)) => collect_keys(m, out),
                _ => {
                    out.insert(f.json);
                }
            }
        }
    }
    fn find(msg: &'static Msg, key: &str) -> Option<&'static super::Field> {
        msg.fields.iter().find_map(|f| match (f.inline, f.kind) {
            (true, Kind::Msg(m)) => find(m, key),
            _ => (f.json == key).then_some(f),
        })
    }
    let mut unknown = Vec::new();
    for c in golden() {
        let t = decode(&c["template"]);
        let mut raw = Vec::new();
        rk_wire::encode_json(&t, &mut raw).unwrap();
        let v: Value = serde_json::from_slice(&raw).unwrap();
        walk(
            &spew_table::CORE_V1_POD_TEMPLATE_SPEC,
            v.as_object().unwrap(),
            "",
            &mut unknown,
        );
    }
    assert!(
        unknown.is_empty(),
        "fields missing from the spew table: {unknown:?}"
    );
}

/// Upgrade-safety building block: the hash depends only on the template,
/// so a template that already carries an (old) `pod-template-hash` label
/// hashes differently — callers must strip it, exactly like upstream,
/// which hashes the Deployment's own (label-free) template.
#[test]
fn hash_label_changes_hash() {
    let mut t = PodTemplateSpec::default();
    let h = compute_hash(&t, None);
    t.metadata.labels = Some(BTreeMap::from([(
        "pod-template-hash".to_owned(),
        "6b5fff4b55".to_owned(),
    )]));
    assert_ne!(compute_hash(&t, None), h);
}

// ---------------------------------------------------------------------------
// Generator: apigen IR -> spew_table.rs
// ---------------------------------------------------------------------------

fn ir_group(file: &str) -> BTreeMap<String, Value> {
    let path = format!(
        "{}/../../apigen/ir/{IR_TAG}/{file}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let v: Value = serde_json::from_slice(&raw).unwrap();
    v["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["name"].as_str().unwrap().to_owned(), m.clone()))
        .collect()
}

/// `core/v1.PodTemplateSpec` -> `CORE_V1_POD_TEMPLATE_SPEC`.
fn static_name(key: &str) -> String {
    let (group, name) = key.split_once('.').unwrap();
    let mut out = group.replace('/', "_").to_ascii_uppercase();
    out.push('_');
    let chars: Vec<char> = name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let boundary = c.is_ascii_uppercase()
            && prev.is_some_and(|p| {
                p.is_ascii_lowercase()
                    || p.is_ascii_digit()
                    || (p.is_ascii_uppercase() && next.is_some_and(|n| n.is_ascii_lowercase()))
            });
        if boundary {
            out.push('_');
        }
        out.push(c.to_ascii_uppercase());
    }
    out
}

/// Renders `spew_table.rs` from the apigen IR, walking every struct reachable
/// from `core/v1.PodTemplateSpec`.
fn generate_table() -> String {
    let groups: BTreeMap<&str, BTreeMap<String, Value>> = BTreeMap::from([
        ("core/v1", ir_group("core_v1")),
        ("meta/v1", ir_group("meta_v1")),
    ]);
    let mut todo = vec!["core/v1.PodTemplateSpec".to_owned()];
    let mut msgs: BTreeMap<String, Value> = BTreeMap::new();
    while let Some(key) = todo.pop() {
        if msgs.contains_key(&key) {
            continue;
        }
        let (group, name) = key.split_once('.').unwrap();
        let m = groups
            .get(group)
            .and_then(|g| g.get(name))
            .unwrap_or_else(|| panic!("IR message {key} not found"))
            .clone();
        for f in m["fields"].as_array().unwrap() {
            if let Some(sub) = f["type"]["msg"].as_str() {
                todo.push(sub.to_owned());
            }
        }
        msgs.insert(key, m);
    }
    let mut names = BTreeSet::new();
    let mut out = String::new();
    writeln!(
        out,
        "//! @generated from `apigen/ir/{IR_TAG}` by \
         `template_hash::tests::spew_table_is_generated_from_apigen_ir`\n\
         //! (`RK_BLESS_SPEW_TABLE=1 cargo test -p rk-controller-manager --lib spew_table`).\n\
         //! Do not edit. Go struct layouts reachable from `core/v1.PodTemplateSpec`.\n\
         \n\
         use super::{{Field, Kind, Msg, Shape}};\n"
    )
    .unwrap();
    for (key, m) in &msgs {
        let sname = static_name(key);
        assert!(
            names.insert(sname.clone()),
            "static name collision: {sname}"
        );
        writeln!(out, "/// `{key}`.").unwrap();
        writeln!(out, "pub(super) static {sname}: Msg = Msg {{ fields: &[").unwrap();
        for f in m["fields"].as_array().unwrap() {
            let go = f["go"].as_str().unwrap();
            let json = f["json"].as_str().unwrap_or_default();
            let inline = f["inline"].as_bool().unwrap_or(false);
            assert!(inline || !json.is_empty(), "{key}.{go}: no JSON name");
            let go_type = f["go_type"].as_str().unwrap();
            let shape = match f["type"]["shape"].as_str().unwrap() {
                "value" => "Value",
                "ptr" => "Ptr",
                "list" => "List",
                "map" => "Map",
                s => panic!("{key}.{go}: unsupported shape {s}"),
            };
            let kind = match f["type"]["kind"].as_str().unwrap() {
                "str" => "Str".to_owned(),
                "bool" => "Bool".to_owned(),
                "i32" | "i64" => "Int".to_owned(),
                "quantity" => "Quantity".to_owned(),
                "int_or_string" => "IntOrString".to_owned(),
                "time" => "Time".to_owned(),
                "fields_v1" => "FieldsV1".to_owned(),
                "msg" => format!("Msg(&{})", static_name(f["type"]["msg"].as_str().unwrap())),
                k => panic!("{key}.{go}: unsupported kind {k}"),
            };
            if shape == "Map" {
                assert!(
                    go_type.starts_with("map[string]") || go_type == "v1.ResourceList",
                    "{key}.{go}: non-string map key {go_type}"
                );
            }
            writeln!(
                out,
                "    Field {{ go: {go:?}, json: {json:?}, go_type: {go_type:?}, shape: Shape::{shape}, kind: Kind::{kind}, inline: {inline} }},"
            )
            .unwrap();
        }
        writeln!(out, "] }};").unwrap();
    }
    out
}

#[test]
fn spew_table_is_generated_from_apigen_ir() {
    let want = generate_table();
    if std::env::var_os("RK_BLESS_SPEW_TABLE").is_some() {
        let path = format!(
            "{}/src/template_hash/spew_table.rs",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::write(path, &want).unwrap();
        return;
    }
    assert!(
        TABLE == want,
        "spew_table.rs is stale: rerun with RK_BLESS_SPEW_TABLE=1"
    );
}

#[test]
fn static_names() {
    assert_eq!(
        static_name("core/v1.PodTemplateSpec"),
        "CORE_V1_POD_TEMPLATE_SPEC"
    );
    assert_eq!(
        static_name("core/v1.HTTPGetAction"),
        "CORE_V1_HTTP_GET_ACTION"
    );
    assert_eq!(static_name("meta/v1.ObjectMeta"), "META_V1_OBJECT_META");
    assert_eq!(static_name("core/v1.GRPCAction"), "CORE_V1_GRPC_ACTION");
}
