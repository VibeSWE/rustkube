//! Golden vectors from the real upstream `controller.ComputeHash` and the
//! apigen-IR generator for [`super::spew_table`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rk_api_core::PodTemplateSpec;
use rk_api_meta::schema::{self as apigen, Message, Value as _};
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::Value;

use super::{Kind, Msg, Shape, render, spew_table};
// The entry points every controller calls.
use crate::util::compute_hash;
use crate::workloads::history::{
    daemon_revision_patch, hash_controller_revision, revision_hash, revision_patch,
};

/// Output of `tools/pod-template-hash-golden/run.sh` (upstream v1.38.0
/// `controller.ComputeHash` after a protobuf round trip, as KCM sees it).
const GOLDEN: &str = include_str!("testdata/golden.json");
/// The input corpus the golden file was generated from.
const CORPUS: &str = include_str!("testdata/corpus.json");
/// Checked-in generated table.
const TABLE: &str = include_str!("spew_table.rs");
/// IR the table is generated from.
const IR_TAG: &str = "v1.38.0";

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

/// The spew map dump iterates `serde_json::Map` directly (no sort). That
/// needs a `BTreeMap`-backed `Map`, i.e. serde_json's `preserve_order`
/// feature OFF in the whole build graph (cargo feature unification: one
/// crate enabling it flips it for everyone). `cargo xtask dep-lint` bans it
/// (`Adr020SerdeJsonPreserveOrder`); this test pins the property itself:
/// keys inserted out of order iterate exactly as the old
/// collect + `sort_unstable_by(as_bytes)` render ordered them.
#[test]
fn serde_json_map_iterates_in_byte_order() {
    let inserted = [
        "b",
        "a",
        "B",
        "aa",
        "\u{e9}",
        "Z",
        "a-b",
        "",
        "kubernetes.io/os",
        "app",
    ];
    let mut map = serde_json::Map::new();
    for k in inserted {
        map.insert(k.to_owned(), Value::Null);
    }
    let iterated: Vec<&str> = map.keys().map(String::as_str).collect();
    // The removed render step, kept as the reference.
    let mut old_sorted: Vec<&str> = inserted.to_vec();
    old_sorted.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    assert_eq!(iterated, old_sorted);
    assert_eq!(
        iterated,
        [
            "",
            "B",
            "Z",
            "a",
            "a-b",
            "aa",
            "app",
            "b",
            "kubernetes.io/os",
            "\u{e9}"
        ]
    );
    assert!(super::keys_ascending(&map));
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
/// v1.38.0 byte for byte.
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

/// W2-8 P2: non-null `metav1.Time` (`creationTimestamp`) renders Go's
/// initialised UTC `time.Local` (`name:(string)UTC`) with `wall:(uint64)0`
/// (`time_proto.go:74`, `time/zoneinfo_unix.go:68`).
#[test]
fn non_null_creation_timestamp_uses_initialized_utc_location() {
    let cases = golden();
    let d1_v2 = cases
        .iter()
        .find(|c| {
            c["template"]["spec"]["containers"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|ct| ct["env"].as_array())
                .and_then(|e| e.first())
                .is_some_and(|e| e["name"] == "V" && e["value"] == "v2")
        })
        .expect("d1 V=v2 case in golden corpus");
    let base = decode(&d1_v2["template"]);
    assert_eq!(compute_hash(&base, None), "7dd5dd5fd7");

    let mut with_ts = base.clone();
    with_ts.metadata.creation_timestamp = rk_api_meta::Time::parse("2020-01-01T00:00:00Z").unwrap();
    let mut dump = String::new();
    render(&with_ts, &mut dump);
    assert!(
        dump.contains(
            "CreationTimestamp:(v1.Time){Time:(time.Time){wall:(uint64)0 ext:(int64)63713433600 \
             loc:(*time.Location){name:(string)UTC zone:([]time.zone)<nil> \
             tx:([]time.zoneTrans)<nil> extend:(string) cacheStart:(int64)0 \
             cacheEnd:(int64)0 cacheZone:(*time.zone)<nil>}}}"
        ),
        "unexpected CreationTimestamp dump: {dump}"
    );
    assert_eq!(compute_hash(&with_ts, None), "6c4468fc75");

    // Protobuf `Time.Unmarshal` drops sub-second nanos (`time_proto.go:74`).
    let mut with_nanos = base;
    with_nanos.metadata.creation_timestamp =
        rk_api_meta::Time::parse("2020-01-01T00:00:00.123456Z").unwrap();
    assert_eq!(compute_hash(&with_nanos, None), "6c4468fc75");
}

/// W2-8 P2: `FieldsV1` preserves verbatim `FieldsV1::raw()` bytes rather than
/// re-sorting keys (`apimachinery/pkg/apis/meta/v1/helpers.go:297`).
#[test]
fn fields_v1_preserves_raw_byte_order() {
    use rk_api_meta::{FieldsV1, ManagedFieldsEntry};

    let raw_za = br#"{"f:z":{},"f:a":{}}"#;
    let raw_az = br#"{"f:a":{},"f:z":{}}"#;

    let make = |raw: &[u8]| {
        let mut t = PodTemplateSpec::default();
        t.metadata.managed_fields.push(ManagedFieldsEntry {
            manager: "kubectl".to_owned(),
            operation: "Update".to_owned(),
            api_version: "apps/v1".to_owned(),
            fields_type: "FieldsV1".to_owned(),
            fields_v1: Some(FieldsV1::new(raw.to_vec())),
            ..ManagedFieldsEntry::default()
        });
        t
    };

    let t_za = make(raw_za);
    let t_az = make(raw_az);
    let mut dump_za = String::new();
    let mut dump_az = String::new();
    render(&t_za, &mut dump_za);
    render(&t_az, &mut dump_az);

    let expected_za: String = raw_za
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        dump_za.contains(&format!("{{Raw:([]uint8)[{expected_za}]}}")),
        "FieldsV1 raw byte order lost: {dump_za}"
    );
    assert_ne!(dump_za, dump_az);
    assert_ne!(compute_hash(&t_za, None), compute_hash(&t_az, None));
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

// ---------------------------------------------------------------------------
// G2: typed render (apigen `Message` visitor) vs the wire-JSON oracle
// ---------------------------------------------------------------------------

/// Pairs every generated message reachable from `PodTemplateSpec` with its
/// spew table entry (by type, descending through default values).
struct Layout<'a> {
    kind: Kind,
    path: String,
    seen: &'a mut BTreeSet<u16>,
    errs: &'a mut Vec<String>,
}

impl Layout<'_> {
    fn check<M: Message>(&mut self, msg: &'static Msg) {
        if !self.seen.insert(M::MSG) {
            return;
        }
        let Some(schema) = M::schema() else {
            self.errs
                .push(format!("{}: no generated schema", self.path));
            return;
        };
        if schema.flags & apigen::MSG_JSON_UNION_MASK != 0 {
            self.errs.push(format!("{}: JSON union message", self.path));
        }
        if usize::from(M::FIELD_COUNT) != msg.fields.len() {
            self.errs.push(format!(
                "{}: {} generated fields vs {} spew fields",
                self.path,
                M::FIELD_COUNT,
                msg.fields.len()
            ));
            return;
        }
        let mut members = BTreeSet::new();
        flat_json_members(msg, &mut members, &self.path, self.errs);
        let m = M::default();
        for (i, f) in msg.fields.iter().enumerate() {
            let path = format!("{}.{}", self.path, f.go);
            if schema.json_name(i) != Some(f.json) {
                self.errs.push(format!(
                    "{path}: generated JSON name {:?} vs spew {:?}",
                    schema.json_name(i),
                    f.json
                ));
            }
            if schema.fields[i].has(apigen::INLINE) != f.inline {
                self.errs.push(format!("{path}: inline flag differs"));
            }
            let mut field = Layout {
                kind: f.kind,
                path,
                seen: &mut *self.seen,
                errs: &mut *self.errs,
            };
            assert!(m.visit_field(u8::try_from(i).unwrap(), &mut field));
        }
    }
}

/// The JSON members of `msg`'s object (inline structs flattened) must be
/// unique, or the wire path would read one member for two fields.
fn flat_json_members(
    msg: &'static Msg,
    out: &mut BTreeSet<&'static str>,
    path: &str,
    errs: &mut Vec<String>,
) {
    for f in msg.fields {
        match (f.inline, f.kind) {
            (true, Kind::Msg(m)) => flat_json_members(m, out, path, errs),
            _ => {
                if !out.insert(f.json) {
                    errs.push(format!("{path}: duplicate JSON member {:?}", f.json));
                }
            }
        }
    }
}

impl apigen::FieldVisitor for Layout<'_> {
    fn field<T: apigen::Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self);
    }
}

impl apigen::ValueVisitor for Layout<'_> {
    fn bool(&mut self, _: bool) {}
    fn i32(&mut self, _: i32) {}
    fn i64(&mut self, _: i64) {}
    fn u32(&mut self, _: u32) {}
    fn u64(&mut self, _: u64) {}
    fn f64(&mut self, _: f64) {}
    fn str(&mut self, _: &str) {}
    fn bytes(&mut self, _: &[u8]) {}
    fn well_known<W: apigen::WellKnown>(&mut self, _: &W) {
        if matches!(self.kind, Kind::Msg(_)) {
            self.errs
                .push(format!("{}: well-known value for a struct", self.path));
        }
    }
    fn message<M: Message>(&mut self, _: &M) {
        match self.kind {
            Kind::Msg(msg) => self.check::<M>(msg),
            _ => self
                .errs
                .push(format!("{}: generated message for a non-struct", self.path)),
        }
    }
    fn option<T: apigen::Value + Default>(&mut self, _: Option<&T>) {
        T::default().accept(self);
    }
    fn list<T: apigen::Value + Default>(&mut self, _: &[T]) {
        T::default().accept(self);
    }
    fn map<T: apigen::Value + Default>(&mut self, _: &BTreeMap<String, T>) {
        T::default().accept(self);
    }
}

fn spew_reachable(m: &'static Msg, out: &mut BTreeSet<*const Msg>) {
    if !out.insert(std::ptr::from_ref(m)) {
        return;
    }
    for f in m.fields {
        if let Kind::Msg(sub) = f.kind {
            spew_reachable(sub, out);
        }
    }
}

/// G2 proof obligation for the checked-in generated code: spew field `i` is
/// generated visitor field `i` (same JSON name, same inline flag) for every
/// message reachable from `PodTemplateSpec`, every such message has a schema
/// and is not a JSON union, and no flattened object repeats a member.
#[test]
fn typed_layout_matches_spew_table() {
    let mut seen = BTreeSet::new();
    let mut errs = Vec::new();
    let mut root = Layout {
        kind: Kind::Msg(&spew_table::CORE_V1_POD_TEMPLATE_SPEC),
        path: "PodTemplateSpec".to_owned(),
        seen: &mut seen,
        errs: &mut errs,
    };
    PodTemplateSpec::default().accept(&mut root);
    assert!(errs.is_empty(), "{errs:#?}");
    let mut spew = BTreeSet::new();
    spew_reachable(&spew_table::CORE_V1_POD_TEMPLATE_SPEC, &mut spew);
    assert_eq!(seen.len(), spew.len(), "generated vs spew message count");
}

/// Renders `t` both ways; asserts the typed walk (when it does not bail) and
/// [`render`] equal the wire-JSON oracle byte for byte. `true` when the typed
/// walk rendered.
fn typed_matches_wire(t: &PodTemplateSpec, what: &str) -> bool {
    let mut wire = String::new();
    super::render_wire(t, &mut wire);
    let mut typed = String::new();
    let typed_ok = super::typed::render(t, &mut typed).is_ok();
    if typed_ok {
        assert_eq!(typed, wire, "{what}: typed render differs from wire render");
    }
    let mut via = String::from("prefix|");
    render(t, &mut via);
    assert_eq!(
        via.strip_prefix("prefix|"),
        Some(wire.as_str()),
        "{what}: render differs from wire render"
    );
    typed_ok
}

/// Deterministic random filler over any generated message (xorshift64*).
struct Fill {
    state: u64,
    depth: u32,
}

const FILL_STRS: &[&str] = &[
    "",
    "a",
    "nginx:1.27",
    "<&>",
    "\u{e9}",
    "\u{2028}",
    "q\"\\",
    "two words",
    "\n\t",
];
const FILL_KEYS: &[&str] = &["a", "b", "Z", "", "kubernetes.io/x", "\u{e9}"];
const FILL_QTYS: &[&str] = &[
    "0",
    "1",
    "100m",
    "1Gi",
    "1.5",
    "1e3",
    "0m",
    "-2",
    "12345678901234567890",
    "0.000000001",
    "1Ei",
];

impl Fill {
    fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            depth: 0,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(n).unwrap()).unwrap()
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
}

impl apigen::FieldVisitorMut for Fill {
    fn field<T: apigen::Value + Default>(&mut self, _idx: u8, value: &mut T) {
        value.accept_mut(self);
    }
}

impl apigen::ValueVisitorMut for Fill {
    fn bool(&mut self, v: &mut bool) {
        *v = self.next_u64() & 1 == 1;
    }
    fn i32(&mut self, v: &mut i32) {
        *v = self.pick(&[0, 1, -1, 80, i32::MAX, i32::MIN]);
    }
    fn i64(&mut self, v: &mut i64) {
        *v = self.pick(&[0, 1, -1, 1_700_000_000, i64::MAX, i64::MIN]);
    }
    fn u32(&mut self, v: &mut u32) {
        *v = self.pick(&[0, 1, u32::MAX]);
    }
    fn u64(&mut self, v: &mut u64) {
        *v = self.pick(&[0, 1, u64::MAX]);
    }
    fn f64(&mut self, v: &mut f64) {
        *v = 0.5;
    }
    fn string(&mut self, v: &mut String) {
        *v = self.pick(FILL_STRS).to_owned();
    }
    fn bytes(&mut self, v: &mut Vec<u8>) {
        *v = vec![0, 1, 255];
    }
    fn well_known<W: apigen::WellKnown>(&mut self, v: &mut W) {
        use rk_api_meta::wellknown::GO_ZERO_TIME_SECS;
        use rk_api_meta::{FieldsV1, IntOrString, Quantity, Time, WellKnownMut};
        match WellKnownMut::of(v) {
            Some(WellKnownMut::Time(t)) => {
                let times = [
                    Time::ZERO,
                    Time::from_unix(0, 0),
                    Time::from_unix(1_700_000_000, 0),
                    Time::from_unix(1_700_000_000, 123_456_789),
                    Time::from_unix(GO_ZERO_TIME_SECS, 5),
                    Time::from_unix(253_402_300_799, 0),
                    Time::from_unix(253_402_300_800, 0),
                    Time::from_unix(GO_ZERO_TIME_SECS - 1, 0),
                    Time::from_unix(-1, 999_999_999),
                ];
                *t = self.pick(&times);
            }
            Some(WellKnownMut::Quantity(q)) => {
                let mut x = Quantity::parse(self.pick(FILL_QTYS)).unwrap_or_default();
                if self.below(16) == 0 {
                    // Cached non-zero text over a zero amount (`omitzero`).
                    x = Quantity::parse("1m").unwrap();
                    x.unmarshal_json_null();
                }
                *q = x;
            }
            Some(WellKnownMut::IntOrString(x)) => {
                *x = match self.below(8) {
                    0 => IntOrString::from_int(0),
                    1 => IntOrString::from_int(8080),
                    2 => IntOrString::from_int(-1),
                    3 => IntOrString::from_int(i32::MAX),
                    4 => IntOrString::from_str("http"),
                    5 => IntOrString::from_str(""),
                    6 => IntOrString::from_str("8080"),
                    _ => IntOrString::from_str("<\u{e9}>"),
                };
            }
            Some(WellKnownMut::FieldsV1(f)) => {
                *f = FieldsV1::new(br#"{"f:a":{}}"#.to_vec());
            }
            _ => {}
        }
    }
    fn message<M: Message>(&mut self, v: &mut M) {
        if self.depth >= 8 {
            return;
        }
        self.depth += 1;
        for i in 0..M::FIELD_COUNT {
            // The root fills both fields; deeper messages about a third.
            if self.depth == 1 || self.below(3) == 0 {
                v.visit_field_mut(i, self);
            }
        }
        self.depth -= 1;
    }
    fn option<T: apigen::Value + Default>(&mut self, v: &mut Option<T>) {
        if self.below(3) != 0 {
            let mut x = T::default();
            if self.below(4) != 0 {
                x.accept_mut(self);
            }
            *v = Some(x);
        }
    }
    fn list<T: apigen::Value + Default>(&mut self, v: &mut Vec<T>) {
        for _ in 0..self.below(3) {
            let mut x = T::default();
            x.accept_mut(self);
            v.push(x);
        }
    }
    fn map<T: apigen::Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        for _ in 0..self.below(3) {
            let mut x = T::default();
            x.accept_mut(self);
            v.insert(self.pick(FILL_KEYS).to_owned(), x);
        }
    }
}

/// G2 differential: the typed render equals the wire-JSON render on every
/// corpus template (and never bails there), on a `FieldsV1` template (which
/// must bail to the wire path), and on randomized `PodTemplateSpec`s that
/// reach every generated field shape; [`render`] equals the oracle always.
#[test]
fn typed_render_matches_wire_render() {
    for c in golden() {
        let name = c["name"].as_str().unwrap().to_owned();
        let t = decode(&c["template"]);
        assert!(typed_matches_wire(&t, &name), "{name}: typed render bailed");
    }

    let mut managed = PodTemplateSpec::default();
    managed
        .metadata
        .managed_fields
        .push(rk_api_meta::ManagedFieldsEntry {
            fields_v1: Some(rk_api_meta::FieldsV1::new(br#"{"f:a":{}}"#.to_vec())),
            ..rk_api_meta::ManagedFieldsEntry::default()
        });
    assert!(!typed_matches_wire(&managed, "managedFields"));

    let (mut typed, mut bailed) = (0_u32, 0_u32);
    for seed in 1..=256_u64 {
        let mut t = PodTemplateSpec::default();
        t.accept_mut(&mut Fill::new(seed));
        if typed_matches_wire(&t, &format!("random seed {seed}")) {
            typed += 1;
        } else {
            bailed += 1;
        }
    }
    assert!(typed > 0 && bailed > 0, "typed={typed} bailed={bailed}");
}

/// Reference hash via full `String` render + `fnv32a` + `safe_encode_string`.
fn reference_compute_hash(template: &PodTemplateSpec, collision_count: Option<i32>) -> String {
    let mut dump = String::new();
    render(template, &mut dump);
    let cc = collision_count.map(|c| {
        let [b0, b1, b2, b3] = c.to_le_bytes();
        [b0, b1, b2, b3, 0, 0, 0, 0]
    });
    let h = match &cc {
        Some(bytes) => crate::util::fnv32a(&[dump.as_bytes(), bytes]),
        None => crate::util::fnv32a(&[dump.as_bytes()]),
    };
    crate::util::safe_encode_string(&h.to_string())
}

/// Streaming `compute_hash` (both typed and wire-fallback paths) produces the
/// exact same hash string as buffering `render` into a `String` and hashing
/// with `fnv32a` + `safe_encode_string`.
#[test]
fn streaming_compute_hash_matches_buffered_reference() {
    let ccs = [None, Some(0), Some(1), Some(-1), Some(i32::MAX)];
    for c in golden() {
        let name = c["name"].as_str().unwrap();
        let t = decode(&c["template"]);
        for cc in ccs {
            assert_eq!(
                compute_hash(&t, cc),
                reference_compute_hash(&t, cc),
                "{name} cc={cc:?}"
            );
        }
    }

    // Wire-fallback (`FieldsV1`) path.
    let mut managed = PodTemplateSpec::default();
    managed
        .metadata
        .managed_fields
        .push(rk_api_meta::ManagedFieldsEntry {
            fields_v1: Some(rk_api_meta::FieldsV1::new(
                br#"{"f:z":{},"f:a":"hello"}"#.to_vec(),
            )),
            ..rk_api_meta::ManagedFieldsEntry::default()
        });
    for cc in ccs {
        assert_eq!(
            compute_hash(&managed, cc),
            reference_compute_hash(&managed, cc),
            "managedFields cc={cc:?}"
        );
    }

    // Randomized templates exercising both typed and wire-fallback paths.
    for seed in 1..=256_u64 {
        let mut t = PodTemplateSpec::default();
        t.accept_mut(&mut Fill::new(seed));
        for cc in [None, Some(0), Some(7)] {
            assert_eq!(
                compute_hash(&t, cc),
                reference_compute_hash(&t, cc),
                "seed={seed} cc={cc:?}"
            );
        }
    }

    // `safe_encode_u32` boundary equivalence.
    for v in [
        0_u32,
        1,
        9,
        10,
        99,
        1_000_000,
        u32::try_from(i32::MAX).unwrap(),
        u32::MAX - 1,
        u32::MAX,
    ] {
        assert_eq!(
            crate::util::safe_encode_u32(v),
            crate::util::safe_encode_string(&v.to_string()),
            "safe_encode_u32({v})"
        );
    }
}
