//! `x-kubernetes-preserve-unknown-fields`: a message flagged `PRESERVE_UNKNOWN` keeps unknown
//! JSON members and re-emits the whole object the way kube-apiserver emits unstructured
//! content (keys sorted, last duplicate wins, int64 kept, other numbers via float64, strings
//! HTML-safe re-escaped). Expected bytes come from `oracle unstructured testdata/preserve`
//! (`UnstructuredJSONScheme` decode + encode, as for a custom resource).
//!
//! No core/v1 type sets the flag, so the message here is hand-written exactly like
//! `generated.rs` would emit it: offset-indexed tables plus accessor `match`es.

use std::path::Path;

use rk_apigen_spike::json::{self, FieldValidation, StrictKind};
use rk_apigen_spike::model::{FieldMut, FieldRef, Message, UnknownFields};
use rk_apigen_spike::schema::{FieldDesc, Kind, MessageDesc, OMIT_EMPTY, PRESERVE_UNKNOWN, Schema};

static NAMES: [u8; 23] = *b"PreserveDocnamereplicas";
static FIELDS: [FieldDesc; 2] = [
    FieldDesc::new(1, 11, 4, Kind::Str, OMIT_EMPTY),
    FieldDesc::new(2, 15, 8, Kind::OptI64, OMIT_EMPTY),
];
static ORDER: [u8; 2] = [0, 1];
static LUT: [u8; 3] = [255, 0, 1];
static DESC: MessageDesc = MessageDesc::new(0, 11, 0, 2, 0, 2, 0, 2).with_flags(PRESERVE_UNKNOWN);

#[derive(Default)]
struct PreserveDoc {
    name: String,
    replicas: Option<i64>,
    unknown: UnknownFields,
}

impl Message for PreserveDoc {
    fn schema(&self) -> Schema {
        Schema::from_tables(&DESC, &NAMES, &FIELDS, &ORDER, &LUT)
    }

    fn field(&self, i: usize) -> FieldRef<'_> {
        match i {
            0 => FieldRef::Str(&self.name),
            1 => FieldRef::OptI64(self.replicas),
            _ => FieldRef::Absent,
        }
    }

    fn field_mut(&mut self, i: usize) -> FieldMut<'_> {
        match i {
            0 => FieldMut::Str(&mut self.name),
            1 => FieldMut::OptI64(&mut self.replicas),
            _ => FieldMut::Absent,
        }
    }

    fn unknown(&self) -> Option<&UnknownFields> {
        Some(&self.unknown)
    }

    fn unknown_mut(&mut self) -> Option<&mut UnknownFields> {
        Some(&mut self.unknown)
    }
}

fn roundtrip(input: &[u8]) -> (PreserveDoc, Vec<u8>) {
    let mut doc = PreserveDoc::default();
    // Warn collects findings without failing; duplicates may be reported, unknowns must not.
    let issues = json::decode(input, &mut doc, FieldValidation::Warn).expect("decode");
    assert!(
        !issues.iter().any(|i| i.kind == StrictKind::Unknown),
        "preserved members reported as unknown: {issues:?}"
    );
    let mut out = Vec::new();
    json::encode(&doc, &mut out).expect("encode");
    (doc, out)
}

#[test]
fn preserved_unknown_fields_match_upstream_unstructured() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/preserve");
    let mut n = 0;
    for entry in std::fs::read_dir(&dir).expect("read testdata/preserve") {
        let path = entry.expect("dir entry").path();
        let name = path.display().to_string();
        let Some(base) = name.strip_suffix(".in.json") else {
            continue;
        };
        n += 1;
        let want = std::fs::read(format!("{base}.out.json"))
            .expect("upstream output (run `oracle unstructured`)");
        let (_, got) = roundtrip(&std::fs::read(&path).expect("read input"));
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&want),
            "{name}"
        );
        let (_, again) = roundtrip(&want);
        assert_eq!(
            again, want,
            "{name}: re-encoding upstream output must be idempotent"
        );
    }
    assert!(n >= 3, "expected >= 3 preserve cases, found {n}");
}

#[test]
fn known_fields_stay_typed_and_last_duplicate_wins() {
    let (doc, _) = roundtrip(br#"{"name":"a","replicas":1,"x":1,"name":"b","replicas":7,"x":[2]}"#);
    assert_eq!(doc.name, "b");
    assert_eq!(doc.replicas, Some(7));
    assert_eq!(doc.unknown.members, vec![("x".to_owned(), b"[2]".to_vec())]);
}
