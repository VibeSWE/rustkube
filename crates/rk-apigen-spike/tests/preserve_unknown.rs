//! `x-kubernetes-preserve-unknown-fields`: a message flagged `PRESERVE_UNKNOWN` keeps unknown
//! JSON members and re-emits the whole object the way kube-apiserver emits unstructured
//! content (keys sorted, last duplicate wins, int64 kept, other numbers via float64, strings
//! HTML-safe re-escaped). Expected bytes come from `oracle unstructured testdata/preserve`:
//!
//! * `X.out.json`: `UnstructuredJSONScheme` decode + encode, as for a custom resource
//!   (wire bytes, trailing newline included);
//! * `X.strict.txt`: `fieldValidation=Strict` findings, i.e. `sigs.k8s.io/json`
//!   `UnmarshalStrict` into `map[string]interface{}` (what the JSON serializer does for
//!   unstructured objects), one per line;
//! * `X.error.txt`: upstream rejects the document;
//! * `X.json2json.json`: upstream's decode + encode of `X.out.json` when it differs from
//!   `X.out.json` (a float `-0` comes back as the integer `0`).
//!
//! No core/v1 type sets the flag, so the message here is hand-written exactly like
//! `generated.rs` would emit it: offset-indexed tables plus accessor `match`es, with an
//! inline `TypeMeta` like every custom resource.

use std::fmt::Write as _;
use std::path::Path;

use rk_apigen_spike::TypeMeta;
use rk_apigen_spike::json::{self, DecodeError, FieldValidation, StrictKind};
use rk_apigen_spike::model::{FieldMut, FieldRef, Message, UnknownFields};
use rk_apigen_spike::schema::{
    FieldDesc, INLINE, Kind, MessageDesc, OMIT_EMPTY, PRESERVE_UNKNOWN, Schema,
};

static NAMES: [u8; 23] = *b"PreserveDocnamereplicas";
static FIELDS: [FieldDesc; 3] = [
    FieldDesc::new(0, 0, 0, Kind::Msg, INLINE),
    FieldDesc::new(1, 11, 4, Kind::Str, OMIT_EMPTY),
    FieldDesc::new(2, 15, 8, Kind::OptI64, OMIT_EMPTY),
];
static ORDER: [u8; 2] = [1, 2];
static LUT: [u8; 3] = [255, 1, 2];
static DESC: MessageDesc = MessageDesc::new(0, 11, 0, 3, 0, 2, 0, 2).with_flags(PRESERVE_UNKNOWN);

#[derive(Default)]
struct PreserveDoc {
    type_meta: TypeMeta,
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
            0 => FieldRef::Msg(&self.type_meta),
            1 => FieldRef::Str(&self.name),
            2 => FieldRef::OptI64(self.replicas),
            _ => FieldRef::Absent,
        }
    }

    fn field_mut(&mut self, i: usize) -> FieldMut<'_> {
        match i {
            0 => FieldMut::Msg(&mut self.type_meta),
            1 => FieldMut::Str(&mut self.name),
            2 => FieldMut::OptI64(&mut self.replicas),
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

/// Decodes with `Warn` (findings returned, never fatal) and re-encodes.
fn roundtrip(input: &[u8]) -> Result<(PreserveDoc, Vec<u8>, Vec<String>), DecodeError> {
    let mut doc = PreserveDoc::default();
    let issues = json::decode(input, &mut doc, FieldValidation::Warn)?;
    assert!(
        !issues.iter().any(|i| i.kind == StrictKind::Unknown),
        "preserved members reported as unknown: {issues:?}"
    );
    let mut out = Vec::new();
    json::encode(&doc, &mut out).expect("encode");
    Ok((doc, out, issues.iter().map(ToString::to_string).collect()))
}

#[test]
fn preserved_unknown_fields_match_upstream_unstructured() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/preserve");
    let (mut n, mut rejected, mut with_findings) = (0, 0, 0);
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .expect("read testdata/preserve")
        .map(|e| e.expect("dir entry").path())
        .collect();
    paths.sort();
    for path in paths {
        let name = path.display().to_string();
        let Some(base) = name.strip_suffix(".in.json") else {
            continue;
        };
        n += 1;
        let input = std::fs::read(&path).expect("read input");
        if std::fs::read(format!("{base}.error.txt")).is_ok() {
            rejected += 1;
            assert!(
                roundtrip(&input).is_err(),
                "{name}: upstream rejects it, we accepted"
            );
            assert!(
                json::decode(&input, &mut PreserveDoc::default(), FieldValidation::Ignore).is_err()
            );
            continue;
        }
        let want = std::fs::read(format!("{base}.out.json"))
            .expect("upstream output (run `oracle unstructured`)");
        let (_, got, findings) = roundtrip(&input).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&want),
            "{name}"
        );
        let want_findings =
            std::fs::read_to_string(format!("{base}.strict.txt")).unwrap_or_default();
        let got_findings = findings.iter().fold(String::new(), |mut s, f| {
            #[allow(clippy::let_underscore_must_use)]
            let _ = writeln!(s, "{f}");
            s
        });
        assert_eq!(
            got_findings, want_findings,
            "{name}: fieldValidation findings"
        );
        if !want_findings.is_empty() {
            with_findings += 1;
            match json::decode(&input, &mut PreserveDoc::default(), FieldValidation::Strict) {
                Err(DecodeError::Strict(issues)) => {
                    assert_eq!(issues.len(), want_findings.lines().count(), "{name}");
                }
                r => panic!("{name}: Strict must reject, got {r:?}"),
            }
        }
        // Upstream's own second pass (`X.json2json.json`, written only when it differs:
        // a float `-0` is re-read by PreserveInts as the integer 0).
        let want_again = std::fs::read(format!("{base}.json2json.json")).unwrap_or(want.clone());
        let (_, again, _) = roundtrip(&want).expect("re-decode upstream output");
        assert_eq!(
            String::from_utf8_lossy(&again),
            String::from_utf8_lossy(&want_again),
            "{name}: re-encoding upstream output must match upstream's second pass"
        );
    }
    assert!(n >= 6, "expected >= 6 preserve cases, found {n}");
    assert!(rejected >= 1, "expected an upstream-rejected case");
    assert!(with_findings >= 2, "expected cases with strict findings");
}

#[test]
fn known_fields_stay_typed_and_last_duplicate_wins() {
    let (doc, out, findings) = roundtrip(
        br#"{"name":"a","replicas":1,"x":1,"name":"b","replicas":7,"x":[2],"kind":"K","apiVersion":"g/v1"}"#,
    )
    .unwrap();
    assert_eq!(doc.name, "b");
    assert_eq!(doc.replicas, Some(7));
    assert_eq!(doc.type_meta.kind, "K");
    assert_eq!(
        doc.unknown.members.iter().collect::<Vec<_>>(),
        [(&"x".to_owned(), &b"[2]".to_vec())]
    );
    // Regression (finding 9): inline TypeMeta members are flattened into the sorted output.
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "{\"apiVersion\":\"g/v1\",\"kind\":\"K\",\"name\":\"b\",\"replicas\":7,\"x\":[2]}\n"
    );
    assert_eq!(
        findings,
        [
            "duplicate field \"name\"",
            "duplicate field \"replicas\"",
            "duplicate field \"x\""
        ]
    );
}

/// Regression (finding 3): duplicate keys inside preserved subtrees are strict findings
/// with full paths, deduplicated, in encounter order.
#[test]
fn duplicates_inside_preserved_subtrees_are_reported() {
    let (_, out, findings) =
        roundtrip(br#"{"x":{"a":1,"a":2,"l":[{"b":1,"b":2}]},"x":{"a":{"c":1,"c":2,"c":3}}}"#)
            .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "{\"x\":{\"a\":{\"c\":3}}}\n"
    );
    assert_eq!(
        findings,
        [
            "duplicate field \"x.a\"",
            "duplicate field \"x.l[0].b\"",
            "duplicate field \"x\"",
            "duplicate field \"x.a.c\"",
        ]
    );
    // Ignore mode decodes identically and reports nothing.
    let mut doc = PreserveDoc::default();
    assert_eq!(
        json::decode(br#"{"x":{"a":1,"a":2}}"#, &mut doc, FieldValidation::Ignore),
        Ok(Vec::new())
    );
}

/// Regression (finding 4): `1e400` used to become `{"x":inf}` (invalid JSON).
#[test]
fn float_overflow_in_preserved_value_is_a_decode_error() {
    for input in [
        &br#"{"x":1e400}"#[..],
        br#"{"x":-1e400}"#,
        br#"{"x":[{"y":1e309}]}"#,
    ] {
        let mut doc = PreserveDoc::default();
        assert!(
            json::decode(input, &mut doc, FieldValidation::Ignore).is_err(),
            "{}",
            String::from_utf8_lossy(input)
        );
    }
}

/// Regression (finding 5): 512-level preserved nesting must decode on a 256 KiB thread in
/// debug builds (the old recursive canonicalizer needed ~740 KiB).
#[test]
fn deep_preserved_nesting_on_small_stack() {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let depth = 512;
            let doc = format!(
                "{{\"kind\":\"Doc\",\"deep\":{}1{}}}",
                "[{\"a\":".repeat(depth / 2),
                "}]".repeat(depth / 2)
            );
            let (_, out, findings) = roundtrip(doc.as_bytes()).expect("decode");
            assert!(findings.is_empty());
            assert_eq!(out.len(), doc.len() + 1);
        })
        .expect("spawn")
        .join()
        .expect("no stack overflow");
}
