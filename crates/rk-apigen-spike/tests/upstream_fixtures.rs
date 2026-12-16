//! Byte-for-byte differential tests against upstream Kubernetes (k8s.io/api v0.37.3).
//!
//! Every `*.in.json` / `*.in.pb` under `testdata/` was run through the real kube-apiserver
//! serializers by `oracle fixtures` (see `oracle/fixtures.go` for the file layout). For each
//! case this test checks, in both directions and across both encodings:
//!
//! * decode(input) -> JSON == upstream JSON, -> `k8s\0` protobuf == upstream protobuf;
//! * fieldValidation findings == upstream strict-decoding errors (order + text);
//! * decode(upstream protobuf) -> protobuf (idempotent) and -> JSON == upstream;
//! * decode(upstream JSON) -> JSON (idempotent) and -> protobuf == upstream;
//! * inputs upstream rejects are rejected.
//!
//! `RK_LIVE_DIR=<dir>` additionally runs the same checks over live kube-apiserver captures
//! (`live_captures`, never committed: they contain real cluster data).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::too_many_lines
)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use rk_apigen_spike::json::{self, FieldValidation};
use rk_apigen_spike::{DecodeError, Object, Pod, PodList, envelope};

fn new_object(kind: &str) -> Box<dyn Object> {
    match kind {
        "PodList" => Box::<PodList>::default(),
        _ => Box::<Pod>::default(),
    }
}

/// The kind to decode `input` as: `PodList` when the document's *top-level* `kind` member is
/// `"PodList"`, else `Pod`. An apiserver knows the kind from the request path; the fixtures
/// only need to tell Pods from PodLists. Nested members (labels, annotations, unknown
/// subtrees, string contents) never count.
fn json_kind(input: &[u8]) -> &'static str {
    match json::scan::top_level_string(input, "kind").as_deref() {
        Some("PodList") => "PodList",
        _ => "Pod",
    }
}

#[test]
fn json_kind_tolerates_whitespace() {
    assert_eq!(json_kind(br#"{"kind":"PodList"}"#), "PodList");
    assert_eq!(
        json_kind(b"{ \"kind\" \t:\n \"PodList\" , \"items\": [] }"),
        "PodList"
    );
    assert_eq!(json_kind(br#"{"kind" : "Pod", "x": "\"kind\""}"#), "Pod");
    assert_eq!(
        json_kind(br#"{"metadata":{"name":"kind"},"kind":"Pod"}"#),
        "Pod"
    );
}

/// Regression (Astra 6.2 re-verification P2, `testdata/cases/label-kind-podlist`): a Pod
/// carrying `metadata.labels["kind"] = "PodList"` used to be routed to the PodList decoder
/// by the substring scan. Only top-level members count now; the Pod keeps its labels and
/// spec.
#[test]
fn json_kind_ignores_nested_kind_members() {
    let case = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/cases/label-kind-podlist");
    let input = read(&case.with_extension("in.json")).expect("fixture");
    let want = read(&case.with_extension("out.json")).expect("oracle output");
    assert_eq!(json_kind(&input), "Pod");
    // Also when the nested member is the only `kind` in the document.
    assert_eq!(
        json_kind(br#"{"metadata":{"labels":{"kind" : "PodList"}}}"#),
        "Pod"
    );
    let (obj, warnings) = decode_json(&input, FieldValidation::Strict).expect("decodes as Pod");
    assert!(warnings.is_empty(), "{warnings:?}");
    let got = to_json(obj.as_ref()).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&got),
        String::from_utf8_lossy(&want)
    );
    let text = String::from_utf8(got).unwrap();
    assert!(text.starts_with(r#"{"kind":"Pod","apiVersion":"v1","metadata":{"name":"p","labels":{"app":"web","kind":"PodList"}},"spec":{"containers":[{"name":"c","image":"nginx""#), "{text}");
}

fn pb_kind(input: &[u8]) -> String {
    envelope::open(input)
        .map(|(e, _)| e.kind)
        .unwrap_or_default()
}

fn decode_json(
    input: &[u8],
    mode: FieldValidation,
) -> Result<(Box<dyn Object>, Vec<String>), DecodeError> {
    let mut obj = new_object(json_kind(input));
    let issues = json::decode_object(input, obj.as_mut(), mode)?;
    Ok((obj, issues.iter().map(ToString::to_string).collect()))
}

fn decode_pb(input: &[u8]) -> Result<Box<dyn Object>, String> {
    let mut obj = new_object(&pb_kind(input));
    envelope::decode(input, obj.as_mut()).map_err(|e| e.to_string())?;
    Ok(obj)
}

fn to_json(obj: &dyn Object) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    json::encode_object(obj, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn to_pb(obj: &dyn Object) -> Vec<u8> {
    let mut out = Vec::new();
    envelope::encode(obj, &mut out);
    out
}

fn read(p: &Path) -> Option<Vec<u8>> {
    std::fs::read(p).ok()
}

fn diff(label: &str, got: &[u8], want: &[u8], fails: &mut Vec<String>) -> bool {
    if got == want {
        return true;
    }
    let at = got
        .iter()
        .zip(want)
        .position(|(a, b)| a != b)
        .unwrap_or(got.len().min(want.len()));
    let ctx = |b: &[u8]| {
        let lo = at.saturating_sub(40);
        let hi = (at + 40).min(b.len());
        format!("{:?}", String::from_utf8_lossy(&b[lo..hi]))
    };
    fails.push(format!(
        "{label}: first difference at byte {at} (got {} bytes, want {})\n      got:  {}\n      want: {}",
        got.len(),
        want.len(),
        ctx(got),
        ctx(want)
    ));
    false
}

#[derive(Default)]
struct Stats {
    cases: usize,
    /// Byte-for-byte comparisons of an encoded wire document against upstream's bytes.
    wire: usize,
    /// `fieldValidation` checks: Warn findings (exact text + order) and Strict outcome.
    validation: usize,
    /// Inputs upstream rejects (each checked to be rejected too).
    rejected: usize,
    bytes: usize,
}

fn run_case(input_path: &Path, stats: &mut Stats, fails: &mut Vec<String>) {
    let name = input_path.display().to_string();
    let is_json = name.ends_with(".in.json");
    let base = PathBuf::from(name.trim_end_matches(".in.json").trim_end_matches(".in.pb"));
    let with = |ext: &str| PathBuf::from(format!("{}{ext}", base.display()));
    let input = std::fs::read(input_path).expect("read input");
    stats.cases += 1;
    stats.bytes += input.len();

    if let Some(err) = read(&with(".error.txt")) {
        let err = String::from_utf8_lossy(&err);
        stats.rejected += 1;
        let rejected = if is_json {
            match decode_json(&input, FieldValidation::Ignore) {
                Err(_) => true,
                Ok((obj, _)) => err.starts_with("encode json:") && to_json(obj.as_ref()).is_err(),
            }
        } else {
            decode_pb(&input).is_err()
        };
        if !rejected {
            fails.push(format!(
                "{name}: upstream rejects ({}) but we accepted",
                err.trim()
            ));
        }
        return;
    }

    let decoded = if is_json {
        decode_json(&input, FieldValidation::Ignore)
            .map(|(o, _)| o)
            .map_err(|e| e.to_string())
    } else {
        decode_pb(&input)
    };
    let obj = match decoded {
        Ok(o) => o,
        Err(e) => {
            fails.push(format!("{name}: decode failed: {e}"));
            return;
        }
    };
    let out_json = read(&with(".out.json")).unwrap_or_else(|| input.clone());
    let out_pb = read(&with(".out.pb")).unwrap_or_else(|| input.clone());
    let pb2json = read(&with(".pb2json.json")).unwrap_or_else(|| out_json.clone());
    let json2pb = read(&with(".json2pb.pb")).unwrap_or_else(|| out_pb.clone());
    let pb2pb = read(&with(".pb2pb.pb")).unwrap_or_else(|| out_pb.clone());
    let json2json = read(&with(".json2json.json")).unwrap_or_else(|| out_json.clone());

    let cmp = |label: &str,
               got: Result<Vec<u8>, String>,
               want: &[u8],
               stats: &mut Stats,
               fails: &mut Vec<String>| {
        stats.wire += 1;
        match got {
            Ok(g) => {
                diff(&format!("{name} [{label}]"), &g, want, fails);
            }
            Err(e) => fails.push(format!("{name} [{label}]: {e}")),
        }
    };
    cmp(
        "input->json",
        to_json(obj.as_ref()),
        &out_json,
        stats,
        fails,
    );
    cmp("input->pb", Ok(to_pb(obj.as_ref())), &out_pb, stats, fails);

    match decode_pb(&out_pb) {
        Ok(o) => {
            cmp("out.pb->pb", Ok(to_pb(o.as_ref())), &pb2pb, stats, fails);
            cmp("out.pb->json", to_json(o.as_ref()), &pb2json, stats, fails);
        }
        Err(e) => fails.push(format!("{name}: decode upstream pb: {e}")),
    }
    match decode_json(&out_json, FieldValidation::Strict) {
        Ok((o, _)) => {
            cmp(
                "out.json->json",
                to_json(o.as_ref()),
                &json2json,
                stats,
                fails,
            );
            cmp(
                "out.json->pb",
                Ok(to_pb(o.as_ref())),
                &json2pb,
                stats,
                fails,
            );
        }
        Err(e) => fails.push(format!("{name}: decode upstream json: {e}")),
    }

    if is_json {
        let want = read(&with(".strict.txt"))
            .map(|b| String::from_utf8(b).unwrap())
            .unwrap_or_default();
        stats.validation += 2;
        match decode_json(&input, FieldValidation::Warn) {
            Ok((_, warnings)) => {
                let got: String = warnings.iter().fold(String::new(), |mut s, w| {
                    #[allow(clippy::let_underscore_must_use)]
                    let _ = writeln!(s, "{w}");
                    s
                });
                if got != want {
                    fails.push(format!(
                        "{name} [fieldValidation=Warn]:\n  got:\n{got}  want:\n{want}"
                    ));
                }
            }
            Err(e) => fails.push(format!("{name} [fieldValidation=Warn]: {e}")),
        }
        match (
            decode_json(&input, FieldValidation::Strict),
            want.is_empty(),
        ) {
            (Ok(_), true) => {}
            (Err(DecodeError::Strict(issues)), false) if issues.len() == want.lines().count() => {}
            (r, _) => fails.push(format!(
                "{name} [fieldValidation=Strict]: unexpected {:?}",
                r.map(|(_, w)| w)
            )),
        }
    }
}

fn run_dir(dir: &Path, stats: &mut Stats, fails: &mut Vec<String>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read testdata dir")
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            run_dir(&p, stats, fails);
        } else {
            let s = p.display().to_string();
            if s.ends_with(".in.json") || s.ends_with(".in.pb") {
                run_case(&p, stats, fails);
            }
        }
    }
}

fn check(dir: &Path) -> Stats {
    let mut stats = Stats::default();
    let mut fails = Vec::new();
    run_dir(dir, &mut stats, &mut fails);
    println!(
        "{}: {} cases over {} input bytes: {} byte-exact wire comparisons, {} fieldValidation \
         checks (Warn findings + Strict outcome), {} expected rejections",
        dir.display(),
        stats.cases,
        stats.bytes,
        stats.wire,
        stats.validation,
        stats.rejected
    );
    assert!(
        fails.is_empty(),
        "{} mismatches vs upstream:\n{}",
        fails.len(),
        fails.join("\n")
    );
    stats
}

#[test]
fn hand_written_cases_match_upstream() {
    let s = check(&Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/cases"));
    assert!(s.cases >= 20);
}

#[test]
fn randomized_pods_match_upstream() {
    let s = check(&Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fuzz"));
    assert!(s.cases >= 16);
}

#[test]
fn live_captures() {
    match std::env::var_os("RK_LIVE_DIR") {
        Some(dir) => {
            let s = check(Path::new(&dir));
            assert!(s.cases > 0, "RK_LIVE_DIR has no *.in.json / *.in.pb cases");
        }
        None => println!("RK_LIVE_DIR not set; skipping live kube-apiserver captures"),
    }
}

/// Every committed JSON expectation is the unmodified upstream wire output, which
/// `json.Encoder.Encode` terminates with exactly one `\n`.
#[test]
fn json_expectations_end_with_one_newline() {
    let mut n = 0;
    for sub in ["testdata/cases", "testdata/fuzz", "testdata/preserve"] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(sub);
        for e in std::fs::read_dir(&dir).expect("read testdata") {
            let p = e.expect("dir entry").path();
            let name = p.display().to_string();
            let is_output = name.ends_with(".out.json")
                || name.ends_with(".pb2json.json")
                || name.ends_with(".json2json.json");
            if !is_output {
                continue;
            }
            let b = std::fs::read(&p).expect("read");
            assert!(
                b.ends_with(b"\n") && !b.ends_with(b"\n\n"),
                "{name}: upstream wire JSON ends with exactly one newline"
            );
            n += 1;
        }
    }
    assert!(n > 20, "found only {n} JSON expectations");
}

/// Regression (finding 2): upstream `protobuf.Serializer.Decode` calls `Reset()` on the
/// destination before unmarshalling, so decoding an unlabeled Pod into a previously decoded,
/// labeled Pod must not keep the stale labels (or any other field).
#[test]
fn protobuf_decode_resets_reused_destination() {
    let mut labeled = Pod::default();
    json::decode_object(
        br#"{"kind":"Pod","apiVersion":"v1","metadata":{"name":"old","labels":{"app":"x"},"annotations":{"a":"b"}},"spec":{"nodeName":"n1","containers":[{"name":"c","image":"i"}]},"status":{"phase":"Running"}}"#,
        &mut labeled,
        FieldValidation::Strict,
    )
    .expect("decode labeled pod");
    let mut plain = Pod::default();
    json::decode_object(
        br#"{"kind":"Pod","apiVersion":"v1","metadata":{"name":"new"}}"#,
        &mut plain,
        FieldValidation::Strict,
    )
    .expect("decode plain pod");
    let plain_pb = to_pb(&plain);

    // Reuse the labeled object as the destination.
    let mut reused = labeled;
    envelope::decode(&plain_pb, &mut reused).expect("decode into reused destination");
    assert_eq!(reused.metadata.name, "new");
    assert!(reused.metadata.labels.is_empty(), "stale labels survived");
    assert!(
        reused.metadata.annotations.is_empty(),
        "stale annotations survived"
    );
    assert_eq!(reused.spec.node_name, "");
    assert!(
        reused.spec.containers.is_none(),
        "stale containers survived"
    );
    assert_eq!(reused.status.phase, "");
    assert_eq!(to_pb(&reused), plain_pb);
    assert_eq!(to_json(&reused).unwrap(), to_json(&plain).unwrap());
}
