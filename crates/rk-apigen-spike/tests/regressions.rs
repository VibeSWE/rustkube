//! Regression tests for the Astra 6.2 / DeepSeek 1017 review findings that are easiest to
//! state as direct API checks. Each behaviour asserted here is also covered byte-for-byte by
//! an oracle fixture under `testdata/` (named in the test doc), so the expectations are
//! upstream's, not ours.

#![allow(clippy::panic)]

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use rk_apigen_spike::json::{self, DecodeError, FieldValidation, MAX_STRICT_ISSUES};
use rk_apigen_spike::proto::{ProtoError, put_varint, read_varint};
use rk_apigen_spike::{Pod, Quantity, QuantityError, envelope};

fn pod_json(pod: &Pod) -> String {
    let mut out = Vec::new();
    json::encode_object(pod, &mut out).expect("encode");
    String::from_utf8(out).expect("utf-8")
}

fn warn(input: &str) -> (Pod, Vec<String>) {
    let mut pod = Pod::default();
    let issues = json::decode_object(input.as_bytes(), &mut pod, FieldValidation::Warn)
        .unwrap_or_else(|e| panic!("{e}"));
    (pod, issues.iter().map(ToString::to_string).collect())
}

/// Finding 1 (`testdata/**/*.out.json`): the top-level wire document ends with exactly one
/// `\n`, like `json.Encoder.Encode`.
#[test]
fn json_wire_output_has_trailing_newline() {
    let (pod, _) = warn(r#"{"kind":"Pod","apiVersion":"v1","metadata":{"name":"a"}}"#);
    assert_eq!(
        pod_json(&pod),
        "{\"kind\":\"Pod\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"a\"},\"spec\":{\"containers\":null},\"status\":{}}\n"
    );
}

/// Finding 3 (`testdata/cases/strict-dedup`): `(kind, path)` findings are deduplicated.
#[test]
fn strict_findings_are_deduplicated() {
    let (pod, issues) = warn(
        r#"{"metadata":{"name":"a","name":"b","name":"c","labels":{"k":"1","k":"2","k":"3"}},"foo":1,"foo":2,"foo":3}"#,
    );
    assert_eq!(pod.metadata.name, "c");
    assert_eq!(
        issues,
        [
            "duplicate field \"metadata.name\"",
            "duplicate field \"metadata.labels.k\"",
            "unknown field \"foo\"",
        ]
    );
}

/// Finding 3 (`testdata/cases/strict-cap`): at most 100 findings, the first 100 in order.
#[test]
fn strict_findings_are_capped_at_100() {
    let members: Vec<String> = (0..102).map(|i| format!("\"u{i:03}\":{i}")).collect();
    let input = format!("{{{}}}", members.join(","));
    let (_, issues) = warn(&input);
    assert_eq!(issues.len(), MAX_STRICT_ISSUES);
    assert_eq!(issues[0], "unknown field \"u000\"");
    assert_eq!(issues[99], "unknown field \"u099\"");
    match json::decode_object(
        input.as_bytes(),
        &mut Pod::default(),
        FieldValidation::Strict,
    ) {
        Err(DecodeError::Strict(i)) => assert_eq!(i.len(), 100),
        r => panic!("expected strict rejection, got {r:?}"),
    }
}

/// Finding 7 (`testdata/cases/quantity-canonical`): JSON quantities are canonicalised
/// (`ParseQuantity` + `String()`), with `UnmarshalJSON`'s whitespace trimming.
#[test]
fn json_quantities_are_canonicalised() {
    let (pod, _) = warn(
        r#"{"spec":{"overhead":{"a":"0.5","b":"1000m","c":"2000Mi","d":"0.000","e":" 1.5Gi ","f":"+1","g":0.25}}}"#,
    );
    let got: Vec<(&str, &str)> = pod
        .spec
        .overhead
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("a", "500m"),
            ("b", "1"),
            ("c", "2000Mi"),
            ("d", "0"),
            ("e", "1536Mi"),
            ("f", "+1"),
            ("g", "250m"),
        ]
    );
}

/// Finding 7 (`testdata/cases/quantity-null-divisor`): JSON `null` on a non-pointer
/// Quantity keeps upstream's cached string only when the input was already canonical.
#[test]
fn json_null_on_value_quantity_matches_upstream_cache() {
    let input = |first: &str| {
        format!(
            r#"{{"spec":{{"containers":[{{"name":"c","env":[{{"name":"e","valueFrom":{{"resourceFieldRef":{{"resource":"limits.cpu","divisor":"{first}","divisor":null}}}}}}]}}]}}}}"#
        )
    };
    let divisor = |p: &Pod| {
        p.spec.containers.as_ref().unwrap()[0].env[0]
            .value_from
            .as_ref()
            .unwrap()
            .resource_field_ref
            .as_ref()
            .unwrap()
            .divisor
            .as_str()
            .to_owned()
    };
    assert_eq!(divisor(&warn(&input("1m")).0), "1m");
    assert_eq!(divisor(&warn(&input("0.5")).0), "0");
}

fn key(field: u64, wt: u64) -> Vec<u8> {
    let mut v = Vec::new();
    put_varint(&mut v, (field << 3) | wt);
    v
}

fn ld(field: u64, body: &[u8]) -> Vec<u8> {
    let mut v = key(field, 2);
    put_varint(&mut v, body.len() as u64);
    v.extend_from_slice(body);
    v
}

fn pod_envelope(body: &[u8]) -> Vec<u8> {
    let tm = [ld(1, b"v1"), ld(2, b"Pod")].concat();
    [
        b"k8s\0".to_vec(),
        ld(1, &tm),
        ld(2, body),
        ld(3, b""),
        ld(4, b""),
    ]
    .concat()
}

/// `PodSpec.overhead` (tag 32) entry `name -> Quantity message`.
fn overhead_entry(name: &str, qty_msg: &[u8]) -> Vec<u8> {
    ld(32, &[ld(1, name.as_bytes()), ld(2, qty_msg)].concat())
}

/// Finding 7 (`testdata/cases/crafted-quantities`): protobuf `Quantity.Unmarshal` accepts an
/// empty message as zero, parses `string` verbatim (no trimming) and canonicalises it.
#[test]
fn protobuf_quantities_match_upstream_unmarshal() {
    let spec = [
        overhead_entry("empty", b""),
        overhead_entry("half", &ld(1, b"0.5")),
        overhead_entry("milli", &ld(1, b"1000m")),
    ]
    .concat();
    let mut pod = Pod::default();
    envelope::decode(&pod_envelope(&ld(2, &spec)), &mut pod).expect("decode");
    let got: Vec<(&str, &str)> = pod
        .spec
        .overhead
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(got, [("empty", "0"), ("half", "500m"), ("milli", "1")]);

    for bad in [&b" 1"[..], b"1 ", b"", b"1Kb"] {
        let spec = overhead_entry("x", &ld(1, bad));
        assert_eq!(
            envelope::decode(&pod_envelope(&ld(2, &spec)), &mut Pod::default()),
            Err(ProtoError::BadQuantity),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_eq!(Quantity::parse(" 1"), Err(QuantityError::FormatWrong));
}

/// Finding 8 (`testdata/cases/crafted-varint-overflow`): upstream's generated unmarshalers
/// (k8s.io/api v0.37.3) accept a 10th varint byte > 1 and drop the overflowing bits, so
/// `ff ff ff ff ff ff ff ff ff 02` is `i64::MAX`; an 11th byte is `ErrIntOverflowGenerated`.
#[test]
fn ten_byte_varints_match_upstream_generated_code() {
    let mut ten = vec![0xff; 9];
    ten.push(0x02);
    assert_eq!(read_varint(&ten, &mut 0), Ok(i64::MAX as u64));
    let mut eleven = vec![0xff; 10];
    eleven.push(0x01);
    assert_eq!(
        read_varint(&eleven, &mut 0),
        Err(ProtoError::VarintOverflow)
    );

    let meta = [key(7, 0), ten].concat();
    let mut pod = Pod::default();
    envelope::decode(&pod_envelope(&ld(1, &meta)), &mut pod).expect("decode");
    assert_eq!(pod.metadata.generation, i64::MAX);
}

/// Finding 8: a length prefix larger than the input is rejected without truncation.
#[test]
fn oversized_length_prefix_is_rejected() {
    let mut body = key(1, 2);
    put_varint(&mut body, u64::MAX);
    assert!(envelope::decode(&pod_envelope(&body), &mut Pod::default()).is_err());
    let mut body = key(1, 2);
    put_varint(&mut body, 1 << 40);
    assert!(envelope::decode(&pod_envelope(&body), &mut Pod::default()).is_err());
}

/// Finding 8: duplicate detection in map literals used `Vec::contains` (`O(n²)`). 50 000
/// labels (all distinct, then all repeated) must decode in well under the old quadratic time.
#[test]
fn large_maps_decode_in_linear_time() {
    let n = 50_000;
    let mut input = String::from(r#"{"metadata":{"labels":{"#);
    for i in 0..n {
        if i > 0 {
            input.push(',');
        }
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(input, "\"k{i}\":\"v\"");
    }
    input.push_str(r#","k0":"w"}}}"#);
    let start = Instant::now();
    let (pod, issues) = warn(&input);
    let elapsed = start.elapsed();
    assert_eq!(pod.metadata.labels.len(), n);
    assert_eq!(pod.metadata.labels["k0"], "w");
    assert_eq!(issues, ["duplicate field \"metadata.labels.k0\""]);
    assert!(
        elapsed < Duration::from_secs(5),
        "50k-key map took {elapsed:?}"
    );
}

/// Finding 9 (`testdata/cases/times-go-parse`): `metav1.Time` accepts `,` fractions.
#[test]
fn comma_fractional_seconds_are_accepted() {
    let (pod, _) = warn(r#"{"metadata":{"creationTimestamp":"2024-01-01T00:00:00,5Z"}}"#);
    assert!(pod_json(&pod).contains("\"creationTimestamp\":\"2024-01-01T00:00:00Z\""));
}

// ---- Astra 6.2 re-verification polish ----------------------------------------------------

fn requests_memory(input: &str) -> Result<String, DecodeError> {
    let mut pod = Pod::default();
    json::decode_object(input.as_bytes(), &mut pod, FieldValidation::Strict)?;
    let c = &pod.spec.containers.as_ref().expect("containers")[0];
    Ok(c.resources.requests["memory"].as_str().to_owned())
}

fn memory_pod(q: &str) -> String {
    format!(
        r#"{{"kind":"Pod","apiVersion":"v1","spec":{{"containers":[{{"name":"c","image":"i","resources":{{"requests":{{"memory":"{q}"}}}}}}]}}}}"#
    )
}

/// P1 (`testdata/cases/bad-quantity-no-digits-*`, `quantity-no-digits`): a quantity whose
/// numeric part has no digit is rejected exactly where upstream's `inf.Dec` slow path runs
/// (`"Ei"`, `"+Pi"`, `".Ei"`, `"e-20"`), with upstream's message; the int64 fast path reads
/// the implied `"0"` (`"m"`, `"Ki"`, `"+Ki"`, `"-m"`, `".Ki"`, `"+"`, `"-"`), like Go.
#[test]
fn quantity_without_digits_matches_upstream() {
    for bad in ["Ei", "+Ei", "-Ei", ".Ei", "Pi", "e-20"] {
        match requests_memory(&memory_pod(bad)) {
            Err(DecodeError::Json(e)) => {
                assert_eq!(
                    e.what, "unable to parse numeric part of quantity",
                    "{bad:?}"
                );
            }
            r => panic!("{bad:?}: upstream rejects it, got {r:?}"),
        }
        assert_eq!(Quantity::parse(bad), Err(QuantityError::Numeric), "{bad:?}");
    }
    for zero in ["m", "Ki", "+Ki", "-m", ".Ki", "+", "-"] {
        assert_eq!(
            requests_memory(&memory_pod(zero)).as_deref(),
            Ok("0"),
            "{zero:?}"
        );
    }
}

/// P2 (`testdata/cases/strict-quoted-keys`): finding paths keep empty-key segments and are
/// quoted with Go's `strconv.Quote`, exactly as `sigs.k8s.io/json` prints them.
#[test]
fn strict_findings_quote_paths_like_go() {
    let (_, issues) = warn(
        r#"{"":1,"q\"k":1,"\u0001\t\u2028\\":1,"metadata":{"labels":{"a\"b":"1","a\"b":"2"}},"spec":{"containers":[{"name":"c","\u00a0":1}]}}"#,
    );
    assert_eq!(
        issues,
        [
            r#"unknown field """#,
            r#"unknown field "q\"k""#,
            r#"unknown field "\x01\t\u2028\\""#,
            r#"duplicate field "metadata.labels.a\"b""#,
            r#"unknown field "spec.containers[0].\u00a0""#,
        ]
    );
}

/// P3 (`testdata/cases/depth-10000*`, `bad-depth-10001*`, `testdata/preserve/depth-*`): the
/// whole document is capped at Go's 10 000 nesting levels, counting the schema levels
/// around an unknown (skipped) subtree: depth 10 000 decodes, 10 001 is rejected.
#[test]
fn document_depth_cap_is_exactly_10000() {
    // root { spec { containers [ { -> 4 levels open around "x".
    let pod = |total: usize| {
        let n = total - 4;
        format!(
            r#"{{"spec":{{"containers":[{{"name":"c","x":{}{}}}]}}}}"#,
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    let (_, issues) = warn(&pod(10_000));
    assert_eq!(issues, ["unknown field \"spec.containers[0].x\""]);
    assert!(
        json::decode_object(
            pod(10_001).as_bytes(),
            &mut Pod::default(),
            FieldValidation::Ignore
        )
        .is_err()
    );
}
