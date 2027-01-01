//! Property tests for the `rk-api-meta` well-known codecs and label selectors
//! (graph.yaml `rk-api-meta` exit criteria: Quantity round-trip property tests,
//! metav1.Time/MicroTime formatting).

#![allow(clippy::expect_used)]
// The no-panic properties call decoders on arbitrary bytes and deliberately
// discard the `Result`: only the absence of a panic is asserted.
#![allow(clippy::let_underscore_must_use)]

// `ObjectMeta` validation allocation probes and byte-identity goldens
// (this binary's global allocator lives there).
mod probes;

use std::cmp::Ordering;
use std::collections::BTreeMap;

use proptest::prelude::*;
use rk_api_meta::{
    Duration, Format, IntOrString, LabelSelector, LabelSelectorRequirement, MicroTime, Quantity,
    Time, WireCodec,
};

/// `0001-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z`, the range Go's RFC 3339
/// layout can print and parse back.
const MIN_SECS: i64 = -62_135_596_800;
const MAX_SECS: i64 = 253_402_300_799;

fn quantity_text() -> impl Strategy<Value = String> {
    (
        prop::option::of(prop::sample::select(vec!["+", "-"])),
        "[0-9]{0,22}",
        prop::option::of("[0-9]{0,12}"),
        prop::sample::select(vec![
            "", "n", "u", "m", "k", "M", "G", "T", "P", "E", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei",
            "e3", "E-2", "e0", "e-12", "e30", "e400", "e-400",
        ]),
    )
        .prop_map(|(sign, int, frac, suffix)| {
            let mut s = String::new();
            if let Some(sign) = sign {
                s.push_str(sign);
            }
            s.push_str(&int);
            if let Some(f) = frac {
                s.push('.');
                s.push_str(&f);
            }
            s.push_str(suffix);
            s
        })
}

fn json(c: &dyn WireCodec) -> Vec<u8> {
    let mut v = Vec::new();
    c.write_json(&mut v).expect("json");
    v
}

fn proto(c: &dyn WireCodec) -> Vec<u8> {
    let mut v = Vec::new();
    c.write_proto(&mut v);
    assert_eq!(v.len(), c.proto_len());
    v
}

fn check_quantity_canonical_roundtrip(s: &str) -> Result<(), TestCaseError> {
    if let Ok(q) = Quantity::parse(s) {
        prop_assert_eq!(q.is_zero(), q.as_nanos_i128() == Some(0));
        let again = Quantity::parse(q.as_str()).expect("canonical output parses");
        prop_assert_eq!(again.as_str(), q.as_str());
        prop_assert_eq!(&again, &q);
        // JSON and protobuf both carry the canonical string.
        let mut back = Quantity::default();
        back.read_json(&json(&q)).expect("json back");
        prop_assert_eq!(back.as_str(), q.as_str());
        prop_assert_eq!(&back, &q);
        let mut back = Quantity::default();
        back.read_proto(&proto(&q)).expect("proto back");
        prop_assert_eq!(back.as_str(), q.as_str());
        prop_assert_eq!(&back, &q);
    }
    Ok(())
}

#[test]
fn quantity_canonical_roundtrip_beyond_exa_regressions() {
    for input in [
        "1000E",
        "-1000E",
        "1000000E",
        "1000000000000000000000",
        "1001E",
        "1e21",
        "1e24",
    ] {
        check_quantity_canonical_roundtrip(input).expect(input);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    // ---- Quantity ---------------------------------------------------------

    #[test]
    fn quantity_canonical_is_idempotent_and_roundtrips(s in quantity_text()) {
        check_quantity_canonical_roundtrip(&s)?;
    }

    #[test]
    fn quantity_order_matches_integer_order(a in any::<i64>(), b in any::<i64>(), c in any::<i64>()) {
        let qa = Quantity::new_milli(a, Format::DecimalSI);
        let qb = Quantity::new_milli(b, Format::BinarySI);
        let qc = Quantity::new(c, Format::DecimalExponent);
        prop_assert_eq!(qa.cmp(&qb), a.cmp(&b));
        prop_assert_eq!(qa.as_milli_i64(), Some(a));
        prop_assert_eq!(qc.as_bytes_i64(), Some(c));
        prop_assert_eq!(qc.as_nanos_i128(), Some(i128::from(c) * 1_000_000_000));
        // Transitivity / consistency over the three.
        let mut v = [qa, qb, qc];
        v.sort();
        prop_assert!(v[0] <= v[1] && v[1] <= v[2] && v[0] <= v[2]);
        prop_assert!(v[0].as_nanos_i128() <= v[1].as_nanos_i128());
    }

    #[test]
    fn quantity_order_is_total_on_parsed_values(a in quantity_text(), b in quantity_text()) {
        if let (Ok(qa), Ok(qb)) = (Quantity::parse(&a), Quantity::parse(&b)) {
            prop_assert_eq!(qa.cmp(&qb), qb.cmp(&qa).reverse());
            prop_assert_eq!(qa == qb, qa.cmp(&qb) == Ordering::Equal);
            if let (Some(x), Some(y)) = (qa.as_nanos_i128(), qb.as_nanos_i128()) {
                prop_assert_eq!(qa.cmp(&qb), x.cmp(&y));
            }
            if let Some(sum) = qa.checked_add(&qb) {
                // a + b - b == a, below the 29 orders of magnitude upstream
                // starts to round at.
                let exact = |q: &Quantity| {
                    q.as_nanos_i128().is_some_and(|n| n.unsigned_abs() < 10u128.pow(28))
                };
                if exact(&qa) && exact(&qb) {
                    prop_assert_eq!(&sum.checked_sub(&qb).expect("sub"), &qa);
                }
                prop_assert!(Quantity::parse(sum.as_str()).is_ok(), "{}", sum.as_str());
            }
        }
    }

    #[test]
    fn quantity_arithmetic_matches_integers(a in -(1i64 << 40)..(1i64 << 40), b in -(1i64 << 40)..(1i64 << 40)) {
        let qa = Quantity::new_milli(a, Format::DecimalSI);
        let qb = Quantity::new_milli(b, Format::DecimalSI);
        prop_assert_eq!(qa.checked_add(&qb).and_then(|q| q.as_milli_i64()), Some(a + b));
        prop_assert_eq!(qa.checked_sub(&qb).and_then(|q| q.as_milli_i64()), Some(a - b));
        prop_assert_eq!(qa.is_zero(), a == 0);
    }

    #[test]
    fn quantity_never_panics_on_bytes(b in prop::collection::vec(any::<u8>(), 0..48)) {
        drop(Quantity::parse_bytes(&b));
        let mut q = Quantity::default();
        drop(q.read_json(&b));
        drop(q.read_proto(&b));
        std::hint::black_box(q.as_milli_i64());
    }

    // ---- Time / MicroTime -------------------------------------------------

    #[test]
    fn time_rfc3339_roundtrip(secs in MIN_SECS..=MAX_SECS, nanos in 0i64..1_000_000_000) {
        let t = Time::from_unix(secs, nanos);
        let mut back = Time::ZERO;
        back.read_json(&json(&t)).expect("json back");
        if t.is_zero() {
            prop_assert!(back.is_zero());
        } else {
            // JSON carries seconds only.
            prop_assert_eq!(back, t.truncate_to_seconds());
        }
        let mut pb = Time::ZERO;
        pb.read_proto(&proto(&t)).expect("proto back");
        prop_assert_eq!(pb, if t.is_zero() { Time::ZERO } else { t.truncate_to_seconds() });
        prop_assert_eq!(t.unix_seconds(), secs);
    }

    #[test]
    fn time_parses_nanosecond_fractions(secs in 0..=MAX_SECS, nanos in 0i64..1_000_000_000, comma in any::<bool>()) {
        let mut s = Vec::new();
        Time::from_unix_seconds(secs).write_rfc3339(&mut s);
        s.pop();
        s.extend_from_slice(format!("{}{nanos:09}Z", if comma { ',' } else { '.' }).as_bytes());
        let t = Time::parse(std::str::from_utf8(&s).expect("ascii")).expect("parse");
        prop_assert_eq!((t.unix_seconds(), i64::from(t.nanos())), (secs, nanos));
    }

    #[test]
    fn micro_time_six_digits_and_truncation(secs in MIN_SECS..=MAX_SECS, nanos in 0i64..1_000_000_000) {
        let t = MicroTime::from_unix(secs, nanos);
        let j = json(&t);
        if t.is_zero() {
            prop_assert_eq!(&j[..], b"null");
        } else {
            // "...:ss.uuuuuuZ" — exactly six fractional digits.
            let s = std::str::from_utf8(&j).expect("ascii");
            let dot = s.rfind('.').expect("fraction");
            prop_assert_eq!(&s[dot..], format!(".{:06}Z\"", nanos / 1000));
            let mut back = MicroTime::ZERO;
            back.read_json(&j).expect("json back");
            prop_assert_eq!(back, t.truncate_to_micros());
            prop_assert_eq!(i64::from(back.nanos()), nanos / 1000 * 1000);
        }
        let mut pb = MicroTime::ZERO;
        pb.read_proto(&proto(&t)).expect("proto back");
        prop_assert_eq!(pb, if t.is_zero() { MicroTime::ZERO } else { t.truncate_to_micros() });
    }

    #[test]
    fn times_never_panic_on_strings(s in "\\PC{0,40}", raw in prop::collection::vec(any::<u8>(), 0..40)) {
        drop(Time::parse(&s));
        drop(MicroTime::parse(&s));
        let quoted = format!("{s:?}");
        let (mut t, mut m) = (Time::ZERO, MicroTime::ZERO);
        drop(t.read_json(quoted.as_bytes()));
        drop(m.read_json(quoted.as_bytes()));
        drop(t.read_json(&raw));
        drop(m.read_json(&raw));
        drop(t.read_proto(&raw));
        drop(m.read_proto(&raw));
    }

    #[test]
    fn times_accept_generated_rfc3339(
        y in 1u32..=9999, mo in 1u32..=12, d in 1u32..=28, h in 0u32..24, mi in 0u32..60, se in 0u32..60,
        off_h in 0u32..=24, off_m in 0u32..=60, neg in any::<bool>(), us in 0u32..1_000_000,
    ) {
        let base = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{se:02}");
        let zone = format!("{}{off_h:02}:{off_m:02}", if neg { '-' } else { '+' });
        let t = Time::parse(&format!("{base}{zone}")).expect("time");
        let m = MicroTime::parse(&format!("{base}.{us:06}{zone}")).expect("micro");
        prop_assert_eq!(m.unix_seconds(), t.unix_seconds());
        prop_assert_eq!(m.micros(), us);
        let z = Time::parse(&format!("{base}Z")).expect("utc");
        let off = i64::from(off_h * 3600 + off_m * 60);
        prop_assert_eq!(t.unix_seconds(), z.unix_seconds() + if neg { off } else { -off });
    }

    // ---- Duration ---------------------------------------------------------

    #[test]
    fn duration_string_roundtrip(n in any::<i64>()) {
        let d = Duration::from_nanos(n);
        let s = d.to_string();
        prop_assert_eq!(Duration::parse(&s).expect("parse").as_nanos(), n, "{}", s);
        let mut back = Duration::ZERO;
        back.read_json(&json(&d)).expect("json back");
        prop_assert_eq!(back, d);
        let mut pb = Duration::ZERO;
        pb.read_proto(&proto(&d)).expect("proto back");
        prop_assert_eq!(pb, d);
        prop_assert_eq!(d.is_zero(), n == 0);
    }

    #[test]
    fn duration_never_panics(s in "\\PC{0,24}", raw in prop::collection::vec(any::<u8>(), 0..24)) {
        drop(Duration::parse(&s));
        let mut d = Duration::ZERO;
        drop(d.read_json(&raw));
        drop(d.read_proto(&raw));
    }

    // ---- IntOrString ------------------------------------------------------

    #[test]
    fn int_or_string_roundtrip(i in any::<i32>(), s in "\\PC{0,24}") {
        for v in [IntOrString::from(i), IntOrString::from(s.as_str())] {
            let mut back = IntOrString::default();
            back.read_json(&json(&v)).expect("json back");
            prop_assert_eq!(&back, &v);
            let mut back = IntOrString::default();
            back.read_proto(&proto(&v)).expect("proto back");
            prop_assert_eq!(&back, &v);
        }
        prop_assert_eq!(IntOrString::from(i).int_value(), i64::from(i));
        prop_assert_eq!(IntOrString::from(i.to_string()).int_value(), i64::from(i));
        prop_assert_eq!(IntOrString::from(i).str_value().into_owned(), i.to_string());
    }

    #[test]
    fn int_or_string_never_panics(raw in prop::collection::vec(any::<u8>(), 0..32)) {
        let mut v = IntOrString::default();
        drop(v.read_json(&raw));
        drop(v.read_proto(&raw));
    }

    // ---- LabelSelector ----------------------------------------------------

    #[test]
    fn selector_semantics(
        labels in prop::collection::btree_map("[a-c]", "[x-z]", 0..4),
        key in "[a-d]",
        values in prop::collection::vec("[w-z]", 1..3),
    ) {
        let one = |op: &str, vals: &[String]| LabelSelector {
            match_labels: None,
            match_expressions: vec![LabelSelectorRequirement {
                key: key.clone(),
                operator: op.to_owned(),
                values: vals.to_vec(),
            }],
        };
        let has = labels.contains_key(&key);
        let r#in = one("In", &values).matches(&labels).expect("in");
        let not_in = one("NotIn", &values).matches(&labels).expect("notin");
        let exists = one("Exists", &[]).matches(&labels).expect("exists");
        let absent = one("DoesNotExist", &[]).matches(&labels).expect("dne");
        prop_assert_eq!(r#in, !not_in);
        prop_assert_eq!(exists, has);
        prop_assert_eq!(absent, !has);
        prop_assert_eq!(r#in, labels.get(&key).is_some_and(|v| values.contains(v)));
        // Any subset of the labels, as matchLabels, matches.
        let subset: BTreeMap<String, String> = labels.iter().take(2).map(|(k, v)| (k.clone(), v.clone())).collect();
        let s = LabelSelector { match_labels: Some(subset), match_expressions: Vec::new() };
        prop_assert!(s.matches(&labels).expect("subset"));
        prop_assert!(one("Bogus", &values).matches(&labels).is_err());
    }
}

#[test]
fn quantity_equal_text_and_numeric_equivalents_agree() {
    for (a, b) in [
        ("100m", "100m"),
        ("1Gi", "1073741824"),
        ("1e3", "1k"),
        ("1e40", "1e40"),
        ("-1e40", "-10e39"),
    ] {
        let left = Quantity::parse(a).unwrap();
        let right = Quantity::parse(b).unwrap();
        assert_eq!(left.cmp(&right), Ordering::Equal, "{a} vs {b}");
        assert_eq!(left, right);
    }
    assert_eq!(Quantity::default(), Quantity::parse("0").unwrap());
    assert!(Quantity::parse("2Gi").unwrap() < Quantity::parse("10Gi").unwrap());
}

#[test]
fn quantity_zero_after_parsing_and_arithmetic() {
    for input in ["0", "-0", "+0", "-0.000", "0Mi", "0e30", "0.00000000000Gi"] {
        let value = Quantity::parse(input).unwrap();
        assert!(value.is_zero(), "{input}");
        assert_eq!(value, Quantity::default());
    }
    for input in ["1n", "-1n", "1e40", "32Mi", "100m"] {
        let value = Quantity::parse(input).unwrap();
        assert!(!value.is_zero(), "{input}");
        assert!(value.checked_sub(&value).unwrap().is_zero(), "{input}");
    }
}
