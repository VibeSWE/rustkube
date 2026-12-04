//! Property-based tests for `rk-dyndoc`:
//! - JSON parse -> canonical encode -> re-parse idempotence.
//! - Zero panics on arbitrary byte and string inputs.
//! - Deep nesting depth-limit enforcement without stack overflow.
//! - Path mutation and subtree equality invariants.

use proptest::prelude::*;
use rk_dyndoc::{DynDoc, ErrorKind, ParseLimits, ValueRef};

fn arb_json_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just('a'),
            Just('z'),
            Just('0'),
            Just('"'),
            Just('\\'),
            Just('\n'),
            Just('\r'),
            Just('\t'),
            Just('\u{0007}'),
            Just('é'),
            Just('中'),
            Just('😀'),
            any::<char>(),
        ],
        0..16,
    )
    .prop_map(|cs| cs.into_iter().collect())
}

fn arb_json_value() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(n.into())),
        any::<u64>().prop_map(|n| serde_json::Value::Number(n.into())),
        prop_oneof![
            (-1e12f64..1e12f64),
            any::<f64>(),
            Just(1e100_f64),
            Just(1e300_f64),
            Just(1e64_f64),
            Just(5e-324_f64),
            Just(1e-63_f64),
            Just(f64::MAX),
            Just(f64::MIN_POSITIVE),
            Just(-0.0_f64),
        ]
        .prop_filter("finite", |f| f.is_finite())
        .prop_map(|f| {
            serde_json::Number::from_f64(f)
                .map_or(serde_json::Value::Null, serde_json::Value::Number)
        }),
        arb_json_string().prop_map(serde_json::Value::String),
    ];

    leaf.prop_recursive(4, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(serde_json::Value::Array),
            prop::collection::btree_map(arb_json_string(), inner, 0..6)
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn parse_canonical_reparse_idempotent(val in arb_json_value()) {
        let raw = serde_json::to_vec(&val).expect("serialize");
        let doc1 = DynDoc::parse(&raw).expect("dyndoc parse");
        let canon1 = doc1.to_canonical_json();
        let doc2 = DynDoc::parse_str(&canon1).expect("re-parse");
        let canon2 = doc2.to_canonical_json();
        prop_assert_eq!(canon1, canon2);
        prop_assert_eq!(&doc1, &doc2);
        // Compacted document must preserve equality and canonical output.
        let compact = doc1.compact();
        prop_assert_eq!(&doc1, &compact);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _res = DynDoc::parse(&bytes).is_ok();
    }

    #[test]
    fn arbitrary_utf8_never_panics(s in ".*") {
        let _res = DynDoc::parse_str(&s).is_ok();
    }

    #[test]
    fn deep_nesting_respects_max_depth(depth in 1usize..64, limit in 1usize..32) {
        let mut s = String::with_capacity(depth * 2 + 1);
        for _ in 0..depth {
            s.push('[');
        }
        s.push('0');
        for _ in 0..depth {
            s.push(']');
        }
        let limits = ParseLimits {
            max_depth: limit,
            ..ParseLimits::default()
        };
        let res = DynDoc::parse_with_limits(s.as_bytes(), limits);
        if depth > limit {
            let err = res.expect_err("must reject depth > limit");
            prop_assert_eq!(err.kind(), ErrorKind::DepthLimitExceeded);
        } else {
            prop_assert!(res.is_ok());
        }
    }

    #[test]
    fn set_at_path_updates_and_preserves_canonical_sorting(
        k1 in "[a-z]{1,6}",
        k2 in "[a-z]{1,6}",
        v1 in -1000i64..1000i64,
        v2 in -1000i64..1000i64,
    ) {
        let mut doc = DynDoc::empty_object();
        let n1 = doc.alloc_int(v1).expect("alloc");
        doc.set_at_path(&format!("spec.{k1}"), n1).expect("set1");
        let n2 = doc.alloc_int(v2).expect("alloc");
        doc.set_at_path(&format!("spec.{k2}"), n2).expect("set2");

        let expected_v2 = doc.get_path(&format!("spec.{k2}")).and_then(ValueRef::as_i64);
        prop_assert_eq!(expected_v2, Some(v2));
        if k1 != k2 {
            let expected_v1 = doc.get_path(&format!("spec.{k1}")).and_then(ValueRef::as_i64);
            prop_assert_eq!(expected_v1, Some(v1));
        }

        // Canonical encode -> re-parse must match after mutations.
        let canon = doc.to_canonical_json();
        let reparsed = DynDoc::parse_str(&canon).expect("re-parse");
        prop_assert_eq!(doc, reparsed);
    }

    #[test]
    fn any_finite_f64_roundtrips_bit_exact(f in any::<f64>().prop_filter("finite", |v| v.is_finite())) {
        let mut doc = DynDoc::null();
        let id = doc.alloc_float(f).expect("alloc");
        doc.set_at_path("", id).expect("set root");
        let canon = doc.to_canonical_json();
        let reparsed = DynDoc::parse_str(&canon).expect("re-parse canonical float");
        let got = reparsed.root_ref().as_f64().expect("float");
        prop_assert_eq!(got.to_bits(), f.to_bits());
    }
}
