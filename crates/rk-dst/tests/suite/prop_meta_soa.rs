//! Property tests for `rk-meta-soa` (ADR-015).
//!
//! * `HotMetaRow` is exactly one 64-byte, 64-aligned cache line.
//! * The 64-bit label Bloom filter has **zero false negatives** for every selector.
//! * `HotMetaTable` insert/update/delete + selection is equivalent to a naive
//!   `BTreeMap` reference model, and the Bloom path equals exhaustive evaluation.
//! * The `SymId` interner round-trips and its epoch sweep frees exactly the
//!   untouched symbols; table-referenced symbols survive a mark+sweep.
//! * Selector `Display` and `parse` round-trip.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use rk_meta_soa::{
    HotMetaRow, HotMetaTable, LabelSelector, ObjectMeta, Op, Requirement, SymbolTable,
    bloom_may_match, label_bloom,
};

const KEYS: &[&str] = &[
    "app",
    "tier",
    "env",
    "team",
    "release",
    "app.kubernetes.io/name",
];
const VALUES: &[&str] = &["", "a", "b", "web", "db", "prod", "v1.2", "0", "3", "10"];
const INT_VALUES: &[&str] = &["0", "1", "3", "5", "10"];
const NAMESPACES: &[&str] = &["default", "kube-system", "monitoring"];

fn labels() -> impl Strategy<Value = BTreeMap<String, String>> {
    prop::collection::btree_map(
        prop::sample::select(KEYS).prop_map(str::to_owned),
        prop::sample::select(VALUES).prop_map(str::to_owned),
        0..6,
    )
}

fn requirement() -> impl Strategy<Value = Requirement> {
    let ops = prop::sample::select(vec![
        Op::Eq,
        Op::NotEq,
        Op::In,
        Op::NotIn,
        Op::Exists,
        Op::DoesNotExist,
        Op::Gt,
        Op::Lt,
    ]);
    (
        prop::sample::select(KEYS),
        ops,
        prop::collection::vec(prop::sample::select(VALUES), 1..4),
        prop::sample::select(INT_VALUES),
    )
        .prop_map(|(k, op, vals, int_val)| {
            let vals: Vec<&str> = match op {
                Op::Eq | Op::NotEq => vec![vals[0]],
                Op::Gt | Op::Lt => vec![int_val],
                Op::In | Op::NotIn => vals,
                Op::Exists | Op::DoesNotExist => vec![],
            };
            Requirement::new(k, op, vals)
        })
}

fn selector() -> impl Strategy<Value = LabelSelector> {
    prop::collection::vec(requirement(), 0..4).prop_map(LabelSelector::new)
}

#[derive(Clone, Debug)]
enum TableOp {
    Upsert {
        gvk: u16,
        ns: usize,
        name: usize,
        labels: BTreeMap<String, String>,
        rev: u64,
    },
    Remove {
        gvk: u16,
        ns: usize,
        name: usize,
    },
}

fn table_op() -> impl Strategy<Value = TableOp> {
    prop_oneof![
        3 => (1u16..3, 0..NAMESPACES.len(), 0usize..12, labels(), 1_000_000_000_000u64..1_000_000_100_000)
            .prop_map(|(gvk, ns, name, labels, rev)| TableOp::Upsert { gvk, ns, name, labels, rev }),
        1 => (1u16..3, 0..NAMESPACES.len(), 0usize..12).prop_map(|(gvk, ns, name)| TableOp::Remove { gvk, ns, name }),
    ]
}

type ModelKey = (u16, &'static str, String);

#[test]
fn hot_meta_row_is_one_cache_line() {
    assert_eq!(core::mem::size_of::<HotMetaRow>(), 64);
    assert_eq!(core::mem::align_of::<HotMetaRow>(), 64);
    let rows = [HotMetaRow::default(), HotMetaRow::default()];
    let (a, b) = (
        &rows[0] as *const HotMetaRow as usize,
        &rows[1] as *const HotMetaRow as usize,
    );
    assert_eq!(b - a, 64, "rows pack back-to-back on cache-line boundaries");
    assert_eq!(a % 64, 0);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn bloom_has_zero_false_negatives(labels in labels(), sel in selector()) {
        let pairs: Vec<(&str, &str)> = labels.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if sel.matches_pairs(&pairs) {
            prop_assert!(bloom_may_match(label_bloom(&pairs), sel.required_bloom()),
                "false negative: labels {:?} selector {}", labels, sel);
        }
    }

    #[test]
    fn selector_display_parse_roundtrip(sel in selector()) {
        let text = sel.to_string();
        let parsed = LabelSelector::parse(&text).map_err(|e| TestCaseError::fail(format!("{text:?}: {e}")))?;
        prop_assert_eq!(parsed, sel);
    }

    #[test]
    fn interner_roundtrip_and_sweep(words in prop::collection::vec("[a-z0-9./-]{1,12}", 1..40), keep_mask in any::<u64>()) {
        let mut syms = SymbolTable::new();
        let ids: Vec<_> = words.iter().map(|w| syms.intern(w)).collect();
        for (w, id) in words.iter().zip(&ids) {
            prop_assert_eq!(syms.resolve(*id), Some(w.as_str()));
            prop_assert_eq!(syms.intern(w), *id);
        }
        syms.advance_epoch();
        let mut kept = BTreeSet::new();
        for (i, w) in words.iter().enumerate() {
            if keep_mask & (1 << (i % 64)) != 0 {
                syms.touch(ids[i]);
                kept.insert(w.clone());
            }
        }
        syms.sweep();
        for (w, id) in words.iter().zip(&ids) {
            if kept.contains(w) {
                prop_assert_eq!(syms.resolve(*id), Some(w.as_str()));
            } else {
                prop_assert_eq!(syms.lookup(w), None);
            }
        }
        // Recycled ids still round-trip.
        let fresh = syms.intern("fresh-after-sweep");
        prop_assert_eq!(syms.resolve(fresh), Some("fresh-after-sweep"));
    }

    #[test]
    fn table_matches_btreemap_model(ops in prop::collection::vec(table_op(), 1..80), sels in prop::collection::vec(selector(), 1..6)) {
        let mut syms = SymbolTable::new();
        let mut table = HotMetaTable::new();
        let mut model: BTreeMap<ModelKey, (BTreeMap<String, String>, u64)> = BTreeMap::new();
        for op in &ops {
            match op {
                TableOp::Upsert { gvk, ns, name, labels, rev } => {
                    let name_s = format!("obj-{name}");
                    let pairs: Vec<(&str, &str)> = labels.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                    let inserted = table.upsert(&mut syms, &ObjectMeta { gvk: *gvk, namespace: NAMESPACES[*ns], name: &name_s, labels: &pairs, mod_rev: *rev, ..Default::default() });
                    let was_new = model.insert((*gvk, NAMESPACES[*ns], name_s), (labels.clone(), *rev)).is_none();
                    prop_assert_eq!(inserted, was_new);
                }
                TableOp::Remove { gvk, ns, name } => {
                    let name_s = format!("obj-{name}");
                    let removed = table.remove(&syms, *gvk, NAMESPACES[*ns], &name_s).is_some();
                    prop_assert_eq!(removed, model.remove(&(*gvk, NAMESPACES[*ns], name_s)).is_some());
                }
            }
            prop_assert_eq!(table.len(), model.len());
        }
        // Mark + sweep must not free anything the table references.
        syms.advance_epoch();
        table.mark_symbols(&mut syms);
        syms.sweep();
        for ((gvk, ns, name), (labels, rev)) in &model {
            let row = *table.get(&syms, *gvk, ns, name).ok_or_else(|| TestCaseError::fail(format!("missing {ns}/{name}")))?;
            prop_assert_eq!(row.mod_rev, *rev);
            let got: BTreeMap<String, String> = table.labels_of(&row).iter()
                .map(|&(k, v)| (syms.resolve(k).unwrap_or("?").to_owned(), syms.resolve(v).unwrap_or("?").to_owned()))
                .collect();
            prop_assert_eq!(&got, labels);
        }
        for sel in &sels {
            for gvk in [None, Some(1u16), Some(2)] {
                for ns in [None, Some("default"), Some("monitoring")] {
                    let (hits, stats) = table.select(&syms, gvk, ns, sel);
                    let exhaustive = table.select_exhaustive(&syms, gvk, ns, sel);
                    prop_assert_eq!(&hits, &exhaustive, "bloom path differs from exhaustive for {}", sel);
                    prop_assert!(stats.matched <= stats.bloom_candidates && stats.bloom_candidates <= stats.scanned);
                    let got: BTreeSet<ModelKey> = hits.iter().map(|&i| {
                        let r = table.rows()[i];
                        let ns_s = NAMESPACES.iter().copied().find(|n| syms.lookup(n) == Some(r.ns)).expect("namespace");
                        (r.gvk, ns_s, syms.resolve(r.name).expect("name").to_owned())
                    }).collect();
                    let want: BTreeSet<ModelKey> = model.iter()
                        .filter(|((g, n, _), (labels, _))| gvk.is_none_or(|x| x == *g) && ns.is_none_or(|x| x == *n) && {
                            let pairs: Vec<(&str, &str)> = labels.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                            sel.matches_pairs(&pairs)
                        })
                        .map(|(k, _)| k.clone())
                        .collect();
                    prop_assert_eq!(got, want, "selector {} gvk {:?} ns {:?}", sel, gvk, ns);
                }
            }
        }
    }

    #[test]
    fn lexical_list_matches_utf8_order_across_sweeps(ops in prop::collection::vec(table_op(), 1..60)) {
        let mut syms = SymbolTable::new();
        let mut table = HotMetaTable::new();
        let mut model: BTreeSet<(String, String)> = BTreeSet::new();
        for (step, op) in ops.iter().enumerate() {
            match op {
                TableOp::Upsert { gvk, ns, name, labels, rev } => {
                    let name_s = format!("obj-{name:02}");
                    let pairs: Vec<(&str, &str)> = labels.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                    table.upsert(&mut syms, &ObjectMeta { gvk: *gvk, namespace: NAMESPACES[*ns], name: &name_s, labels: &pairs, mod_rev: *rev, ..Default::default() });
                    if *gvk == 1 {
                        model.insert((NAMESPACES[*ns].to_owned(), name_s));
                    }
                }
                TableOp::Remove { gvk, ns, name } => {
                    let name_s = format!("obj-{name:02}");
                    table.remove(&syms, *gvk, NAMESPACES[*ns], &name_s);
                    if *gvk == 1 {
                        model.remove(&(NAMESPACES[*ns].to_owned(), name_s));
                    }
                }
            }
            if step % 15 == 0 {
                syms.advance_epoch();
                table.mark_symbols(&mut syms);
                syms.sweep();
            }
        }
        let got_indices = table.list_lexical(&syms, 1, None, None, 0);
        let got: Vec<(String, String)> = got_indices
            .iter()
            .map(|&i| {
                let r = table.rows()[i];
                (syms.resolve(r.ns).unwrap().to_owned(), syms.resolve(r.name).unwrap().to_owned())
            })
            .collect();
        let want: Vec<(String, String)> = model.into_iter().collect();
        prop_assert_eq!(got, want);
    }
}

#[test]
fn selector_validation_enforces_k8s_label_rules_and_deleted_exclusion() {
    // Reject `/` in label values and names > 63 chars (upstream apimachinery parity).
    assert!(LabelSelector::parse("app=bad/value").is_err());
    assert!(LabelSelector::parse("app=-badstart").is_err());
    assert!(LabelSelector::parse(&format!("app={}", "a".repeat(64))).is_err());
    assert!(LabelSelector::parse("app.kubernetes.io/name=my-app_1.0").is_ok());

    // FLAG_DELETED rows must never appear in select() or select_exhaustive().
    let mut syms = SymbolTable::new();
    let mut table = HotMetaTable::new();
    table.upsert(
        &mut syms,
        &ObjectMeta {
            gvk: 1,
            namespace: "default",
            name: "alive",
            labels: &[("app", "web")],
            mod_rev: 1,
            ..Default::default()
        },
    );
    table.upsert(
        &mut syms,
        &ObjectMeta {
            gvk: 1,
            namespace: "default",
            name: "dead",
            labels: &[("app", "web")],
            flags: rk_meta_soa::FLAG_DELETED,
            mod_rev: 2,
            ..Default::default()
        },
    );
    let sel = LabelSelector::parse("app=web").unwrap();
    let (hits, _) = table.select(&syms, Some(1), Some("default"), &sel);
    let exh = table.select_exhaustive(&syms, Some(1), Some("default"), &sel);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits, exh);
    assert_eq!(syms.resolve(table.rows()[hits[0]].name), Some("alive"));
}
