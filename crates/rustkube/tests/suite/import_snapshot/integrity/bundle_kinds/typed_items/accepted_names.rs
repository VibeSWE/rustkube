//! RC16FA-04-S/T/U/V: identical definitions coalesce by their parsed values, and one
//! accepted-names check (shared by the bundle reader and the planner) refuses a
//! malformed, partial or divergent `status.acceptedNames`.

use serde_json::{Value, json};

use super::super::super::super::{etcd_snapshot, put};
use super::super::{
    BASKET_UID, cr_with_items, crd_with_items, import, ns_doc, s, test_dir, uid, untyped,
    write_fixture,
};
use super::{at, expect_corrupt, list_of, ordered, stored};

/// RC16FA-04-S: two identical copies of a definition whose schema holds the decimal
/// `3.7e-22` (whose serde_json decimal round trip is not exact) coalesce: standalone,
/// or one listed without TypeMeta in a CustomResourceDefinitionList before or after
/// the other, a plain import succeeds with no duplicate reject and stores Basket `c`.
#[test]
fn rc16fa_04_s_identical_definitions_with_a_decimal_bound_coalesce() {
    let root = test_dir("integrity-bundle-04s");
    let mut fails = Vec::new();
    let mut base = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    base["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["size"]["minimum"] = json!(3.7e-22_f64);
    let list = list_of(
        "BasketCollection",
        &[cr_with_items("Basket", "c", &uid(4), json!([]))],
    );
    let crd_list = json!({"apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinitionList", "metadata": {},
        "items": [untyped(base.clone(), &["apiVersion", "kind"])]});
    for (label, docs) in [
        (
            "standalone",
            vec![ns_doc(), base.clone(), base.clone(), list.clone()],
        ),
        (
            "listed-last",
            vec![ns_doc(), base.clone(), crd_list.clone(), list.clone()],
        ),
        ("listed-first", vec![ns_doc(), crd_list, base, list]),
    ] {
        match stored(&root, label, &docs) {
            Ok(got) if got == [at("c", "Basket", 4)] => {}
            other => fails.push(format!(
                "{label}: one Basket, no duplicate reject: {other:?}"
            )),
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-T: a definition whose `status` or `status.acceptedNames` is present but
/// not an object (7, an array), or whose accepted or spec `shortNames` /
/// `categories` is not a string array, is refused (exit 3) with its collection, even
/// empty, in both orders and every mode; a missing or null acceptedNames (a pending
/// definition) imports its Basket under the spec names.
#[test]
fn rc16fa_04_t_malformed_accepted_names_are_corrupt() {
    let root = test_dir("integrity-bundle-04t");
    let mut fails = Vec::new();
    let base = crd_with_items("baskets", "Basket", "BasketList", BASKET_UID);
    let with = |path: &str, v: Value| {
        let mut d = base.clone();
        *d.pointer_mut(path).unwrap() = v;
        d
    };
    let mut no_short = base.clone();
    no_short["status"]["acceptedNames"]["shortNames"] = json!("bk");
    let mut spec_categories = base.clone();
    spec_categories["spec"]["names"]["categories"] = json!(7);
    for (label, def) in [
        ("accepted-seven", with("/status/acceptedNames", json!(7))),
        ("accepted-array", with("/status/acceptedNames", json!([]))),
        ("status-seven", with("/status", json!(7))),
        ("accepted-short-names", no_short),
        ("spec-categories", spec_categories),
    ] {
        for reversed in [false, true] {
            let docs = ordered(
                vec![ns_doc(), def.clone()],
                vec![list_of("BasketList", &[])],
                reversed,
            );
            expect_corrupt(&root, &format!("{label}-{reversed}"), &docs, &mut fails);
        }
    }
    let mut missing = base.clone();
    missing["status"]
        .as_object_mut()
        .unwrap()
        .remove("acceptedNames");
    let item = untyped(
        cr_with_items("Basket", "c", &uid(4), json!([])),
        &["apiVersion", "kind"],
    );
    for (label, def) in [
        ("missing", missing),
        ("null", with("/status/acceptedNames", Value::Null)),
    ] {
        for reversed in [false, true] {
            let docs = ordered(
                vec![ns_doc(), def.clone()],
                vec![list_of("BasketList", std::slice::from_ref(&item))],
                reversed,
            );
            let name = format!("{label}-{reversed}");
            match stored(&root, &name, &docs) {
                Ok(got) if got == [at("c", "Basket", 4)] => {}
                other => fails.push(format!("{name}: the pending Basket imports: {other:?}")),
            }
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-U/V: a populated acceptedNames must name the spec's plural, kind and
/// listKind. A stale accepted plural (`oldbaskets`, kept by `orders.example.com`
/// holding the short name `baskets`), a plural-only or kind-only (partial) set, a
/// divergent kind (`Hamper`) or listKind (`List`) is refused (exit 3) with nothing
/// written, for a listed and a standalone Basket, in both orders and every mode.
#[test]
fn rc16fa_04_u_v_partial_or_divergent_accepted_names_are_corrupt() {
    let root = test_dir("integrity-bundle-04u");
    let mut fails = Vec::new();
    let base = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    let mut orders = crd_with_items("orders", "Order", "OrderList", &uid(5));
    orders["spec"]["names"]["shortNames"] = json!(["baskets"]);
    orders["status"]["acceptedNames"]["shortNames"] = json!(["baskets"]);
    let accepted = |field: &str, v: &str| {
        let mut d = base.clone();
        d["status"]["acceptedNames"][field] = json!(v);
        d
    };
    let only = |field: &str, v: &str| {
        let mut d = base.clone();
        d["status"]["acceptedNames"] = json!({field: v});
        d
    };
    let item = cr_with_items("Basket", "c", &uid(4), json!([]));
    let docs_of = [
        (
            "listed",
            list_of("BasketCollection", std::slice::from_ref(&item)),
        ),
        ("standalone", item),
    ];
    for (label, def) in [
        ("oldbaskets", accepted("plural", "oldbaskets")),
        ("plural-only", only("plural", "baskets")),
        ("kind-only", only("kind", "Basket")),
        ("hamper", accepted("kind", "Hamper")),
        ("list-kind", accepted("listKind", "List")),
    ] {
        for (doc_label, doc) in &docs_of {
            for reversed in [false, true] {
                let docs = ordered(
                    vec![ns_doc(), orders.clone(), def.clone()],
                    vec![doc.clone()],
                    reversed,
                );
                let name = format!("{label}-{doc_label}-{reversed}");
                expect_corrupt(&root, &name, &docs, &mut fails);
            }
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-U: the planner runs the same check on a snapshot's definition: an etcd
/// CustomResourceDefinition with the stale accepted plural `oldbaskets` is rejected
/// with that reason, and nothing is written.
#[test]
fn rc16fa_04_u_the_planner_refuses_divergent_accepted_names() {
    let root = test_dir("integrity-etcd-04u");
    let mut def = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    def["status"]["acceptedNames"]["plural"] = json!("oldbaskets");
    let key = "/registry/apiextensions.k8s.io/customresourcedefinitions/baskets.example.com";
    let h = vec![put(5, key, serde_json::to_vec(&def).unwrap())];
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let dd = root.join("dd");
    let (code, v, err) = import(&[s(&etcd), "--data-dir", s(&dd)]);
    let rejected = v["rejects"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .any(|r| {
            r["key"] == key
                && r["reason"]
                    .as_str()
                    .is_some_and(|w| w.contains("status.acceptedNames.plural `oldbaskets`"))
        });
    assert!(
        code == 6 && rejected && !dd.exists(),
        "the definition is rejected for its accepted plural: {code} {v} {err}"
    );
}

/// RC16FA-04-W: a populated acceptedNames needs its own plural and kind even when the
/// spec lacks the same field. A definition alone (no object, collection or other
/// definition) missing `plural`, or `kind`, from both name objects, or with a
/// malformed spec.names.kind and only singular / shortNames / categories accepted,
/// is refused (exit 3) in every mode with the input unchanged and no target, and
/// `read_bundle` itself is Corrupt.
#[test]
fn rc16fa_04_w_a_populated_accepted_set_needs_a_plural_and_a_kind() {
    let root = test_dir("integrity-bundle-04w");
    let mut fails = Vec::new();
    let base = crd_with_items("baskets", "Basket", "BasketList", BASKET_UID);
    let without = |field: &str| {
        let mut d = base.clone();
        for path in ["/spec/names", "/status/acceptedNames"] {
            d.pointer_mut(path)
                .and_then(Value::as_object_mut)
                .unwrap()
                .remove(field);
        }
        d
    };
    let mut fallback = base.clone();
    fallback["spec"]["names"]["kind"] = json!(7);
    fallback["status"]["acceptedNames"] =
        json!({"singular": "basket", "shortNames": ["bk"], "categories": ["all"]});
    for (label, def) in [
        ("no-plural", without("plural")),
        ("no-kind", without("kind")),
        ("malformed-spec", fallback),
    ] {
        let docs = [ns_doc(), def];
        expect_corrupt(&root, label, &docs, &mut fails);
        let text: Vec<String> = docs.iter().map(Value::to_string).collect();
        match rustkube::migrate::bundle::read_bundle(text.join("\n").as_bytes()) {
            Err(e) if e.kind() == rustkube::migrate::ErrorKind::Corrupt => {}
            Err(e) => fails.push(format!("{label}: read_bundle is Corrupt: {:?}", e.kind())),
            Ok(src) => fails.push(format!(
                "{label}: read_bundle is Corrupt: Ok with {} rejects",
                src.rejects.len()
            )),
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-W/X positive controls: an empty pending acceptedNames (`{}`, or every
/// name an empty string) and an accepted set whose discovery aliases (singular,
/// shortNames, categories) differ from the spec's while plural, kind and listKind
/// match both import their Basket under the definition's prefix with its UID.
#[test]
fn rc16fa_04_w_x_pending_and_alias_only_accepted_names_import() {
    let root = test_dir("integrity-bundle-04wx");
    let mut fails = Vec::new();
    let base = crd_with_items("baskets", "Basket", "BasketList", BASKET_UID);
    let accepted = |v: Value| {
        let mut d = base.clone();
        d["status"]["acceptedNames"] = v;
        d
    };
    let aliases = {
        let mut d = base.clone();
        let a = &mut d["status"]["acceptedNames"];
        a["singular"] = json!("bskt");
        a["shortNames"] = json!(["bk"]);
        a["categories"] = json!(["all"]);
        d
    };
    let item = untyped(
        cr_with_items("Basket", "c", &uid(4), json!([])),
        &["apiVersion", "kind"],
    );
    for (label, def) in [
        ("pending-empty", accepted(json!({}))),
        (
            "pending-blank",
            accepted(json!({"plural": "", "kind": "", "listKind": "", "singular": ""})),
        ),
        ("aliases", aliases),
    ] {
        for reversed in [false, true] {
            let docs = ordered(
                vec![ns_doc(), def.clone()],
                vec![list_of("BasketList", std::slice::from_ref(&item))],
                reversed,
            );
            let name = format!("{label}-{reversed}");
            match stored(&root, &name, &docs) {
                Ok(got) if got == [at("c", "Basket", 4)] => {}
                other => fails.push(format!("{name}: the Basket imports: {other:?}")),
            }
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}
