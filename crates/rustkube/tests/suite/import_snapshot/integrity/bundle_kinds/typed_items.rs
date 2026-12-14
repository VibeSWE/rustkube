//! RC16FA-04-G/H: a bundled CRD's collection (its `listKind`, also a custom spelling)
//! types its items like a built-in typed list, and every direct element of a typed
//! list is an object.

use serde_json::{Value, json};

use super::{
    BASKET_UID, SHOP_UID, api_service, bundle, cm_doc, cr_with_items, crd_with_items, imported,
    ns_doc, run, test_dir, uid, untyped,
};

/// A bundled collection `kind` of `example.com/v1` holding `items`.
fn list_of(kind: &str, items: Vec<Value>) -> Value {
    json!({"apiVersion": "example.com/v1", "kind": kind,
        "metadata": {"resourceVersion": "40"}, "items": items})
}

/// The two bundled CRDs (`ShoppingList` / `ShoppingListList`, `Basket` /
/// `BasketCollection`) after a Namespace.
fn definitions() -> Vec<Value> {
    vec![
        ns_doc(),
        crd_with_items(
            "shoppinglists",
            "ShoppingList",
            "ShoppingListList",
            SHOP_UID,
        ),
        crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID),
    ]
}

/// `defs` then `lists`, or the reverse.
fn ordered(defs: Vec<Value>, lists: Vec<Value>, reversed: bool) -> Vec<Value> {
    if reversed {
        [lists, defs].concat()
    } else {
        [defs, lists].concat()
    }
}

/// Items of both bundled collections that omit both TypeMeta fields, only `kind` or
/// only `apiVersion` take the collection's item type (upstream unstructured
/// `UnstructuredList` decoding), in either document order: the stored keys, kinds,
/// apiVersions and UIDs are exactly the source's.
#[test]
fn bundled_collections_type_their_items() {
    let root = test_dir("integrity-bundle-crd-items");
    let mut fails = Vec::new();
    let want: Vec<(String, &str, String)> = vec![
        ("baskets/demo/c", "Basket", uid(4)),
        ("baskets/demo/f", "Basket", uid(9)),
        ("shoppinglists/demo/a", "ShoppingList", uid(2)),
        ("shoppinglists/demo/b", "ShoppingList", uid(3)),
        ("shoppinglists/demo/e", "ShoppingList", uid(8)),
    ]
    .into_iter()
    .map(|(k, kind, u)| (format!("/registry/crds/example.com/{k}"), kind, u))
    .collect();
    for reversed in [false, true] {
        let shop = list_of(
            "ShoppingListList",
            vec![
                untyped(
                    cr_with_items("ShoppingList", "a", &uid(2), json!(["x"])),
                    &["apiVersion", "kind"],
                ),
                untyped(
                    cr_with_items("ShoppingList", "b", &uid(3), Value::Null),
                    &["kind"],
                ),
                untyped(
                    cr_with_items("ShoppingList", "e", &uid(8), json!([])),
                    &["apiVersion"],
                ),
            ],
        );
        let basket = list_of(
            "BasketCollection",
            vec![
                untyped(
                    cr_with_items("Basket", "c", &uid(4), json!([])),
                    &["apiVersion", "kind"],
                ),
                untyped(
                    cr_with_items("Basket", "f", &uid(9), Value::Null),
                    &["kind"],
                ),
            ],
        );
        let name = format!("omitted-{reversed}");
        let docs = ordered(definitions(), vec![shop, basket], reversed);
        let got = imported(&root, &name, &bundle(&root, &name, &docs)).map(|objs| {
            objs.into_iter()
                .map(|(k, o)| {
                    let typed = o["apiVersion"] == "example.com/v1";
                    let kind = o["kind"].as_str().unwrap_or_default().to_owned();
                    let u = o["metadata"]["uid"].as_str().unwrap_or_default().to_owned();
                    (k, typed, kind, u)
                })
                .collect::<Vec<_>>()
        });
        let exact = got.as_ref().is_ok_and(|g| {
            g.len() == want.len()
                && g.iter()
                    .zip(&want)
                    .all(|((k, t, kind, u), (wk, wkind, wu))| {
                        k == wk && *t && kind.as_str() == *wkind && u == wu
                    })
        });
        if !exact {
            fails.push(format!("{name}: the five custom resources: {got:?}"));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// A conflicting item in a bundled collection — a valid ConfigMap, the other CRD's
/// kind, another version — is refused (exit 3, also with --skip-rejects), in either
/// document order, with nothing written; so is a collection two definitions map to
/// different item kinds.
#[test]
fn conflicting_items_of_bundled_collections_are_corrupt() {
    let root = test_dir("integrity-bundle-crd-item-conflicts");
    let mut fails = Vec::new();
    let basket_item = cr_with_items("Basket", "c", &uid(4), json!([]));
    let mut v2 = cr_with_items("ShoppingList", "a", &uid(2), json!([]));
    v2["apiVersion"] = json!("example.com/v2");
    let cases = [
        ("shop-configmap", "ShoppingListList", cm_doc("11", "v")),
        ("basket-configmap", "BasketCollection", cm_doc("11", "v")),
        ("shop-basket", "ShoppingListList", basket_item),
        (
            "basket-shop-version",
            "BasketCollection",
            untyped(v2.clone(), &["kind"]),
        ),
        ("shop-version", "ShoppingListList", v2),
    ];
    for (label, list, item) in cases {
        for reversed in [false, true] {
            let docs = ordered(
                definitions(),
                vec![list_of(list, vec![item.clone()])],
                reversed,
            );
            for args in [&[][..], &["--skip-rejects"][..]] {
                let name = format!("{label}-{reversed}-{}", args.len());
                let p = bundle(&root, &name, &docs);
                let (code, v, err, same, created) = run(&root, &name, &p, args);
                if code != 3 || v["error"]["kind"] != "corrupt" || !same || created {
                    fails.push(format!("{name}: refused (3): {code} {v} {err}"));
                }
            }
        }
    }
    // A second CRD claiming `BasketCollection` for `Cart` items: no guess.
    let cart = crd_with_items("carts", "Cart", "BasketCollection", &uid(5));
    let items = vec![untyped(
        cr_with_items("Basket", "c", &uid(4), json!([])),
        &["kind"],
    )];
    for reversed in [false, true] {
        let mut defs = definitions();
        defs.push(cart.clone());
        let docs = ordered(
            defs,
            vec![list_of("BasketCollection", items.clone())],
            reversed,
        );
        let name = format!("ambiguous-{reversed}");
        let p = bundle(&root, &name, &docs);
        let (code, v, err, same, created) = run(&root, &name, &p, &["--skip-rejects"]);
        let guess = v["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("refusing to guess");
        if code != 3 || !guess || !same || created {
            fails.push(format!(
                "{name}: ambiguous collection (3): {code} {v} {err}"
            ));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// An array (also an empty one) as a direct element of a typed list — a built-in
/// APIServiceList holding a valid ConfigMap or an untyped remote registration, a
/// bundled collection holding its own kind — is refused (exit 3, also with
/// --skip-rejects), nothing written; a generic `List` and a top-level array still
/// nest arrays.
#[test]
fn arrays_inside_typed_lists_are_corrupt() {
    let root = test_dir("integrity-bundle-typed-arrays");
    let mut fails = Vec::new();
    let services = |items: Value| {
        json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList",
            "metadata": {"resourceVersion": "40"}, "items": items})
    };
    let remote = untyped(
        api_service("v1beta1.metrics.k8s.io", "metrics.k8s.io", "31"),
        &["apiVersion", "kind"],
    );
    let shop = cr_with_items("ShoppingList", "a", &uid(2), json!([]));
    let cases = [
        (
            "configmap",
            vec![ns_doc(), services(json!([[cm_doc("11", "v")]]))],
        ),
        ("remote", vec![ns_doc(), services(json!([[remote]]))]),
        ("empty", vec![ns_doc(), services(json!([[]]))]),
        (
            "collection",
            [
                definitions(),
                vec![list_of("ShoppingListList", vec![json!([shop])])],
            ]
            .concat(),
        ),
    ];
    for (label, docs) in cases {
        for args in [&[][..], &["--skip-rejects"][..]] {
            let name = format!("{label}-{}", args.len());
            let p = bundle(&root, &name, &docs);
            let (code, v, err, same, created) = run(&root, &name, &p, args);
            if code != 3 || v["error"]["kind"] != "corrupt" || !same || created {
                fails.push(format!("{name}: refused (3): {code} {v} {err}"));
            }
        }
    }
    let generic = json!({"apiVersion": "v1", "kind": "List", "metadata": {},
        "items": [[ns_doc()], [[cm_doc("11", "v")]]]});
    for (label, doc) in [
        ("generic", generic),
        ("top-level", json!([ns_doc(), [cm_doc("11", "v")]])),
    ] {
        let p = bundle(&root, label, &[doc]);
        let (code, v, err, _, _) = run(&root, label, &p, &["--dry-run"]);
        if code != 0 || v["resources"]["configmaps"] != 1 {
            fails.push(format!(
                "{label}: nested arrays still import: {code} {v} {err}"
            ));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}
