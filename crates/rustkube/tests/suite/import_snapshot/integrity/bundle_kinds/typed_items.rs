//! RC16FA-04-G/H: a bundled CRD's collection (its `listKind`, also a custom spelling)
//! types its items like a built-in typed list, and every direct element of a typed
//! list is an object.

use serde_json::{Value, json};

use super::{
    BASKET_UID, SHOP_UID, api_service, bundle, cm_doc, cr_with_items, crd_with_items, imported,
    ns_doc, run, test_dir, uid, untyped,
};

/// A bundled collection `kind` of `example.com/v1` holding `items`.
fn list_of(kind: &str, items: &[Value]) -> Value {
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
            &[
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
            &[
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
                vec![list_of(list, std::slice::from_ref(&item))],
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
    let items = [untyped(
        cr_with_items("Basket", "c", &uid(4), json!([])),
        &["kind"],
    )];
    for reversed in [false, true] {
        let mut defs = definitions();
        defs.push(cart.clone());
        let docs = ordered(defs, vec![list_of("BasketCollection", &items)], reversed);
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
                vec![list_of("ShoppingListList", &[json!([shop])])],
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

/// Imports `docs` (as bundle `name`) in every refusal-relevant mode: plain,
/// --skip-rejects, and dry-run and precheck with --skip-rejects; each must be corrupt
/// (exit 3) with the source unchanged and nothing created.
fn expect_corrupt(root: &std::path::Path, name: &str, docs: &[Value], fails: &mut Vec<String>) {
    let p = bundle(root, name, docs);
    for (mode, args) in [
        ("plain", &[][..]),
        ("skip", &["--skip-rejects"][..]),
        ("dry-run", &["--dry-run", "--skip-rejects"][..]),
        ("precheck", &["--precheck", "--skip-rejects"][..]),
    ] {
        let label = format!("{name}-{mode}");
        let (code, v, err, same, created) = run(root, &label, &p, args);
        if code != 3 || v["error"]["kind"] != "corrupt" || !same || created {
            fails.push(format!(
                "{label}: corrupt (3), nothing written: {code} {v} {err}"
            ));
        }
    }
}

/// RC16FA-04-I: two bundled definitions of one `(group, kind)` with different
/// destinations — `baskets` (Basket / BasketCollection) and a second one, pending
/// (status with only storedVersions) or established, under another plural or scope
/// and its own list kind — are refused (exit 3) in both definition orders and with
/// the collection before or after them, also with --skip-rejects, dry-run and
/// precheck: an untyped item of BasketCollection is never stored under the other
/// definition's prefix.
#[test]
fn one_kind_in_two_definitions_is_corrupt() {
    let root = test_dir("integrity-bundle-crd-same-kind");
    let mut fails = Vec::new();
    let basket = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    let mut pending = crd_with_items("carts", "Basket", "CartCollection", &uid(5));
    pending["status"] = json!({"storedVersions": ["v1"]});
    let carts = crd_with_items("carts", "Basket", "CartCollection", &uid(5));
    let mut cluster = crd_with_items("baskets", "Basket", "CartCollection", &uid(6));
    cluster["spec"]["scope"] = json!("Cluster");
    let item = untyped(
        cr_with_items("Basket", "c", &uid(4), json!([])),
        &["apiVersion", "kind"],
    );
    let list = list_of("BasketCollection", std::slice::from_ref(&item));
    for (label, second) in [
        ("pending", &pending),
        ("carts", &carts),
        ("scope", &cluster),
    ] {
        for (defs_label, defs) in [
            (
                "basket-first",
                vec![ns_doc(), basket.clone(), second.clone()],
            ),
            (
                "basket-last",
                vec![ns_doc(), second.clone(), basket.clone()],
            ),
        ] {
            for reversed in [false, true] {
                let docs = ordered(defs.clone(), vec![list.clone()], reversed);
                let name = format!("{label}-{defs_label}-{reversed}");
                expect_corrupt(&root, &name, &docs, &mut fails);
            }
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-J: the collection of a definition with a list kind but a missing, empty
/// or non-string kind holding nothing, an empty array, a nested ConfigMap or a direct
/// ConfigMap is refused (exit 3) in both document orders, also with --skip-rejects,
/// dry-run and precheck: it is never read as a generic List.
#[test]
fn collections_of_unresolved_definitions_are_corrupt() {
    let root = test_dir("integrity-bundle-crd-no-kind");
    let mut fails = Vec::new();
    let base = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    let mut missing = base.clone();
    missing["spec"]["names"]
        .as_object_mut()
        .unwrap()
        .remove("kind");
    let mut empty = base.clone();
    empty["spec"]["names"]["kind"] = json!("");
    let mut number = base;
    number["spec"]["names"]["kind"] = json!(7);
    for (label, def) in [("missing", missing), ("empty", empty), ("number", number)] {
        for (payload, items) in [
            ("none", vec![]),
            ("empty-array", vec![json!([])]),
            ("nested-configmap", vec![json!([cm_doc("11", "v")])]),
            ("direct-configmap", vec![cm_doc("11", "v")]),
        ] {
            for reversed in [false, true] {
                let docs = ordered(
                    vec![ns_doc(), def.clone()],
                    vec![list_of("BasketCollection", &items)],
                    reversed,
                );
                let name = format!("{label}-{payload}-{reversed}");
                expect_corrupt(&root, &name, &docs, &mut fails);
            }
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-K: a bundled definition whose collection is a built-in list kind of the
/// same group (`apiregistration.k8s.io` `APIServiceList` for `Registration` items) is
/// refused (exit 3) in both orders, while the same list kind in another group is the
/// definition's own collection (its untyped item is stored under the definition's
/// prefix with its UID); a direct null or scalar entry of a built-in typed list or a
/// bundled collection is refused (exit 3).
#[test]
fn built_in_list_collisions_and_scalar_items_are_corrupt() {
    let root = test_dir("integrity-bundle-crd-builtin-list");
    let mut fails = Vec::new();
    let mut same_group = crd_with_items("registrations", "Registration", "APIServiceList", &uid(5));
    same_group["spec"]["group"] = json!("apiregistration.k8s.io");
    same_group["metadata"]["name"] = json!("registrations.apiregistration.k8s.io");
    let services = |items: Value| {
        json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList",
            "metadata": {"resourceVersion": "40"}, "items": items})
    };
    let remote = api_service("v1beta1.metrics.k8s.io", "metrics.k8s.io", "31");
    for reversed in [false, true] {
        let docs = ordered(
            vec![ns_doc(), same_group.clone()],
            vec![services(json!([remote]))],
            reversed,
        );
        expect_corrupt(&root, &format!("same-group-{reversed}"), &docs, &mut fails);
    }
    // Another group: the definition's own collection.
    let other = crd_with_items("registrations", "Registration", "APIServiceList", &uid(5));
    let item = untyped(
        cr_with_items("Registration", "r", &uid(6), json!([])),
        &["apiVersion", "kind"],
    );
    let docs = vec![ns_doc(), other, list_of("APIServiceList", &[item])];
    match imported(&root, "other-group", &bundle(&root, "other-group", &docs)) {
        Ok(objs)
            if objs.len() == 1
                && objs[0].0 == "/registry/crds/example.com/registrations/demo/r"
                && objs[0].1["kind"] == "Registration"
                && objs[0].1["metadata"]["uid"] == uid(6).as_str() => {}
        other => fails.push(format!("other-group: one Registration: {other:?}")),
    }
    for (label, entry) in [
        ("null", Value::Null),
        ("number", json!(7)),
        ("string", json!("x")),
    ] {
        expect_corrupt(
            &root,
            &format!("builtin-{label}"),
            &[ns_doc(), services(json!([entry]))],
            &mut fails,
        );
        let docs = [
            definitions(),
            vec![list_of("ShoppingListList", std::slice::from_ref(&entry))],
        ]
        .concat();
        expect_corrupt(&root, &format!("collection-{label}"), &docs, &mut fails);
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-L: a pending definition in a built-in group whose kind is a built-in kind
/// (`rbac.authorization.k8s.io` `Role` via `GrantCollection`) is refused (exit 3) in
/// both orders, so its untyped collection item is never stored as a built-in Role;
/// the same definition in another group types and keys its item under its own
/// prefix.
#[test]
fn rc16fa_04_l_built_in_kinds_of_bundled_definitions_are_corrupt() {
    let root = test_dir("integrity-bundle-04l");
    let mut fails = Vec::new();
    let mut grants = crd_with_items("grants", "Role", "GrantCollection", &uid(5));
    grants["spec"]["group"] = json!("rbac.authorization.k8s.io");
    grants["metadata"]["name"] = json!("grants.rbac.authorization.k8s.io");
    grants["status"] = json!({"storedVersions": ["v1"]});
    let role = json!({"metadata": {"name": "r", "namespace": "demo", "uid": uid(6)}, "rules": []});
    let list = json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "GrantCollection",
        "metadata": {"resourceVersion": "40"}, "items": [role]});
    for reversed in [false, true] {
        let docs = ordered(vec![ns_doc(), grants.clone()], vec![list.clone()], reversed);
        expect_corrupt(&root, &format!("rbac-{reversed}"), &docs, &mut fails);
    }
    let other = crd_with_items("grants", "Role", "GrantCollection", &uid(5));
    let item = untyped(
        cr_with_items("Role", "r", &uid(6), json!([])),
        &["apiVersion", "kind"],
    );
    let docs = vec![ns_doc(), other, list_of("GrantCollection", &[item])];
    match imported(&root, "other-group", &bundle(&root, "other-group", &docs)) {
        Ok(objs)
            if objs.len() == 1
                && objs[0].0 == "/registry/crds/example.com/grants/demo/r"
                && objs[0].1["kind"] == "Role"
                && objs[0].1["metadata"]["uid"] == uid(6).as_str() => {}
        other => fails.push(format!("other-group: one example.com Role: {other:?}")),
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-M: a second definition whose kind is the first one's list kind stays a
/// name collision when it resolves no resource (no spec.scope, or no plural): a
/// named or unnamed `ShoppingListList` holding a ShoppingList is refused (exit 3) in
/// both orders, also with --skip-rejects, and its child is never published.
#[test]
fn rc16fa_04_m_unresolved_definitions_keep_the_list_object_guard() {
    let root = test_dir("integrity-bundle-04m");
    let mut fails = Vec::new();
    let shop = crd_with_items(
        "shoppinglists",
        "ShoppingList",
        "ShoppingListList",
        SHOP_UID,
    );
    let clash = crd_with_items(
        "shoppinglistlists",
        "ShoppingListList",
        "ShoppingListListList",
        &uid(5),
    );
    let mut no_scope = clash.clone();
    no_scope["spec"].as_object_mut().unwrap().remove("scope");
    let mut no_plural = clash;
    no_plural["spec"]["names"]
        .as_object_mut()
        .unwrap()
        .remove("plural");
    no_plural["status"]["acceptedNames"]
        .as_object_mut()
        .unwrap()
        .remove("plural");
    let child = cr_with_items("ShoppingList", "d", &uid(6), Value::Null);
    let unnamed = list_of("ShoppingListList", std::slice::from_ref(&child));
    let named = cr_with_items("ShoppingListList", "outer", &uid(7), json!([child]));
    for (label, def) in [("no-scope", &no_scope), ("no-plural", &no_plural)] {
        for (doc_label, doc) in [("unnamed", &unnamed), ("named", &named)] {
            for reversed in [false, true] {
                let docs = ordered(
                    vec![ns_doc(), shop.clone(), def.clone()],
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

/// RC16FA-04-N: a collection still served under its accepted list kind (`List` in
/// `example.com/v1`, a pending rename to BasketCollection) is the definition's typed
/// collection: its fully typed and untyped Baskets import in both orders under the
/// exact keys and UIDs; a non-core `List` no definition claims stays refused.
#[test]
fn rc16fa_04_n_a_collection_under_its_accepted_list_kind_is_typed() {
    let root = test_dir("integrity-bundle-04n");
    let mut fails = Vec::new();
    let mut basket = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    basket["status"]["acceptedNames"]["listKind"] = json!("List");
    let items = [
        cr_with_items("Basket", "c", &uid(4), json!([])),
        untyped(
            cr_with_items("Basket", "f", &uid(9), Value::Null),
            &["apiVersion", "kind"],
        ),
    ];
    let want = [
        ("/registry/crds/example.com/baskets/demo/c", uid(4)),
        ("/registry/crds/example.com/baskets/demo/f", uid(9)),
    ];
    for reversed in [false, true] {
        let docs = ordered(
            vec![ns_doc(), basket.clone()],
            vec![list_of("List", &items)],
            reversed,
        );
        let name = format!("renamed-{reversed}");
        let got = imported(&root, &name, &bundle(&root, &name, &docs));
        let exact = got.as_ref().is_ok_and(|objs| {
            objs.len() == want.len()
                && objs.iter().zip(&want).all(|((k, o), (wk, wu))| {
                    k == wk && o["kind"] == "Basket" && o["metadata"]["uid"] == wu.as_str()
                })
        });
        if !exact {
            fails.push(format!("{name}: the two Baskets: {got:?}"));
        }
    }
    let unrelated = json!({"apiVersion": "example.org/v1", "kind": "List", "metadata": {},
        "items": [cm_doc("11", "v")]});
    let docs = vec![ns_doc(), basket, unrelated];
    expect_corrupt(&root, "unrelated", &docs, &mut fails);
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-O: only the exact JSON string apiVersion `v1` makes a `List` generic: `v2`,
/// `/v1`, an absent, null, empty, numeric or array apiVersion with nested items is
/// refused (exit 3) with nothing published; the `v1` control imports.
#[test]
fn rc16fa_04_o_generic_lists_need_the_exact_v1_api_version() {
    let root = test_dir("integrity-bundle-04o");
    let mut fails = Vec::new();
    let generic = |av: Option<Value>| {
        let mut l = json!({"kind": "List", "metadata": {},
            "items": [[ns_doc()], [[cm_doc("11", "v")]]]});
        if let Some(av) = av {
            l["apiVersion"] = av;
        }
        l
    };
    for (label, av) in [
        ("v2", Some(json!("v2"))),
        ("slash-v1", Some(json!("/v1"))),
        ("absent", None),
        ("null", Some(Value::Null)),
        ("empty", Some(json!(""))),
        ("number", Some(json!(7))),
        ("array", Some(json!(["v1"]))),
    ] {
        expect_corrupt(&root, label, &[generic(av)], &mut fails);
    }
    let p = bundle(&root, "v1", &[generic(Some(json!("v1")))]);
    let (code, v, err, _, _) = run(&root, "v1", &p, &["--dry-run"]);
    if code != 0 || v["resources"]["configmaps"] != 1 {
        fails.push(format!("v1: the generic List imports: {code} {v} {err}"));
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// The stored custom resources of bundle `docs` (a plain import, which must succeed
/// without rejects) as `(key, kind, uid)`.
fn stored(
    root: &std::path::Path,
    name: &str,
    docs: &[Value],
) -> Result<Vec<(String, String, String)>, String> {
    imported(root, name, &bundle(root, name, docs)).map(|objs| {
        objs.into_iter()
            .map(|(k, o)| {
                let s = |v: &Value| v.as_str().unwrap_or_default().to_owned();
                (k, s(&o["kind"]), s(&o["metadata"]["uid"]))
            })
            .collect()
    })
}

/// `(key, kind, uid)` of a demo Basket-store object.
fn at(name: &str, kind: &str, n: u8) -> (String, String, String) {
    (
        format!("/registry/crds/example.com/baskets/demo/{name}"),
        kind.to_owned(),
        uid(n),
    )
}

/// RC16FA-04-P: two documents for one definition name that differ anywhere — only
/// metadata.uid, or only a schema minimum the collection's object relies on — are
/// refused (exit 3) in both orders and every mode, before either copy can win;
/// identical copies (also one listed without TypeMeta in a
/// CustomResourceDefinitionList) coalesce: a plain import succeeds with no duplicate
/// reject and the object keeps its key and UID.
#[test]
fn rc16fa_04_p_one_definition_name_with_different_content_is_corrupt() {
    let root = test_dir("integrity-bundle-04p");
    let mut fails = Vec::new();
    let base = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    let mut other_uid = base.clone();
    other_uid["metadata"]["uid"] = json!(uid(5));
    let mut strict = base.clone();
    strict["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["size"]["minimum"] = json!(2);
    let list = list_of(
        "BasketCollection",
        &[cr_with_items("Basket", "c", &uid(4), json!([]))],
    );
    for (label, second) in [("uid", &other_uid), ("schema", &strict)] {
        for (order, defs) in [
            ("base-first", vec![ns_doc(), base.clone(), second.clone()]),
            ("base-last", vec![ns_doc(), second.clone(), base.clone()]),
        ] {
            let docs = [defs, vec![list.clone()]].concat();
            expect_corrupt(&root, &format!("{label}-{order}"), &docs, &mut fails);
        }
    }
    let crd_list = json!({"apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinitionList", "metadata": {},
        "items": [untyped(base.clone(), &["apiVersion", "kind"])]});
    for (label, docs) in [
        (
            "identical",
            vec![ns_doc(), base.clone(), base.clone(), list.clone()],
        ),
        ("identical-listed", vec![ns_doc(), base, crd_list, list]),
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

/// RC16FA-04-Q: a definition whose spec.names.listKind is not a string (7) still
/// claims its inferred `BasketList`, and that collection — even empty — is refused
/// (exit 3) in both orders and every mode before its items or revision are read; an
/// absent or null listKind is valid defaulting: `BasketList` imports its Basket.
#[test]
fn rc16fa_04_q_a_malformed_list_kind_refuses_its_collection() {
    let root = test_dir("integrity-bundle-04q");
    let mut fails = Vec::new();
    let mut pending = crd_with_items("baskets", "Basket", "BasketList", BASKET_UID);
    pending["status"] = json!({"storedVersions": ["v1"]});
    let mut malformed = pending.clone();
    malformed["spec"]["names"]["listKind"] = json!(7);
    for reversed in [false, true] {
        let docs = ordered(
            vec![ns_doc(), malformed.clone()],
            vec![list_of("BasketList", &[])],
            reversed,
        );
        expect_corrupt(&root, &format!("seven-{reversed}"), &docs, &mut fails);
    }
    let mut absent = pending.clone();
    absent["spec"]["names"]
        .as_object_mut()
        .unwrap()
        .remove("listKind");
    let mut null = pending;
    null["spec"]["names"]["listKind"] = Value::Null;
    let item = untyped(
        cr_with_items("Basket", "c", &uid(4), json!([])),
        &["apiVersion", "kind"],
    );
    for (label, def) in [("absent", absent), ("null", null)] {
        for reversed in [false, true] {
            let docs = ordered(
                vec![ns_doc(), def.clone()],
                vec![list_of("BasketList", std::slice::from_ref(&item))],
                reversed,
            );
            let name = format!("{label}-{reversed}");
            match stored(&root, &name, &docs) {
                Ok(got) if got == [at("c", "Basket", 4)] => {}
                other => fails.push(format!("{name}: BasketList imports its Basket: {other:?}")),
            }
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-04-R: objects carry ONE kind — the accepted kind (`Hamper`) when populated —
/// and a served or stored version. An accepted-kind object, an untyped collection
/// item (defaulted to the accepted kind), a served-only (v2) and a stored-only (v3,
/// unserved but in storedVersions) object import under the definition's prefix with
/// their kind and UID; the spec-only spelling (`Basket`) and an unserved, unstored
/// version (v4) are ordinary rejects (exit 6; dropped with --skip-rejects).
#[test]
fn rc16fa_04_r_objects_carry_the_served_kind_and_version() {
    let root = test_dir("integrity-bundle-04r");
    let mut fails = Vec::new();
    let mut crd = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    crd["status"]["acceptedNames"]["kind"] = json!("Hamper");
    let v1 = crd["spec"]["versions"][0].clone();
    for (name, served) in [("v2", true), ("v3", false), ("v4", false)] {
        let mut v = v1.clone();
        v["name"] = json!(name);
        v["served"] = json!(served);
        v["storage"] = json!(false);
        crd["spec"]["versions"].as_array_mut().unwrap().push(v);
    }
    crd["status"]["storedVersions"] = json!(["v1", "v3"]);
    let object = |kind: &str, version: &str, name: &str, n: u8| {
        let mut o = cr_with_items(kind, name, &uid(n), json!([]));
        o["apiVersion"] = json!(format!("example.com/{version}"));
        o
    };
    let untyped_item = untyped(object("Hamper", "v1", "b", 11), &["kind"]);
    for (label, doc, want) in [
        (
            "accepted",
            object("Hamper", "v1", "a", 10),
            at("a", "Hamper", 10),
        ),
        (
            "omitted",
            list_of("BasketCollection", &[untyped_item]),
            at("b", "Hamper", 11),
        ),
        (
            "served-only",
            object("Hamper", "v2", "s", 12),
            at("s", "Hamper", 12),
        ),
        (
            "stored-only",
            object("Hamper", "v3", "t", 13),
            at("t", "Hamper", 13),
        ),
    ] {
        match stored(&root, label, &[ns_doc(), crd.clone(), doc]) {
            Ok(got) if got == [want.clone()] => {}
            other => fails.push(format!("{label}: imported as {want:?}: {other:?}")),
        }
    }
    for (label, doc, why) in [
        (
            "spec-kind",
            object("Basket", "v1", "k", 14),
            "serves its objects as kind `Hamper`",
        ),
        (
            "neither",
            object("Hamper", "v4", "n", 15),
            "neither served nor stored",
        ),
    ] {
        let p = bundle(&root, label, &[ns_doc(), crd.clone(), doc]);
        let (code, v, err, _, created) = run(&root, label, &p, &[]);
        let reasons: Vec<&str> = v["rejects"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|r| r["reason"].as_str().unwrap_or_default())
            .collect();
        let ordinary = v["rejects"][0]["mandatory"] == false;
        if code != 6 || created || reasons.len() != 1 || !reasons[0].contains(why) || !ordinary {
            fails.push(format!(
                "{label}: one ordinary reject (6): {code} {v} {err}"
            ));
        }
        let skip = format!("{label}-skip");
        let (code, v, err, _, _) = run(&root, &skip, &p, &["--dry-run", "--skip-rejects"]);
        if code != 0 || v["custom_resources"] != 0 {
            fails.push(format!(
                "{skip}: dropped with --skip-rejects: {code} {v} {err}"
            ));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}
