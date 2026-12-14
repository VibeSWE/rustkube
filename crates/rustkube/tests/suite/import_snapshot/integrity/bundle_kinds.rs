//! RC16FA-04-C/D: a bundle document is a `List` envelope only when its group and kind
//! name a list (`List`, a built-in list kind or a bundled CRD's `listKind`), and a
//! sharded list is never imported as the whole collection.

use std::path::Path;

use serde_json::{Value, json};

use super::super::{cr, crd, entries, open_imported};
use super::{assert_refused, cm_doc, import, ns_doc, s, test_dir, write_fixture};

const SHOP_UID: &str = "c0000000-0000-4000-8000-000000000001";
const BASKET_UID: &str = "c0000000-0000-4000-8000-000000000002";

/// A namespaced CRD `kind` (`plural`.example.com, listKind `list_kind`) whose schema
/// allows a top-level nullable `items` array of strings.
fn crd_with_items(plural: &str, kind: &str, list_kind: &str, uid: &str) -> Value {
    let mut c: Value = serde_json::from_slice(&crd(
        "example.com",
        plural,
        kind,
        true,
        &[("v1", true)],
        uid,
    ))
    .unwrap();
    for v in c["spec"]["versions"].as_array_mut().unwrap() {
        v["schema"]["openAPIV3Schema"]["properties"]["items"] =
            json!({"type": "array", "nullable": true, "items": {"type": "string"}});
    }
    c["spec"]["names"]["listKind"] = json!(list_kind);
    c["status"]["acceptedNames"]["listKind"] = json!(list_kind);
    c
}

/// A named `kind` custom resource in `demo` carrying `items`.
fn cr_with_items(kind: &str, name: &str, uid: &str, items: Value) -> Value {
    let mut o: Value = serde_json::from_slice(&cr(
        "example.com/v1",
        kind,
        Some("demo"),
        name,
        uid,
        json!({"size": 1}),
        None,
    ))
    .unwrap();
    o["items"] = items;
    o
}

/// Writes `docs` as separate JSON documents.
fn bundle(root: &Path, name: &str, docs: &[Value]) -> std::path::PathBuf {
    let text: Vec<String> = docs.iter().map(Value::to_string).collect();
    write_fixture(root, &format!("{name}.json"), text.join("\n").as_bytes())
}

/// Imports `p` into `root/name`; returns the stored objects by key (or the failure).
fn imported(root: &Path, name: &str, p: &Path) -> Result<Vec<(String, Value)>, String> {
    let dd = root.join(name);
    let (code, v, err) = import(&[s(p), "--data-dir", s(&dd), "--format", "bundle"]);
    if code != 0 {
        return Err(format!("exit {code}: {v} {err}"));
    }
    let (_, m) = entries(&open_imported(&dd));
    Ok(m.into_iter()
        .filter(|(k, _)| k.starts_with("/registry/crds/example.com/"))
        .map(|(k, e)| (k, serde_json::from_slice(&e.value).unwrap()))
        .collect())
}

/// A named custom resource whose kind ends in `List` and that has an `items` field
/// (null, empty or populated) is one object, kept with its `items`, whatever the
/// document order; the CRD's real `listKind` (also one without the `List` suffix) is a
/// collection; a kind naming both a list and an object is refused.
#[test]
fn named_custom_resources_with_items_are_objects() {
    let root = test_dir("integrity-bundle-kinds");
    let shop = crd_with_items(
        "shoppinglists",
        "ShoppingList",
        "ShoppingListList",
        SHOP_UID,
    );
    let mut fails = Vec::new();
    for (label, items) in [
        ("null", Value::Null),
        ("empty", json!([])),
        ("populated", json!(["milk", "eggs"])),
    ] {
        for reversed in [false, true] {
            let obj = cr_with_items("ShoppingList", "weekly", &uid(1), items.clone());
            let docs = if reversed {
                vec![obj, ns_doc(), shop.clone()]
            } else {
                vec![ns_doc(), shop.clone(), obj]
            };
            let name = format!("{label}-{reversed}");
            match imported(&root, &name, &bundle(&root, &name, &docs)) {
                Ok(objs) if objs.len() == 1 && objs[0].1["items"] == items => {}
                other => fails.push(format!("{name}: one object with its items: {other:?}")),
            }
        }
    }
    // The genuine collections: ShoppingListList, and a listKind without the suffix.
    let basket = crd_with_items("baskets", "Basket", "BasketCollection", BASKET_UID);
    let list_of = |kind: &str, items: Vec<Value>| {
        json!({"apiVersion": "example.com/v1", "kind": kind,
            "metadata": {"resourceVersion": "40"}, "items": items})
    };
    let docs = vec![
        list_of(
            "ShoppingListList",
            vec![
                cr_with_items("ShoppingList", "a", &uid(2), json!(["x"])),
                cr_with_items("ShoppingList", "b", &uid(3), Value::Null),
            ],
        ),
        list_of(
            "BasketCollection",
            vec![cr_with_items("Basket", "c", &uid(4), json!([]))],
        ),
        ns_doc(),
        shop.clone(),
        basket,
    ];
    match imported(&root, "collections", &bundle(&root, "collections", &docs)) {
        Ok(objs)
            if objs.len() == 3
                && objs
                    .iter()
                    .any(|(k, o)| k.ends_with("/a") && o["items"] == json!(["x"])) => {}
        other => fails.push(format!("collections: three objects: {other:?}")),
    }
    // A second CRD whose kind is the first one's listKind: no guess.
    let clash = crd_with_items(
        "shoppinglistlists",
        "ShoppingListList",
        "ShoppingListListList",
        &uid(5),
    );
    let docs = vec![
        ns_doc(),
        shop,
        clash,
        list_of(
            "ShoppingListList",
            vec![cr_with_items("ShoppingList", "d", &uid(6), Value::Null)],
        ),
    ];
    let p = bundle(&root, "clash", &docs);
    // Negative-control variant: report every subcase instead of panicking here.
    let dd = root.join("dd-clash");
    let (code, v, _) = import(&[
        s(&p),
        "--data-dir",
        s(&dd),
        "--format",
        "bundle",
        "--skip-rejects",
    ]);
    if code != 3
        || dd.exists()
        || !v["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("refusing to guess")
    {
        fails.push(format!("clash: refused as ambiguous: {v}"));
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

fn uid(n: u8) -> String {
    format!("c1000000-0000-4000-8000-0000000000{n:02}")
}

/// RC16FA-04-D: a list carrying `metadata.shardInfo` (typed, generic, nested, and the
/// final page of one shard) is refused even with --skip-rejects; a null one imports.
#[test]
fn sharded_lists_are_refused() {
    let root = test_dir("integrity-bundle-shard");
    let args = ["--format", "bundle", "--skip-rejects"];
    let shard = json!({"selector": "shardRange(object.metadata.uid, '0x0', '0x8')"});
    let typed = |meta: Value| {
        json!({"apiVersion": "v1", "kind": "ConfigMapList", "metadata": meta,
            "items": [cm_doc("11", "v")]})
    };
    let generic = |meta: Value, items: Vec<Value>| json!({"apiVersion": "v1", "kind": "List", "metadata": meta, "items": items});
    let cases = [
        (
            "typed",
            vec![
                ns_doc(),
                typed(json!({"resourceVersion": "20", "shardInfo": shard})),
            ],
        ),
        (
            "typed-final-page",
            vec![
                ns_doc(),
                typed(
                    json!({"resourceVersion": "20", "continue": "", "remainingItemCount": 0,
                    "shardInfo": shard}),
                ),
            ],
        ),
        (
            "generic",
            vec![generic(
                json!({"shardInfo": shard}),
                vec![ns_doc(), cm_doc("11", "v")],
            )],
        ),
        (
            "nested",
            vec![generic(
                json!({}),
                vec![ns_doc(), typed(json!({"shardInfo": shard}))],
            )],
        ),
    ];
    let mut fails = Vec::new();
    for (name, docs) in cases {
        let p = bundle(&root, name, &docs);
        let v = assert_refused(&root, name, &[&p], &args, 3);
        let msg = v["error"]["message"].as_str().unwrap_or_default();
        if v["error"]["kind"] != "corrupt" || !msg.contains("shardInfo") {
            fails.push(format!("{name}: refused for its shard: {v}"));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
    let p = bundle(
        &root,
        "null",
        &[
            ns_doc(),
            typed(json!({"resourceVersion": "20", "shardInfo": null})),
        ],
    );
    let (code, v, err) = import(&[
        s(&p),
        "--data-dir",
        s(&root.join("ok")),
        "--dry-run",
        args[0],
        args[1],
    ]);
    assert_eq!(code, 0, "{v} {err}");
}

/// An `apiregistration.k8s.io/v1` APIService.
fn api_service(name: &str, group: &str, rv: &str) -> Value {
    json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
        "metadata": {"name": name, "uid": format!("c2000000-0000-4000-8000-0000000000{rv}"),
            "resourceVersion": rv, "creationTimestamp": "2026-01-02T03:04:05Z"},
        "spec": {"group": group, "version": "v1beta1", "groupPriorityMinimum": 100,
            "versionPriority": 100, "insecureSkipTLSVerify": true,
            "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443}}})
}

/// RC16FA-06-A: bundle keying and List classification share one resource set, which
/// includes the opt-in APIService (outside `registry::ALL`): a single APIService and
/// an `APIServiceList` are keyed (never rejected as unknown, never read as an object),
/// and whatever the planner then does with them, nothing is rejected.
#[test]
fn api_services_and_their_list_are_resources_of_the_bundle() {
    let root = test_dir("integrity-bundle-apiservice");
    let list = json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList",
        "metadata": {"resourceVersion": "40"},
        "items": [api_service("v1beta1.custom.metrics.k8s.io", "custom.metrics.k8s.io", "31")]});
    let docs = [
        ns_doc(),
        api_service("v1beta1.metrics.k8s.io", "metrics.k8s.io", "30"),
        list,
    ];
    let p = bundle(&root, "apiservices", &docs);
    let (code, v, err) = import(&[
        s(&p),
        "--data-dir",
        s(&root.join("dd")),
        "--format",
        "bundle",
        "--dry-run",
    ]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["rejected"], 0, "{v}");
    let skipped: Vec<&str> = v["skipped_keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|k| k["key"].as_str())
        .collect();
    for name in ["v1beta1.metrics.k8s.io", "v1beta1.custom.metrics.k8s.io"] {
        let key = format!("/registry/apiregistration.k8s.io/apiservices/{name}");
        let imported = v["resources"]["apiservices.apiregistration.k8s.io"] == 2;
        assert!(skipped.contains(&key.as_str()) || imported, "{key}: {v}");
    }
}
