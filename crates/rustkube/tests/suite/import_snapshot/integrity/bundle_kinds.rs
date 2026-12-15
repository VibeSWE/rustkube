//! RC16FA-04-C/D/E: a bundle document is a `List` envelope only when its group and
//! kind name a list (`List`, a built-in or opt-in list kind or a bundled CRD's
//! `listKind`), a sharded or paginated list is never imported as the whole collection
//! (nor an unresolved unnamed envelope carrying those markers), and the opt-in
//! APIService and DRA kinds keep their mandatory rejects (RC16FA-06-A).

use std::path::Path;

use serde_json::{Value, json};

use super::super::{cr, crd, entries, open_imported};
use super::{assert_refused, cm_doc, import, ns_doc, s, test_dir, write_fixture};

mod typed_items;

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
    let v = assert_refused(
        &root,
        "clash",
        &[&p],
        &["--format", "bundle", "--skip-rejects"],
        3,
    );
    if !v["error"]["message"]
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

/// An `apiregistration.k8s.io/v1` APIService with a remote backend (`spec.service`).
fn api_service(name: &str, group: &str, rv: &str) -> Value {
    json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
        "metadata": {"name": name, "uid": format!("c2000000-0000-4000-8000-0000000000{rv}"),
            "resourceVersion": rv, "creationTimestamp": "2026-01-02T03:04:05Z"},
        "spec": {"group": group, "version": "v1beta1", "groupPriorityMinimum": 100,
            "versionPriority": 100, "insecureSkipTLSVerify": true,
            "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443}}})
}

/// The automanaged local registration of `apps/v1` (what the aggregator re-creates).
fn local_api_service(rv: &str) -> Value {
    json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
        "metadata": {"name": "v1.apps", "uid": format!("c2000000-0000-4000-8000-0000000000{rv}"),
            "resourceVersion": rv, "creationTimestamp": "2026-01-02T03:04:05Z",
            "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}},
        "spec": {"group": "apps", "version": "v1", "groupPriorityMinimum": 17800,
            "versionPriority": 15}})
}

/// Imports bundle `p` into `root/dd-<name>` with `args`: exit code, report, stderr,
/// whether `p` is unchanged and whether the data dir was created.
fn run(root: &Path, name: &str, p: &Path, args: &[&str]) -> (u8, Value, String, bool, bool) {
    let before = std::fs::read(p).unwrap();
    let dd = root.join(format!("dd-{name}"));
    let mut a = vec![s(p), "--data-dir", s(&dd), "--format", "bundle"];
    a.extend_from_slice(args);
    let (code, v, err) = import(&a);
    (
        code,
        v,
        err,
        std::fs::read(p).unwrap() == before,
        dd.exists(),
    )
}

/// The keys of `v`'s rejects, each with its `mandatory` flag.
fn rejects(v: &Value) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = v["rejects"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|r| {
            (
                r["key"].as_str().unwrap_or_default().to_owned(),
                r["mandatory"] == true,
            )
        })
        .collect();
    out.sort();
    out
}

/// RC16FA-06-A: bundle keying and List classification share one resource set, which
/// includes the opt-in APIService (outside `registry::ALL`): a single APIService and
/// an `APIServiceList` are keyed (never rejected as unknown, never read as an object).
/// A remote registration is imported (RC16FA-06: its uid, backend and `caBundle`),
/// with or without --skip-rejects; only the automanaged local one is skipped.
#[test]
fn api_services_and_their_list_are_resources_of_the_bundle() {
    let root = test_dir("integrity-bundle-apiservice");
    let list = json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList",
        "metadata": {"resourceVersion": "40"},
        "items": [api_service("v1beta1.custom.metrics.k8s.io", "custom.metrics.k8s.io", "31"),
            local_api_service("32")]});
    let docs = [
        ns_doc(),
        api_service("v1beta1.metrics.k8s.io", "metrics.k8s.io", "30"),
        list,
    ];
    let p = bundle(&root, "apiservices", &docs);
    let key = |n: &str| format!("/registry/apiregistration.k8s.io/apiservices/{n}");
    let mut fails = Vec::new();
    for (label, args, writes) in [
        ("plain", &[][..], true),
        ("skip-rejects", &["--skip-rejects"][..], true),
        ("dry-run", &["--dry-run", "--skip-rejects"][..], false),
    ] {
        let (code, v, err, same, created) = run(&root, label, &p, args);
        if code != 0 || !same || created != writes {
            fails.push(format!("{label}: imported (0): {code} {v} {err}"));
        }
        if !rejects(&v).is_empty() {
            fails.push(format!("{label}: no rejects: {v}"));
        }
        if v["resources"]["apiservices.apiregistration.k8s.io"] != 2 {
            fails.push(format!("{label}: the two remote ones imported: {v}"));
        }
        // MIGRATE-METRICS-APISERVICE: both are insecureSkipTLSVerify without a
        // caBundle: each gets its import record.
        let recorded = json!(["v1beta1.custom.metrics.k8s.io", "v1beta1.metrics.k8s.io"]);
        if v["imported_insecure_api_services"] != recorded {
            fails.push(format!("{label}: both recorded: {v}"));
        }
        let local_skipped = v["skipped_keys"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .any(|k| k["key"].as_str() == Some(key("v1.apps").as_str()));
        if !local_skipped {
            fails.push(format!("{label}: the local one skipped: {v}"));
        }
    }
    // The checkpoint holds each one's record (name and imported uid), next to
    // the registration itself.
    let (_, m) = entries(&open_imported(&root.join("dd-plain")));
    for (name, rv) in [
        ("v1beta1.custom.metrics.k8s.io", "31"),
        ("v1beta1.metrics.k8s.io", "30"),
    ] {
        let rec = format!(
            "{}{name}",
            rk_apiserver::aggregation::imported_trust::IMPORTED_INSECURE_PREFIX
        );
        let got = m.get(&rec).map(|e| {
            rk_apiserver::aggregation::imported_trust::ImportedInsecureApiService::parse(
                &e.key, &e.value,
            )
        });
        let uid = format!("c2000000-0000-4000-8000-0000000000{rv}");
        if !matches!(&got, Some(Ok(r)) if r.uid == uid) || !m.contains_key(&key(name)) {
            fails.push(format!("plain: record of {name} with uid {uid}: {got:?}"));
        }
    }
    // Only the local registration: it is skipped and the import succeeds.
    let p = bundle(&root, "local", &[ns_doc(), local_api_service("33")]);
    let (code, v, err, _, _) = run(&root, "local", &p, &["--dry-run"]);
    if code != 0 || v["rejected"] != 0 {
        fails.push(format!("local: skipped, imported: {code} {v} {err}"));
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// A `resource.k8s.io/v1` ResourceClaim in `demo`.
fn claim(api_version: &str, name: &str) -> Value {
    json!({"apiVersion": api_version, "kind": "ResourceClaim",
        "metadata": {"name": name, "namespace": "demo",
            "uid": "c3000000-0000-4000-8000-000000000001", "resourceVersion": "21",
            "creationTimestamp": "2026-01-02T03:04:05Z"},
        "spec": {"devices": {"requests": []}}})
}

/// RC16FA-04-E: an opt-in typed List outside `registry::ALL` (the DRA
/// `ResourceClaimList`) is a List: one page of it (`continue`, `remainingItemCount`)
/// or one shard (`shardInfo`) next to a valid Namespace is refused as incomplete (exit
/// 3) even with --skip-rejects, and so is an unresolved unnamed envelope (an unbundled
/// CRD's list kind) carrying those markers. A complete list's DRA item still reaches
/// its mandatory reject (exit 6, with --skip-rejects), also as a non-`v1` version and
/// as a single document.
#[test]
fn opt_in_and_unresolved_lists_keep_their_pagination_checks() {
    let root = test_dir("integrity-bundle-optin-list");
    let args = ["--skip-rejects"];
    let shard = json!({"selector": "shardRange(object.metadata.uid, '0x0', '0x8')"});
    let claims = |meta: Value| {
        json!({"apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaimList",
            "metadata": meta, "items": [claim("resource.k8s.io/v1", "gpu")]})
    };
    let widgets = |meta: Value| {
        json!({"apiVersion": "example.org/v1", "kind": "WidgetList", "metadata": meta,
            "items": [{"apiVersion": "example.org/v1", "kind": "Widget",
                "metadata": {"name": "w", "namespace": "demo"}}]})
    };
    let mut fails = Vec::new();
    for (name, doc, marker) in [
        (
            "claims-continue",
            claims(json!({"resourceVersion": "30", "continue": "abc"})),
            "continue",
        ),
        (
            "claims-remaining",
            claims(json!({"resourceVersion": "30", "remainingItemCount": 4})),
            "remainingItemCount",
        ),
        (
            "claims-shard",
            claims(json!({"resourceVersion": "30", "shardInfo": shard})),
            "shardInfo",
        ),
        (
            "widgets-continue",
            widgets(json!({"continue": "abc"})),
            "continue",
        ),
        (
            "widgets-remaining",
            widgets(json!({"remainingItemCount": 1})),
            "remainingItemCount",
        ),
        (
            "widgets-shard",
            widgets(json!({"shardInfo": shard})),
            "shardInfo",
        ),
    ] {
        let p = bundle(&root, name, &[ns_doc(), doc]);
        let (code, v, err, same, created) = run(&root, name, &p, &args);
        if code != 3 || v["error"]["kind"] != "corrupt" || !same || created {
            fails.push(format!(
                "{name}: refused as incomplete (3): {code} {v} {err}"
            ));
        }
        if !v["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(marker)
        {
            fails.push(format!("{name}: names `{marker}`: {v}"));
        }
    }
    // Complete: the DRA items reach the planner's mandatory reject.
    let complete = claims(json!({"resourceVersion": "30"}));
    let beta = claim("resource.k8s.io/v1beta2", "beta");
    let class = json!({"apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
        "metadata": {"name": "gpu.example.com", "uid": "c3000000-0000-4000-8000-000000000002",
            "resourceVersion": "22"}, "spec": {}});
    for (name, doc) in [
        ("complete-list", complete),
        ("beta-claim", beta),
        ("device-class", class),
    ] {
        let p = bundle(&root, name, &[ns_doc(), doc]);
        let (code, v, err, same, created) = run(&root, name, &p, &args);
        let r = rejects(&v);
        if code != 6 || !same || created || r.len() != 1 || !r[0].1 {
            fails.push(format!(
                "{name}: one mandatory DRA reject (6): {code} {v} {err}"
            ));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// `o` without the TypeMeta `fields`.
fn untyped(mut o: Value, fields: &[&str]) -> Value {
    for f in fields {
        o.as_object_mut().unwrap().remove(*f);
    }
    o
}

/// RC16FA-04-F: Kubernetes lets a typed list's items omit `apiVersion` and `kind`
/// (both TypeMeta fields are optional). An item of a typed list the migration set
/// resolves takes the list's type: remote APIServices with neither or only one field
/// are imported (RC16FA-06; exit 0, with and without --skip-rejects, also in dry-run
/// and precheck) and only the managed local one is skipped; an untyped
/// ResourceClaimList item stays a mandatory DRA reject; untyped ConfigMapList items
/// and CRD list items import next to a valid Namespace. A conflicting item type is
/// refused (exit 3), and a generic `List` stays heterogeneous (its untyped item is an
/// ordinary reject).
#[test]
fn typed_list_items_take_the_list_type() {
    let root = test_dir("integrity-bundle-item-type");
    let key = |n: &str| format!("/registry/apiregistration.k8s.io/apiservices/{n}");
    let services = json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList",
    "metadata": {"resourceVersion": "40"},
    "items": [
        untyped(api_service("v1beta1.a.metrics.k8s.io", "a.metrics.k8s.io", "31"), &["apiVersion", "kind"]),
        untyped(api_service("v1beta1.b.metrics.k8s.io", "b.metrics.k8s.io", "32"), &["apiVersion"]),
        untyped(api_service("v1beta1.c.metrics.k8s.io", "c.metrics.k8s.io", "33"), &["kind"]),
        untyped(local_api_service("34"), &["apiVersion", "kind"]),
    ]});
    let p = bundle(&root, "services", &[ns_doc(), services]);
    let mut fails = Vec::new();
    for (label, args, writes) in [
        ("plain", &[][..], true),
        ("skip-rejects", &["--skip-rejects"][..], true),
        ("dry-run", &["--dry-run", "--skip-rejects"][..], false),
        ("precheck", &["--precheck", "--skip-rejects"][..], false),
    ] {
        let (code, v, err, same, created) = run(&root, &format!("services-{label}"), &p, args);
        if code != 0 || !same || created != writes || !rejects(&v).is_empty() {
            fails.push(format!(
                "services {label}: the three remote ones imported (0): {code} {v} {err}"
            ));
        }
        if writes && v["resources"]["apiservices.apiregistration.k8s.io"] != 3 {
            fails.push(format!("services {label}: three imported: {v}"));
        }
        let local_skipped = v["skipped_keys"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .any(|k| k["key"].as_str() == Some(key("v1.apps").as_str()));
        if !local_skipped {
            fails.push(format!("services {label}: the local one skipped: {v}"));
        }
    }
    // An untyped DRA item stays a mandatory reject.
    let claims = json!({"apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaimList",
        "metadata": {"resourceVersion": "30"},
        "items": [untyped(claim("resource.k8s.io/v1", "gpu"), &["apiVersion", "kind"])]});
    let p = bundle(&root, "claims", &[ns_doc(), claims]);
    let (code, v, err, same, created) = run(&root, "claims", &p, &["--skip-rejects"]);
    let r = rejects(&v);
    if code != 6
        || !same
        || created
        || r != [("/registry/resourceclaims/demo/gpu".to_owned(), true)]
    {
        fails.push(format!(
            "claims: one mandatory DRA reject (6): {code} {v} {err}"
        ));
    }
    // Untyped ConfigMapList and CRD list items import (no override needed).
    let cms = json!({"apiVersion": "v1", "kind": "ConfigMapList", "metadata": {"resourceVersion": "40"},
        "items": [untyped(cm_doc("11", "v"), &["apiVersion", "kind"])]});
    let shop = crd_with_items(
        "shoppinglists",
        "ShoppingList",
        "ShoppingListList",
        SHOP_UID,
    );
    let crds = json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinitionList",
        "metadata": {}, "items": [untyped(shop, &["apiVersion", "kind"])]});
    let obj = cr_with_items("ShoppingList", "weekly", &uid(7), json!(["milk"]));
    let p = bundle(&root, "typed-ok", &[ns_doc(), cms, crds, obj]);
    let (code, v, err, _, _) = run(&root, "typed-ok", &p, &["--dry-run"]);
    if code != 0
        || v["rejected"] != 0
        || v["resources"]["configmaps"] != 1
        || v["resources"]["shoppinglists.example.com"] != 1
    {
        fails.push(format!(
            "typed-ok: configmap and custom resource imported: {code} {v} {err}"
        ));
    }
    // A conflicting item type is refused, also with --skip-rejects.
    for (name, item) in [
        ("conflict-kind", json!({"kind": "ConfigMap"})),
        (
            "conflict-version",
            json!({"apiVersion": "apiregistration.k8s.io/v1beta1"}),
        ),
        ("conflict-number", json!({"kind": 7})),
    ] {
        let mut svc = untyped(
            api_service("v1beta1.d.metrics.k8s.io", "d.metrics.k8s.io", "35"),
            &["apiVersion", "kind"],
        );
        for (k, val) in item.as_object().unwrap() {
            svc[k] = val.clone();
        }
        let list = json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList",
            "metadata": {}, "items": [svc]});
        let p = bundle(&root, name, &[ns_doc(), list]);
        let (code, v, err, same, created) = run(&root, name, &p, &["--skip-rejects"]);
        if code != 3 || v["error"]["kind"] != "corrupt" || !same || created {
            fails.push(format!("{name}: refused (3): {code} {v} {err}"));
        }
    }
    // A generic List is heterogeneous: its untyped item is an ordinary reject.
    let generic = json!({"apiVersion": "v1", "kind": "List", "metadata": {},
        "items": [ns_doc(), untyped(cm_doc("11", "v"), &["apiVersion", "kind"])]});
    let p = bundle(&root, "generic", &[generic]);
    let (code, v, err, _, _) = run(&root, "generic", &p, &["--dry-run", "--skip-rejects"]);
    let r = rejects(&v);
    if code != 0 || r.len() != 1 || r[0].1 {
        fails.push(format!("generic: one ordinary reject: {code} {v} {err}"));
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-06-B: an identifiable APIService the bundle cannot key (a namespace on the
/// cluster-scoped kind, no name, no apiVersion) — as a singleton and inside a generic
/// List — and two different documents for one APIService name (a managed local
/// registration and a remote takeover, in either order) are mandatory rejects: exit
/// 6, also with --skip-rejects, the source unchanged, nothing written, and the local
/// half of a conflict is not skipped.
#[test]
fn unkeyable_and_conflicting_api_services_are_mandatory_rejects() {
    let root = test_dir("integrity-bundle-apiservice-keys");
    let remote = || api_service("v1beta1.metrics.k8s.io", "metrics.k8s.io", "30");
    let mut namespaced = remote();
    namespaced["metadata"]["namespace"] = json!("kube-system");
    let mut nameless = remote();
    nameless["metadata"].as_object_mut().unwrap().remove("name");
    let versionless = untyped(remote(), &["apiVersion"]);
    let generic =
        |item: &Value| json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": [item]});
    let mut fails = Vec::new();
    for (name, doc) in [
        ("namespaced", namespaced.clone()),
        ("nameless", nameless.clone()),
        ("versionless", versionless.clone()),
        ("list-namespaced", generic(&namespaced)),
        ("list-nameless", generic(&nameless)),
    ] {
        let p = bundle(&root, name, &[ns_doc(), doc]);
        let (code, v, err, same, created) = run(&root, name, &p, &["--skip-rejects"]);
        let r = rejects(&v);
        if code != 6 || !same || created || r.len() != 1 || !r[0].1 {
            fails.push(format!(
                "{name}: one mandatory reject (6): {code} {v} {err}"
            ));
        }
    }
    // A managed local registration and a remote takeover of its name.
    let mut local = remote();
    local["spec"].as_object_mut().unwrap().remove("service");
    local["spec"]
        .as_object_mut()
        .unwrap()
        .remove("insecureSkipTLSVerify");
    local["metadata"]["labels"] = json!({"kube-aggregator.kubernetes.io/automanaged": "onstart"});
    let key = "/registry/apiregistration.k8s.io/apiservices/v1beta1.metrics.k8s.io";
    for (name, docs) in [
        ("local-then-remote", [local.clone(), remote()]),
        ("remote-then-local", [remote(), local.clone()]),
    ] {
        let p = bundle(&root, name, &[ns_doc(), docs[0].clone(), docs[1].clone()]);
        for (mode, args) in [
            ("plain", &[][..]),
            ("skip-rejects", &["--skip-rejects"][..]),
        ] {
            let label = format!("{name}-{mode}");
            let (code, v, err, same, created) = run(&root, &label, &p, args);
            let skipped = v["skipped_keys"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .any(|k| k["key"] == key);
            if code != 6 || !same || created || rejects(&v) != [(key.to_owned(), true)] || skipped {
                fails.push(format!(
                    "{label}: one mandatory reject, nothing skipped: {code} {v} {err}"
                ));
            }
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// A RustKube reimport never mints a new grant. A carried record must
/// still name the current uid to appear in the report.
#[test]
fn reimport_preserves_the_original_apiservice_record_without_regranting() {
    use super::super::{etcd_snapshot, put};
    use rk_apiserver::aggregation::imported_trust::ImportedInsecureApiService;
    use rustkube::migrate::{bolt, plan};

    let name = "v1beta1.metrics.k8s.io";
    let key = format!("/registry/apiregistration.k8s.io/apiservices/{name}");
    let original = api_service(name, "metrics.k8s.io", "30");
    let rec = ImportedInsecureApiService {
        name: name.to_owned(),
        uid: original["metadata"]["uid"].as_str().unwrap().to_owned(),
    };
    let record_key = String::from_utf8(rec.key()).unwrap();
    for (rv, carry, allowed) in [
        ("30", true, true),
        ("31", true, false),
        ("30", false, false),
    ] {
        let mut rows = vec![
            put(
                3,
                std::str::from_utf8(plan::BOOTSTRAP_MARKER_KEY).unwrap(),
                plan::BOOTSTRAP_MARKER_IN_PROGRESS.to_vec(),
            ),
            put(
                4,
                &key,
                serde_json::to_vec(&api_service(name, "metrics.k8s.io", rv)).unwrap(),
            ),
        ];
        if carry {
            rows.push(put(5, &record_key, rec.to_json()));
        }
        let src = bolt::read_etcd(&etcd_snapshot(&rows)).unwrap();
        let planned = plan::plan(&src);
        assert!(
            planned.report.rejects.is_empty(),
            "{:?}",
            planned.report.rejects
        );
        assert_eq!(
            planned
                .report
                .imported_insecure_api_services
                .contains(&rec.name),
            allowed
        );
        let record = planned
            .entries
            .iter()
            .find(|e| e.key.as_ref() == record_key.as_bytes());
        assert_eq!(
            record.map(|e| e.value.to_vec()),
            carry.then(|| rec.to_json())
        );
    }
}
