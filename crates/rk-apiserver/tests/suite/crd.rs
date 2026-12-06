//! `apiextensions.k8s.io/v1` CustomResourceDefinitions and dynamic custom
//! resources: names / Established reconciliation, immediate discovery and
//! OpenAPI publication, CR CRUD / watch / patch / SSA / `/status` /
//! `/scale`, pruning + defaulting + structural and CEL (`oldSelf`)
//! validation, Tables from `additionalPrinterColumns`, `None` conversion,
//! startup recovery and the finalization controller.

use std::time::Instant;

use rk_apiserver::ApiPipeline;
use rk_apiserver::aggregated::AGGREGATED_JSON;
use rk_apiserver::rest::RestReply;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::KvStore;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, drain, json_of};

pub(crate) const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
pub(crate) const CRD: &str =
    "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com";
pub(crate) const WIDGETS: &str = "/apis/example.com/v1/namespaces/default/widgets";
const TABLE: &str = "application/json;as=Table;v=v1;g=meta.k8s.io";

pub(crate) fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new()).with_crds()
}

pub(crate) fn schema(cel: bool) -> Value {
    let mut spec = json!({
        "type": "object",
        "properties": {
            "size": {"type": "integer", "minimum": 1, "default": 3},
            "color": {"type": "string"},
            "replicas": {"type": "integer"},
            "ports": {
                "type": "array",
                "x-kubernetes-list-type": "map",
                "x-kubernetes-list-map-keys": ["name"],
                "items": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {"name": {"type": "string"}, "port": {"type": "integer"}}
                }
            }
        }
    });
    if cel {
        spec["properties"]["color"]["x-kubernetes-validations"] =
            json!([{"rule": "self != 'red'", "message": "no red widgets"}]);
        spec["x-kubernetes-validations"] =
            json!([{"rule": "self.size >= oldSelf.size", "message": "size cannot shrink"}]);
    }
    json!({"openAPIV3Schema": {
        "type": "object",
        "properties": {
            "spec": spec,
            "status": {"type": "object", "properties": {
                "replicas": {"type": "integer"},
                "selector": {"type": "string"},
                "phase": {"type": "string"}
            }}
        }
    }})
}

pub(crate) fn crd() -> Value {
    let sub = json!({
        "status": {},
        "scale": {
            "specReplicasPath": ".spec.replicas",
            "statusReplicasPath": ".status.replicas",
            "labelSelectorPath": ".status.selector"
        }
    });
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {
                "plural": "widgets", "singular": "widget", "kind": "Widget",
                "shortNames": ["wd"], "categories": ["all"]
            },
            "versions": [
                {
                    "name": "v1", "served": true, "storage": true,
                    "schema": schema(true),
                    "subresources": sub,
                    "additionalPrinterColumns": [
                        {"name": "Size", "type": "integer", "jsonPath": ".spec.size"},
                        {"name": "Color", "type": "string", "jsonPath": ".spec.color", "priority": 1}
                    ]
                },
                {
                    "name": "v1beta1", "served": true, "storage": false,
                    "deprecated": true,
                    "schema": schema(false),
                    "subresources": sub
                }
            ]
        }
    })
}

pub(crate) fn widget(name: &str, size: i64) -> Value {
    json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {"name": name, "labels": {"app": name}},
        "spec": {"size": size, "color": "blue", "replicas": 1}
    })
}

fn resp(r: RestReply) -> rk_apiserver::rest::RestResponse {
    r.into_response().unwrap()
}

pub(crate) fn get_json<S: KvStore>(api: &ApiPipeline<S>, target: &str, accept: &str) -> (u16, Value)
where
    S::Watch: 'static,
{
    json_of(call_raw(api, Method::Get, target, &[], "", accept))
}

pub(crate) fn condition<'v>(crd: &'v Value, t: &str) -> Option<&'v Value> {
    crd["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == t)
}

pub(crate) fn create_crd<S: KvStore>(api: &ApiPipeline<S>) -> Value
where
    S::Watch: 'static,
{
    let (code, body) = json_of(call(api, Method::Post, CRDS, &crd()));
    assert_eq!(code, 201, "{body}");
    body
}

#[test]
fn crd_established_and_served_within_one_second() {
    let api = api();
    let t0 = Instant::now();
    create_crd(&api);
    let (code, list) = json_of(call(&api, Method::Get, WIDGETS, &Value::Null));
    assert!(t0.elapsed().as_secs_f64() < 1.0);
    assert_eq!(code, 200, "{list}");
    assert_eq!(list["kind"], "WidgetList");
    assert_eq!(list["apiVersion"], "example.com/v1");

    let (_, c) = json_of(call(&api, Method::Get, CRD, &Value::Null));
    for t in ["NamesAccepted", "Established"] {
        assert_eq!(condition(&c, t).unwrap()["status"], "True", "{c}");
    }
    assert_eq!(
        condition(&c, "Established").unwrap()["reason"],
        "InitialNamesAccepted"
    );
    assert_eq!(c["status"]["acceptedNames"]["kind"], "Widget");
    assert_eq!(c["status"]["acceptedNames"]["shortNames"], json!(["wd"]));
    assert_eq!(c["status"]["storedVersions"], json!(["v1"]));
    assert_eq!(c["spec"]["names"]["listKind"], "WidgetList");
    assert_eq!(c["spec"]["conversion"]["strategy"], "None");
}

#[test]
fn crd_validation_and_name_conflicts() {
    let api = api();
    let mut bad = crd();
    bad["metadata"]["name"] = json!("wrong.example.com");
    let (code, s) = json_of(call(&api, Method::Post, CRDS, &bad));
    assert_eq!(code, 422, "{s}");
    let mut two_storage = crd();
    two_storage["spec"]["versions"][1]["storage"] = json!(true);
    assert_eq!(json_of(call(&api, Method::Post, CRDS, &two_storage)).0, 422);
    let mut non_structural = crd();
    non_structural["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["size"] = json!({});
    assert_eq!(
        json_of(call(&api, Method::Post, CRDS, &non_structural)).0,
        422
    );

    create_crd(&api);
    // A second CRD claiming the same kind in the group is not accepted.
    let mut clash = crd();
    clash["metadata"]["name"] = json!("gadgets.example.com");
    clash["spec"]["names"] = json!({"plural": "gadgets", "kind": "Widget"});
    assert_eq!(json_of(call(&api, Method::Post, CRDS, &clash)).0, 201);
    let (_, c) = get_json(
        &api,
        &format!("{CRDS}/gadgets.example.com"),
        "application/json",
    );
    let names = condition(&c, "NamesAccepted").unwrap();
    assert_eq!(names["status"], "False", "{c}");
    // Upstream keeps the last conflict found (kind, then listKind).
    assert_eq!(names["reason"], "ListKindConflict");
    assert_eq!(condition(&c, "Established").unwrap()["status"], "False");
    let r = get_json(
        &api,
        "/apis/example.com/v1/namespaces/default/gadgets",
        "application/json",
    );
    assert_eq!(r.0, 404);
    // The group / plural are immutable.
    let (_, mut cur) = get_json(&api, CRD, "application/json");
    cur["spec"]["group"] = json!("other.com");
    assert_eq!(json_of(call(&api, Method::Put, CRD, &cur)).0, 422);
}

#[test]
fn crd_discovery_and_openapi_publication() {
    let api = api();
    let (_, before) = get_json(&api, "/apis", "application/json");
    assert!(!before.to_string().contains("example.com"));
    let etag_before = resp(call_raw(
        &api,
        Method::Get,
        "/openapi/v3",
        &[],
        "",
        "application/json",
    ))
    .headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
    .map(|(_, v)| v.clone());
    create_crd(&api);

    let (code, groups) = get_json(&api, "/apis", "application/json");
    assert_eq!(code, 200);
    let g = groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "example.com")
        .expect("group listed");
    assert_eq!(g["preferredVersion"]["version"], "v1");

    let (code, list) = get_json(&api, "/apis/example.com/v1", "application/json");
    assert_eq!(code, 200, "{list}");
    let res = list["resources"].as_array().unwrap();
    let w = res.iter().find(|r| r["name"] == "widgets").unwrap();
    assert_eq!(w["kind"], "Widget");
    assert_eq!(w["singularName"], "widget");
    assert_eq!(w["namespaced"], true);
    assert_eq!(w["shortNames"], json!(["wd"]));
    assert_eq!(w["categories"], json!(["all"]));
    assert!(
        w["storageVersionHash"]
            .as_str()
            .is_some_and(|h| !h.is_empty())
    );
    let verbs = w["verbs"].as_array().unwrap();
    for v in [
        "create",
        "delete",
        "deletecollection",
        "get",
        "list",
        "patch",
        "update",
        "watch",
    ] {
        assert!(verbs.iter().any(|x| x == v), "{v}");
    }
    assert!(res.iter().any(|r| r["name"] == "widgets/status"));
    let scale = res.iter().find(|r| r["name"] == "widgets/scale").unwrap();
    assert_eq!(scale["group"], "autoscaling");
    assert_eq!(scale["kind"], "Scale");

    let (code, agg) = get_json(&api, "/apis", AGGREGATED_JSON);
    assert_eq!(code, 200);
    let ag = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == "example.com")
        .unwrap();
    let versions = ag["versions"].as_array().unwrap();
    assert_eq!(versions[0]["version"], "v1");
    let ar = versions[0]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["resource"] == "widgets")
        .unwrap();
    assert_eq!(ar["singularResource"], "widget");
    assert_eq!(ar["scope"], "Namespaced");
    let subs = ar["subresources"].as_array().unwrap();
    assert!(subs.iter().any(|s| s["subresource"] == "status"));
    assert!(subs.iter().any(|s| s["subresource"] == "scale"));

    let (code, v3) = get_json(&api, "/openapi/v3/apis/example.com/v1", "application/json");
    assert_eq!(code, 200);
    let s = &v3["components"]["schemas"]["com.example.v1.Widget"];
    assert_eq!(
        s["properties"]["spec"]["properties"]["size"]["type"], "integer",
        "{s}"
    );
    assert_eq!(
        s["x-kubernetes-group-version-kind"][0]["kind"], "Widget",
        "{s}"
    );
    let r = resp(call_raw(
        &api,
        Method::Get,
        "/openapi/v3",
        &[],
        "",
        "application/json",
    ));
    let root: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(root["paths"].get("apis/example.com/v1").is_some(), "{root}");
    let etag_after = r
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
        .map(|(_, v)| v.clone());
    assert_ne!(etag_before, etag_after);
    let (code, v2) = get_json(&api, "/openapi/v2", "application/json");
    assert_eq!(code, 200);
    assert!(v2["definitions"].get("com.example.v1.Widget").is_some());
}

#[test]
fn custom_resource_crud_validation_and_defaults() {
    let api = api();
    create_crd(&api);
    let (code, w) = json_of(call(
        &api,
        Method::Post,
        WIDGETS,
        &json!({
            "apiVersion": "example.com/v1", "kind": "Widget",
            "metadata": {"name": "a"},
            "spec": {"color": "blue"},
            "status": {"phase": "dropped"}
        }),
    ));
    assert_eq!(code, 201, "{w}");
    assert_eq!(w["spec"]["size"], 3, "defaulted");
    assert!(w.get("status").is_none(), "status dropped on create");
    assert_eq!(w["metadata"]["generation"], 1);
    assert!(w["metadata"]["uid"].as_str().is_some_and(|u| !u.is_empty()));
    assert_eq!(w["metadata"]["namespace"], "default");
    assert!(w["metadata"]["managedFields"].is_array());

    // Pruning: Warn (default) prunes with a warning, Strict rejects.
    let mut unk = widget("b", 2);
    unk["spec"]["bogus"] = json!(1);
    let r = resp(call(&api, Method::Post, WIDGETS, &unk));
    assert_eq!(r.code, 201);
    assert!(
        r.warnings.iter().any(|w| w.contains("bogus")),
        "{:?}",
        r.warnings
    );
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(body["spec"].get("bogus").is_none());
    unk["metadata"]["name"] = json!("c");
    let (code, s) = json_of(call(
        &api,
        Method::Post,
        &format!("{WIDGETS}?fieldValidation=Strict"),
        &unk,
    ));
    assert_eq!(code, 400, "{s}");
    // Ignore prunes silently.
    let r = resp(call(
        &api,
        Method::Post,
        &format!("{WIDGETS}?fieldValidation=Ignore"),
        &unk,
    ));
    assert_eq!(r.code, 201);
    assert!(r.warnings.is_empty());

    // Structural validation and CEL.
    let (code, s) = json_of(call(&api, Method::Post, WIDGETS, &widget("d", 0)));
    assert_eq!(code, 422, "{s}");
    let mut red = widget("e", 2);
    red["spec"]["color"] = json!("red");
    let (code, s) = json_of(call(&api, Method::Post, WIDGETS, &red));
    assert_eq!(code, 422);
    assert!(
        s["message"].as_str().unwrap().contains("no red widgets"),
        "{s}"
    );
    let mut wrong_kind = widget("f", 2);
    wrong_kind["kind"] = json!("Gadget");
    // Upstream decodes a mismatched CR kind and rejects it in
    // `ValidateTypeMeta` (`customresource_handler.go`): 422.
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &wrong_kind)).0,
        422
    );
    let (code, _) = json_of(call(&api, Method::Post, WIDGETS, &widget("b", 2)));
    assert_eq!(code, 409);

    // Update: resourceVersion required; transition rule with oldSelf.
    let a = format!("{WIDGETS}/a");
    let (_, mut cur) = json_of(call(&api, Method::Get, &a, &Value::Null));
    let rv = cur["metadata"]["resourceVersion"].clone();
    cur["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    assert_eq!(json_of(call(&api, Method::Put, &a, &cur)).0, 422);
    cur["metadata"]["resourceVersion"] = rv;
    cur["spec"]["size"] = json!(2);
    let (code, s) = json_of(call(&api, Method::Put, &a, &cur));
    assert_eq!(code, 422);
    assert!(
        s["message"]
            .as_str()
            .unwrap()
            .contains("size cannot shrink"),
        "{s}"
    );
    cur["spec"]["size"] = json!(5);
    let (code, upd) = json_of(call(&api, Method::Put, &a, &cur));
    assert_eq!(code, 200, "{upd}");
    assert_eq!(upd["metadata"]["generation"], 2);
    // Stale resourceVersion → 409.
    assert_eq!(json_of(call(&api, Method::Put, &a, &cur)).0, 409);
    // PUT does not create.
    let mut ghost = widget("ghost", 2);
    ghost["metadata"]["resourceVersion"] = json!("1");
    assert_eq!(
        json_of(call(&api, Method::Put, &format!("{WIDGETS}/ghost"), &ghost)).0,
        404
    );

    // Merge / JSON patch; strategic merge is 415.
    let (code, p) = json_of(call(&api, Method::Patch, &a, &json!({"spec": {"size": 7}})));
    assert_eq!(code, 200, "{p}");
    assert_eq!(p["spec"]["size"], 7);
    assert_eq!(p["metadata"]["generation"], 3);
    let jp = br#"[{"op":"replace","path":"/spec/color","value":"green"}]"#;
    let (code, p) = json_of(call_raw(
        &api,
        Method::Patch,
        &a,
        jp,
        "application/json-patch+json",
        "application/json",
    ));
    assert_eq!(code, 200, "{p}");
    assert_eq!(p["spec"]["color"], "green");
    let (code, _) = json_of(call_raw(
        &api,
        Method::Patch,
        &a,
        br#"{"spec":{"size":9}}"#,
        "application/strategic-merge-patch+json",
        "application/json",
    ));
    assert_eq!(code, 415);
    // Label selectors, field selectors, limit / continue.
    let (_, l) = get_json(
        &api,
        &format!("{WIDGETS}?labelSelector=app%3Db"),
        "application/json",
    );
    let names: Vec<_> = l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].clone())
        .collect();
    // `c` was created from `b`'s body (label `app=b`).
    assert_eq!(names, vec![json!("b"), json!("c")]);
    let (_, l) = get_json(
        &api,
        &format!("{WIDGETS}?fieldSelector=metadata.name%3Dc"),
        "application/json",
    );
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        get_json(
            &api,
            &format!("{WIDGETS}?fieldSelector=spec.color%3Dx"),
            "application/json"
        )
        .0,
        400
    );
    let (_, p1) = get_json(&api, &format!("{WIDGETS}?limit=2"), "application/json");
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    assert_eq!(p1["metadata"]["remainingItemCount"], 1);
    let cont = p1["metadata"]["continue"].as_str().unwrap();
    let (_, p2) = get_json(
        &api,
        &format!("{WIDGETS}?limit=2&continue={cont}"),
        "application/json",
    );
    assert_eq!(p2["items"].as_array().unwrap().len(), 1);
    // All-namespaces list.
    let (_, all) = get_json(&api, "/apis/example.com/v1/widgets", "application/json");
    assert_eq!(all["items"].as_array().unwrap().len(), 3);

    // dryRun create does not persist.
    assert_eq!(
        json_of(call(
            &api,
            Method::Post,
            &format!("{WIDGETS}?dryRun=All"),
            &widget("dry", 2)
        ))
        .0,
        201
    );
    assert_eq!(
        json_of(call(
            &api,
            Method::Get,
            &format!("{WIDGETS}/dry"),
            &Value::Null
        ))
        .0,
        404
    );

    // Delete returns the object; deletecollection.
    let (code, d) = json_of(call(&api, Method::Delete, &a, &Value::Null));
    assert_eq!(code, 200);
    assert_eq!(d["kind"], "Widget");
    let (code, dc) = json_of(call(&api, Method::Delete, WIDGETS, &Value::Null));
    assert_eq!(code, 200, "{dc}");
    let (_, l) = get_json(&api, WIDGETS, "application/json");
    assert!(l["items"].as_array().unwrap().is_empty());
}

#[test]
fn custom_resource_status_scale_and_tables() {
    let api = api();
    create_crd(&api);
    let (code, w) = json_of(call(&api, Method::Post, WIDGETS, &widget("a", 4)));
    assert_eq!(code, 201);
    let a = format!("{WIDGETS}/a");
    // /status only changes status.
    let mut st = w.clone();
    st["status"] = json!({"replicas": 1, "selector": "app=a", "phase": "Ready"});
    st["spec"]["size"] = json!(99);
    let (code, s) = json_of(call(&api, Method::Put, &format!("{a}/status"), &st));
    assert_eq!(code, 200, "{s}");
    assert_eq!(s["status"]["phase"], "Ready");
    assert_eq!(s["spec"]["size"], 4);
    assert_eq!(s["metadata"]["generation"], 1);
    // The main resource ignores status.
    let mut m = s.clone();
    m["status"]["phase"] = json!("Ignored");
    let (_, m) = json_of(call(&api, Method::Put, &a, &m));
    assert_eq!(m["status"]["phase"], "Ready");

    // /scale.
    let (code, sc) = get_json(&api, &format!("{a}/scale"), "application/json");
    assert_eq!(code, 200, "{sc}");
    assert_eq!(sc["kind"], "Scale");
    assert_eq!(sc["apiVersion"], "autoscaling/v1");
    assert_eq!(sc["spec"]["replicas"], 1);
    assert_eq!(sc["status"]["replicas"], 1);
    assert_eq!(sc["status"]["selector"], "app=a");
    let mut sc2 = sc.clone();
    sc2["spec"]["replicas"] = json!(5);
    let (code, sc3) = json_of(call(&api, Method::Put, &format!("{a}/scale"), &sc2));
    assert_eq!(code, 200, "{sc3}");
    assert_eq!(sc3["spec"]["replicas"], 5);
    let (_, cur) = get_json(&api, &a, "application/json");
    assert_eq!(cur["spec"]["replicas"], 5);
    let (code, sc4) = json_of(call(
        &api,
        Method::Patch,
        &format!("{a}/scale"),
        &json!({"spec": {"replicas": 2}}),
    ));
    assert_eq!(code, 200, "{sc4}");
    assert_eq!(sc4["spec"]["replicas"], 2);
    let (code, _) = json_of(call(
        &api,
        Method::Patch,
        &format!("{a}/scale"),
        &json!({"spec": {"replicas": -1}}),
    ));
    assert_eq!(code, 422);

    // Tables from additionalPrinterColumns.
    let (code, t) = get_json(&api, WIDGETS, TABLE);
    assert_eq!(code, 200, "{t}");
    assert_eq!(t["kind"], "Table");
    let cols: Vec<_> = t["columnDefinitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].clone(), c["priority"].clone()))
        .collect();
    assert_eq!(cols[0].0, "Name");
    assert_eq!(cols[1], (json!("Size"), json!(0)));
    assert_eq!(cols[2], (json!("Color"), json!(1)));
    assert_eq!(t["rows"][0]["cells"], json!(["a", 4, "blue"]));
    let (code, t1) = get_json(&api, &a, TABLE);
    assert_eq!(code, 200);
    assert_eq!(t1["rows"].as_array().unwrap().len(), 1);
}

#[test]
fn custom_resource_watch_and_versions() {
    let api = api();
    create_crd(&api);
    let rv0 = get_json(&api, WIDGETS, "application/json").1["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let watch = call(
        &api,
        Method::Get,
        &format!("{WIDGETS}?watch=true&resourceVersion={rv0}&labelSelector=app%3Da"),
        &Value::Null,
    );
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("a", 2))).0,
        201
    );
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("b", 2))).0,
        201
    );
    let (_, p) = json_of(call(
        &api,
        Method::Patch,
        &format!("{WIDGETS}/a"),
        &json!({"spec": {"size": 3}}),
    ));
    assert_eq!(p["spec"]["size"], 3);
    let evs = drain(watch).unwrap();
    let kinds: Vec<_> = evs.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["ADDED", "MODIFIED"]);
    assert_eq!(evs[0].object["kind"], "Widget");
    assert_eq!(evs[1].object["spec"]["size"], 3);

    // WatchList: initial events + the initial-events-end bookmark.
    let wl = call(
        &api,
        Method::Get,
        &format!(
            "{WIDGETS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan"
        ),
        &Value::Null,
    );
    let evs = drain(wl).unwrap();
    assert_eq!(evs.iter().filter(|e| e.kind == "ADDED").count(), 2);
    let last = evs.last().unwrap();
    assert_eq!(last.kind, "BOOKMARK");
    assert_eq!(
        last.object["metadata"]["annotations"]["k8s.io/initial-events-end"],
        "true"
    );
    assert_eq!(last.object["kind"], "Widget");

    // Multi-version None conversion + deprecation warning.
    let beta = "/apis/example.com/v1beta1/namespaces/default/widgets";
    let r = resp(call(&api, Method::Get, &format!("{beta}/a"), &Value::Null));
    assert_eq!(r.code, 200);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("example.com/v1beta1 Widget is deprecated")),
        "{:?}",
        r.warnings
    );
    let b: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(b["apiVersion"], "example.com/v1beta1");
    assert_eq!(b["spec"]["size"], 3);
    let mut nb = widget("c", 4);
    nb["apiVersion"] = json!("example.com/v1beta1");
    assert_eq!(json_of(call(&api, Method::Post, beta, &nb)).0, 201);
    let (_, c) = get_json(&api, &format!("{WIDGETS}/c"), "application/json");
    assert_eq!(c["apiVersion"], "example.com/v1");
    // A v1beta1 body on the v1 endpoint is rejected.
    assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &nb)).0, 400);
}

#[test]
fn custom_resource_server_side_apply_honours_list_map_keys() {
    let api = api();
    create_crd(&api);
    let apply = |mgr: &str, body: &str, force: bool| {
        let f = if force { "&force=true" } else { "" };
        json_of(call_raw(
            &api,
            Method::Patch,
            &format!("{WIDGETS}/s?fieldManager={mgr}{f}"),
            body.as_bytes(),
            "application/apply-patch+yaml",
            "application/json",
        ))
    };
    let (code, o) = apply(
        "a",
        "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: s\nspec:\n  size: 2\n  ports:\n  - name: http\n    port: 80\n",
        false,
    );
    assert_eq!(code, 201, "{o}");
    let (code, o) = apply(
        "b",
        "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: s\nspec:\n  ports:\n  - name: https\n    port: 443\n",
        false,
    );
    assert_eq!(code, 200, "{o}");
    // list-type=map merges by key across managers.
    let ports: Vec<_> = o["spec"]["ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].clone())
        .collect();
    assert_eq!(ports, vec![json!("http"), json!("https")]);
    // Conflict on a field owned by another manager.
    let (code, s) = apply(
        "b",
        "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: s\nspec:\n  size: 5\n",
        false,
    );
    assert_eq!(code, 409, "{s}");
    assert!(s["message"].as_str().unwrap().contains(".spec.size"), "{s}");
    let (code, o) = apply(
        "b",
        "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: s\nspec:\n  size: 5\n",
        true,
    );
    assert_eq!(code, 200, "{o}");
    assert_eq!(o["spec"]["size"], 5);
    // b dropped https: it is removed (b owned it alone).
    assert_eq!(o["spec"]["ports"].as_array().unwrap().len(), 1);
    let managers: Vec<_> = o["metadata"]["managedFields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["manager"].as_str().unwrap().to_owned())
        .collect();
    assert!(managers.contains(&"a".to_owned()) && managers.contains(&"b".to_owned()));
    // Status apply only touches status.
    let (code, o) = json_of(call_raw(
        &api,
        Method::Patch,
        &format!("{WIDGETS}/s/status?fieldManager=c"),
        b"apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: s\nstatus:\n  phase: Up\n",
        "application/apply-patch+yaml",
        "application/json",
    ));
    assert_eq!(code, 200, "{o}");
    assert_eq!(o["status"]["phase"], "Up");
    assert_eq!(o["spec"]["size"], 5);
}

#[test]
fn crds_reload_on_startup() {
    let store = MvccCacher::new();
    let a = ApiPipeline::new(store.clone()).with_crds();
    create_crd(&a);
    assert_eq!(
        json_of(call(&a, Method::Post, WIDGETS, &widget("x", 2))).0,
        201
    );
    drop(a);
    let b = ApiPipeline::new(store).with_crds();
    let (code, x) = get_json(&b, &format!("{WIDGETS}/x"), "application/json");
    assert_eq!(code, 200, "{x}");
    let (_, list) = get_json(&b, "/apis/example.com/v1", "application/json");
    assert!(
        list["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "widgets")
    );
}

#[test]
fn crd_delete_finalizes_custom_resources() {
    let api = api();
    create_crd(&api);
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("plain", 2))).0,
        201
    );
    let mut held = widget("held", 2);
    held["metadata"]["finalizers"] = json!(["example.com/hold"]);
    assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &held)).0, 201);

    let (code, d) = json_of(call(&api, Method::Delete, CRD, &Value::Null));
    assert_eq!(code, 200, "{d}");
    // The CRD waits on the finalizer-held CR.
    let (code, c) = get_json(&api, CRD, "application/json");
    assert_eq!(code, 200, "{c}");
    assert!(c["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(
        c["metadata"]["finalizers"],
        json!(["customresourcecleanup.apiextensions.k8s.io"])
    );
    let term = condition(&c, "Terminating").unwrap();
    assert_eq!(term["status"], "True", "{c}");
    assert_eq!(term["reason"], "InstanceDeletionCheck");
    assert_eq!(
        get_json(&api, &format!("{WIDGETS}/plain"), "application/json").0,
        404
    );
    let (code, h) = get_json(&api, &format!("{WIDGETS}/held"), "application/json");
    assert_eq!(code, 200);
    assert!(h["metadata"]["deletionTimestamp"].is_string());
    // Creates are refused while terminating.
    let (code, s) = json_of(call(&api, Method::Post, WIDGETS, &widget("late", 2)));
    assert_eq!(code, 405, "{s}");
    assert_eq!(
        s["message"],
        "create not allowed while custom resource definition is terminating"
    );

    // Releasing the CR's finalizer completes the CRD deletion.
    let (code, p) = json_of(call(
        &api,
        Method::Patch,
        &format!("{WIDGETS}/held"),
        &json!({"metadata": {"finalizers": null}}),
    ));
    assert_eq!(code, 200, "{p}");
    assert_eq!(get_json(&api, CRD, "application/json").0, 404);
    assert_eq!(get_json(&api, WIDGETS, "application/json").0, 404);
    let (_, groups) = get_json(&api, "/apis", "application/json");
    assert!(!groups.to_string().contains("example.com"), "{groups}");
    let (code, _) = get_json(&api, "/openapi/v3/apis/example.com/v1", "application/json");
    assert_eq!(code, 404);
}

#[test]
fn crds_are_opt_in() {
    let plain = ApiPipeline::new(MvccCacher::new());
    assert_eq!(json_of(call(&plain, Method::Post, CRDS, &crd())).0, 404);
    let (_, groups) = get_json(&plain, "/apis", "application/json");
    assert!(!groups.to_string().contains("apiextensions.k8s.io"));
}

/// R2 (c): custom resource create / update bodies are read like upstream's
/// unstructured serializer (`schemaCoercingDecoder`) with the
/// `transformDecodeError` framing (`handlers/rest.go:244-256`), then the
/// `apiVersion` check (`handlers/create.go:145`) and the validator's `kind`
/// check (`422`).
#[test]
fn r2_cr_decode_errors_are_framed_like_upstream() {
    let a = api();
    create_crd(&a);
    let send = |m: Method, target: &str, body: &[u8]| {
        json_of(call_raw(
            &a,
            m,
            target,
            body,
            "application/json",
            "application/json",
        ))
    };
    let (code, _) = send(
        Method::Post,
        WIDGETS,
        br#"{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"a"}}"#,
    );
    assert_eq!(code, 201);
    let unrec = "the object provided is unrecognized (must be of type Widget): ";
    let peek = |t: &str| {
        format!(
            r#"couldn't get version/kind; json parse error: json: cannot unmarshal {t} into Go value of type struct {{ APIVersion string "json:\"apiVersion,omitempty\""; Kind string "json:\"kind,omitempty\"" }}"#
        )
    };
    let no_kind = br#"{"apiVersion":"example.com/v1","metadata":{"name":"b"}}"#;
    let cases: Vec<(&[u8], String)> = vec![
        (
            b"",
            format!("{unrec}couldn't get version/kind; json parse error: unexpected end of JSON input (<empty>)"),
        ),
        (b"[]", format!("{unrec}{} (5b5d)", peek("array"))),
        (br#""x""#, format!("{unrec}{} (227822)", peek("string"))),
        (b"null", format!("{unrec}Object 'Kind' is missing in 'null' (6e756c6c)")),
        (b"{}", format!("{unrec}Object 'Kind' is missing in '{{}}' ({{}})")),
        (
            no_kind,
            format!(
                "{unrec}Object 'Kind' is missing in '{}' ({} ...)",
                String::from_utf8_lossy(no_kind),
                String::from_utf8_lossy(&no_kind[..30])
            ),
        ),
        (
            br#"{"apiVersion":"example.com/v1","kind":7}"#,
            format!(
                "{unrec}couldn't get version/kind; json parse error: json: cannot unmarshal number into Go struct field .kind of type string ({{\"apiVersion\":\"example.com/v1\" ...)"
            ),
        ),
        (
            br#"{"apiVersion":"example.com/v1","kind":"Widget","metadata":"x"}"#,
            "Widget in version \"v1\" cannot be handled as a Widget: json: cannot unmarshal string into Go value of type v1.ObjectMeta".to_owned(),
        ),
        (
            br#"{"kind":"Widget","metadata":{"name":"b"}}"#,
            "the API version in the data () does not match the expected API version (example.com/v1)".to_owned(),
        ),
        (
            br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"b"}}"#,
            "the API version in the data (v1) does not match the expected API version (example.com/v1)".to_owned(),
        ),
    ];
    for (body, want) in &cases {
        for (m, target) in [
            (Method::Post, WIDGETS.to_owned()),
            (Method::Put, format!("{WIDGETS}/b")),
        ] {
            let (code, s) = send(m, &target, body);
            assert_eq!(code, 400, "{m:?} {}: {s}", String::from_utf8_lossy(body));
            assert_eq!(
                s["message"],
                want.as_str(),
                "{m:?} {}",
                String::from_utf8_lossy(body)
            );
        }
    }
    // A wrong `kind` with the right `apiVersion` decodes; validation rejects it.
    let (code, s) = send(
        Method::Post,
        WIDGETS,
        br#"{"apiVersion":"example.com/v1","kind":"Gadget","metadata":{"name":"b"}}"#,
    );
    assert_eq!(code, 422, "{s}");
    assert_eq!(
        s["message"],
        "Gadget.example.com \"b\" is invalid: kind: Invalid value: \"Gadget\": must be Widget"
    );
    assert_eq!(s["details"]["kind"], "Gadget");
    assert_eq!(s["details"]["causes"][0]["field"], "kind");
    // On update the unconditional-update `422` comes first.
    let (code, s) = send(
        Method::Put,
        &format!("{WIDGETS}/a"),
        br#"{"apiVersion":"example.com/v1","kind":"Gadget","metadata":{"name":"a"}}"#,
    );
    assert_eq!(code, 422, "{s}");
    assert!(
        s["message"].as_str().unwrap().contains("resourceVersion"),
        "{s}"
    );
}

/// A2-P2-HTTP R3 CR findings:
/// - P1: `HEAD W/a` -> 200; collection `PUT W {}` -> 400 `name must be provided`;
/// - P1: `PUT W/a` with wrong `kind` and stale nonzero `resourceVersion` -> 409
///   Conflict before kind validation (`store.go:807`);
/// - P2: cluster-wide `PUT` on a namespaced installed CR -> plain-text `404 page not found\n`;
/// - P1: `application/yaml` responses & request bodies on CRs.
#[test]
fn r3_cr_verb_dispatch_stale_rv_409_cluster_put_404_and_yaml() {
    let a = api();
    create_crd(&a);
    let (code, created) = json_of(call(&a, Method::Post, WIDGETS, &widget("a", 1)));
    assert_eq!(code, 201, "{created}");
    let rv: u64 = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let stale_rv = (rv + 999).to_string();

    // P1: HEAD W/a -> 200 (CR dispatches by Kubernetes verb `get`, not go-restful).
    let head_reply = call_raw(
        &a,
        Method::Head,
        &format!("{WIDGETS}/a"),
        &[],
        "",
        "application/json",
    )
    .into_response()
    .unwrap();
    assert_eq!(head_reply.code, 200);

    // P1: collection PUT W {} -> 400 `name must be provided` (`namer.go:63`).
    let (code, s) = json_of(call(&a, Method::Put, WIDGETS, &json!({})));
    assert_eq!(code, 400, "{s}");
    assert_eq!(s["message"], "name must be provided", "{s}");

    // P1: stale resourceVersion -> 409 Conflict BEFORE kind validation (`store.go:807`).
    let (code, s) = json_of(call(
        &a,
        Method::Put,
        &format!("{WIDGETS}/a"),
        &json!({
            "apiVersion": "example.com/v1",
            "kind": "Gadget",
            "metadata": { "name": "a", "resourceVersion": stale_rv }
        }),
    ));
    assert_eq!(code, 409, "{s}");
    assert_eq!(s["reason"], "Conflict", "{s}");

    // P2: installed CR's cluster-wide PUT gets plain-text `404 page not found\n`.
    let cw = call_raw(
        &a,
        Method::Put,
        "/apis/example.com/v1/widgets",
        b"{}",
        "application/json",
        "application/json",
    )
    .into_response()
    .unwrap();
    assert_eq!(cw.code, 404);
    assert_eq!(cw.content_type, "text/plain; charset=utf-8");
    assert_eq!(cw.body, b"404 page not found\n");

    // P1: YAML GET / POST on CRs.
    let yaml_get = call_raw(
        &a,
        Method::Get,
        &format!("{WIDGETS}/a"),
        &[],
        "",
        "application/yaml",
    )
    .into_response()
    .unwrap();
    assert_eq!(yaml_get.code, 200);
    assert_eq!(yaml_get.content_type, "application/yaml");
    let text = core::str::from_utf8(&yaml_get.body).unwrap();
    assert!(text.contains("apiVersion: example.com/v1\n"), "{text}");
    assert!(text.contains("kind: Widget\n"), "{text}");
    assert!(text.contains("  name: a\n"), "{text}");

    let yaml_post = call_raw(
        &a,
        Method::Post,
        WIDGETS,
        b"apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: yaml-w\nspec:\n  size: 3\n",
        "application/yaml",
        "application/yaml",
    )
    .into_response()
    .unwrap();
    assert_eq!(
        yaml_post.code,
        201,
        "{}",
        String::from_utf8_lossy(&yaml_post.body)
    );
    assert_eq!(yaml_post.content_type, "application/yaml");
}
